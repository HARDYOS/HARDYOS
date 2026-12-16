package manage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/hardyos/hardyos/daemon/internal/s3"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/notify"
)

// Service is hardyd's side of S3 storage: settings, records, RustFS's IAM
// kept in step with them, quotas and alerts. Every change goes through a
// method here under one lock; the API runs them inside jobs.
type Service struct {
	Store *Store
	Priv  s3.Caller
	// Accounts says who exists and may use S3 storage.
	Accounts Accounts
	Notify   notify.Notifier
	Log      *slog.Logger
	// Endpoint is RustFS's address (default http://s3.InternalAddr).
	Endpoint string
	HTTP     *http.Client
	Now      func() time.Time

	mu sync.Mutex
	// applied remembers each person's last policy (hash) and status, so a
	// reconcile only sends what changed.
	applied map[int64]appliedUser
	// manifestHash is the last manifest written.
	manifestHash [32]byte
	// conds are the raised alerts.
	conds map[string]string
	// down counts failed health checks in a row.
	down int
	// verify (during a reconcile) checks each policy and status against
	// RustFS's; userStatus is RustFS's list of IAM users' statuses then.
	verify     bool
	userStatus map[string]string
	// usage is the last usage figures by bucket, and when.
	usage   map[string]int64
	usageAt time.Time
	// ready: a reconcile has brought RustFS's IAM state in step since
	// hardyd started or last (re)started RustFS. Until then the endpoint
	// answers 503: a restored dataset or a guard refusal could otherwise
	// serve access keys that were revoked (security review of #63, M1).
	ready atomic.Bool
}

// Ready reports whether RustFS's access keys may be served (see ready).
func (s *Service) Ready() bool { return s.ready.Load() }

// SetReady sets ready by hand (tests of the endpoint).
func (s *Service) SetReady(v bool) { s.ready.Store(v) }

type appliedUser struct {
	policy  [32]byte
	enabled bool
}

// Account is a HardlineOS account as S3 storage sees it.
type Account struct {
	ID        int64
	Username  string
	Principal string
	// Groups are a domain account's groups (NETBIOS\group).
	Groups []string
	Admin  bool
	// Active: the account exists, isn't turned off and (domain accounts)
	// is still in the domain.
	Active bool
}

// Accounts lists accounts (hardyd's users).
type Accounts interface {
	List(ctx context.Context) ([]Account, error)
}

// Errors the API maps to answers.
var (
	ErrOff        = errors.New("S3 storage isn't turned on; an administrator turns it on in Control Panel › S3 Storage")
	ErrNoBucket   = errors.New("there's no such bucket")
	ErrNotAllowed = errors.New("you can't use that bucket")
	ErrNotOwner   = errors.New("only the bucket's owner or an administrator can do that")
	ErrExists     = errors.New("a bucket with that name already exists (names are shared by everyone on this server)")
	ErrNoKey      = errors.New("there's no such access key")
	// ErrNotReady: RustFS was (re)started and hasn't been brought in step
	// with hardyd's records yet.
	ErrNotReady = errors.New("S3 storage is starting; try again in a minute")
	// ErrRootRejected: RustFS refused the root account hardyd has (its
	// sealed copy was made again); applying the setup again fixes it.
	ErrRootRejected = errors.New("RustFS refused HardlineOS's root account")
)

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// root is a client with RustFS's root account.
func (s *Service) root(ctx context.Context) (*s3.Client, error) {
	c, err := s.Store.RootCreds(ctx)
	if err != nil {
		return nil, err
	}
	return s.client(c), nil
}

func (s *Service) client(c s3.Creds) *s3.Client {
	ep := s.Endpoint
	if ep == "" {
		ep = "http://" + s3.InternalAddr
	}
	return &s3.Client{Endpoint: ep, Creds: c, HTTP: s.HTTP, Now: s.Now}
}

// On reports whether S3 storage is turned on.
func (s *Service) On(ctx context.Context) bool {
	st, err := s.Store.Settings(ctx)
	return err == nil && st.Enabled
}

// ---- turning it on and off ----------------------------------------------

// ApplyArgsFor is what root is sent for these settings.
func (s *Service) applyArgs(ctx context.Context, st Settings, domains []string) (s3.ApplyArgs, error) {
	c, err := s.Store.RootCreds(ctx)
	if err != nil {
		return s3.ApplyArgs{}, err
	}
	a := s3.ApplyArgs{Pool: st.Pool, QuotaBytes: st.QuotaBytes, Root: c, Domains: domains}
	if domains == nil {
		a.Domains = []string{}
	}
	return a, a.Check()
}

// Apply makes RustFS run with st (turning it on when st.Enabled) and
// waits until it answers. domains are the virtual-host names.
func (s *Service) Apply(ctx context.Context, st Settings, domains []string) (*s3.Status, error) {
	st, err := st.Normalize()
	if err != nil {
		return nil, err
	}
	if !st.Enabled {
		return nil, errors.New("use Disable to turn S3 storage off")
	}
	s.ready.Store(false)
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.applyArgs(ctx, st, domains)
	if err != nil {
		return nil, err
	}
	var out s3.Status
	if err := s.Priv.Call(ctx, s3.OpApply, a, &out); err != nil {
		return nil, err
	}
	if err := s.Store.SaveSettings(ctx, st); err != nil {
		return nil, err
	}
	s.applied = nil // RustFS may have restarted: send everything again
	s.manifestHash = [32]byte{}
	if err := s.waitReady(ctx, time.Minute); err != nil {
		return &out, err
	}
	return &out, nil
}

// waitReady waits until RustFS answers its health check.
func (s *Service) waitReady(ctx context.Context, d time.Duration) error {
	c := s.client(s3.Creds{})
	deadline := s.now().Add(d)
	var last error
	for s.now().Before(deadline) {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		last = c.Ready(cctx)
		cancel()
		if last == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("RustFS didn't answer: %w", last)
}

// Resume applies the saved setup again (RustFS starts; held after a
// restore or rollback) and reconciles at once, so the endpoint opens only
// once RustFS's IAM state matches the records.
func (s *Service) Resume(ctx context.Context, domains []string) (*ReconcileResult, error) {
	st, err := s.Store.Settings(ctx)
	if err != nil {
		return nil, err
	}
	if !st.Enabled {
		return &ReconcileResult{}, nil
	}
	if _, err := s.Apply(ctx, st, domains); err != nil {
		return nil, err
	}
	return s.Reconcile(ctx)
}

// Disable turns RustFS off; buckets, objects and records stay.
func (s *Service) Disable(ctx context.Context) error {
	s.ready.Store(false)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.Priv.Call(ctx, s3.OpStop, nil, nil); err != nil {
		return err
	}
	st, err := s.Store.Settings(ctx)
	if err != nil {
		return err
	}
	st.Enabled = false
	s.applied = nil
	return s.Store.SaveSettings(ctx, st)
}

// s3.Status is root's view.
func (s *Service) Status(ctx context.Context) (*s3.Status, error) {
	var out s3.Status
	if err := s.Priv.Call(ctx, s3.OpStatus, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ---- who may use what ---------------------------------------------------

// accountsByID lists accounts.
func (s *Service) accountsByID(ctx context.Context) (map[int64]Account, error) {
	list, err := s.Accounts.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]Account, len(list))
	for _, a := range list {
		out[a.ID] = a
	}
	return out, nil
}

// principalKeys are the share principals that name a: its own name and
// its groups.
func principalKeys(a Account) map[string]bool {
	out := map[string]bool{}
	p := a.Principal
	if p == "" {
		p = a.Username
	}
	out[(s3.Principal{Kind: "user", Name: p}).Key()] = true
	for _, g := range a.Groups {
		out[(s3.Principal{Kind: "group", Name: g}).Key()] = true
	}
	return out
}

// GrantsFor is what account a may use among buckets: its own (owner) and
// those shared with its name or a group (strongest share wins).
func GrantsFor(a Account, buckets []Bucket) []s3.Grant {
	keys := principalKeys(a)
	var out []s3.Grant
	for _, b := range buckets {
		if b.OwnerID == a.ID && a.ID > 0 {
			out = append(out, s3.Grant{Bucket: b.Name, Owner: true, Access: s3.ReadWrite})
			continue
		}
		var best s3.Access
		for _, sh := range b.Shares {
			if keys[sh.Principal.Key()] {
				if sh.Access == s3.ReadWrite || best == "" {
					best = sh.Access
				}
			}
		}
		if best != "" {
			out = append(out, s3.Grant{Bucket: b.Name, Access: best})
		}
	}
	return out
}

// BucketView is a bucket as one person sees it.
type BucketView struct {
	Name    string    `json:"name"`
	OwnerID int64     `json:"ownerId"`
	Owner   string    `json:"owner"`
	Created time.Time `json:"created"`
	// s3.Access is this person's: owner, write, read, or admin (an
	// administrator managing someone else's bucket).
	Access string  `json:"access"`
	Shares []Share `json:"shares"`
	// Used is the last usage figure in bytes; Quota the bucket's hard
	// quota (0: none).
	Used  int64 `json:"used"`
	Quota int64 `json:"quota"`
}

// access says how account a may use bucket b ("" none).
func access(a Account, b Bucket) string {
	if b.OwnerID == a.ID && a.ID > 0 {
		return "owner"
	}
	for _, g := range GrantsFor(a, []Bucket{b}) {
		return string(g.Access)
	}
	if a.Admin {
		return "admin"
	}
	return ""
}

// Visible lists the buckets account uid may see: its own and shared
// ones; an administrator with all set sees every bucket.
func (s *Service) Visible(ctx context.Context, uid int64, all bool) ([]BucketView, error) {
	accts, err := s.accountsByID(ctx)
	if err != nil {
		return nil, err
	}
	me, ok := accts[uid]
	if !ok || !me.Active {
		return nil, ErrNotAllowed
	}
	buckets, err := s.Store.Buckets(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	usage := s.usage
	s.mu.Unlock()
	out := []BucketView{}
	for _, b := range buckets {
		acc := access(me, b)
		if acc == "" || (acc == "admin" && !all) {
			continue
		}
		v := BucketView{Name: b.Name, OwnerID: b.OwnerID, Created: b.Created, Access: acc, Shares: []Share{}, Used: usage[b.Name]}
		if o, ok := accts[b.OwnerID]; ok {
			v.Owner = o.Username
		}
		if acc == "owner" || acc == "admin" {
			v.Shares = b.Shares
		}
		out = append(out, v)
	}
	return out, nil
}

// Resolve checks that account uid may use bucket for want ("read",
// "write", "owner") and returns the client to use: the person's own IAM
// user, or the root account for an administrator managing it.
func (s *Service) Resolve(ctx context.Context, uid int64, bucket, want string) (*s3.Client, *Bucket, error) {
	if !s.On(ctx) {
		return nil, nil, ErrOff
	}
	if !s.Ready() {
		return nil, nil, ErrNotReady
	}
	if err := s3.ValidBucket(bucket); err != nil {
		return nil, nil, ErrNoBucket
	}
	accts, err := s.accountsByID(ctx)
	if err != nil {
		return nil, nil, err
	}
	me, ok := accts[uid]
	if !ok || !me.Active {
		return nil, nil, ErrNotAllowed
	}
	b, err := s.Store.Bucket(ctx, bucket)
	if errors.Is(err, sql.ErrNoRows) {
		if me.Admin {
			return nil, nil, ErrNoBucket
		}
		return nil, nil, ErrNotAllowed
	}
	if err != nil {
		return nil, nil, err
	}
	acc := access(me, *b)
	switch {
	case acc == "admin":
		c, err := s.root(ctx)
		return c, b, err
	case acc == "":
		return nil, nil, ErrNotAllowed
	case want == "owner" && acc != "owner":
		return nil, nil, ErrNotOwner
	case want == "write" && acc == "read":
		return nil, nil, ErrNotAllowed
	}
	u, err := s.ensureUser(ctx, me, true)
	if err != nil {
		return nil, nil, err
	}
	return s.client(u.Creds()), b, nil
}

// ---- people's IAM users ------------------------------------------------

// ensureUser makes account a's IAM user when it has none and, with
// apply, sends its policy and status now. Callers don't hold s.mu.
func (s *Service) ensureUser(ctx context.Context, a Account, apply bool) (*UserRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ensureUserLocked(ctx, a, apply)
}

func (s *Service) ensureUserLocked(ctx context.Context, a Account, apply bool) (*UserRow, error) {
	u, err := s.Store.User(ctx, a.ID)
	if err == nil && u.Secret != "" {
		if apply {
			if err := s.applyUserLocked(ctx, a, u, false); err != nil {
				return nil, err
			}
		}
		return u, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) && !errors.Is(err, ErrSealed) {
		return nil, err
	}
	root, err := s.root(ctx)
	if err != nil {
		return nil, err
	}
	limit := int64(-1)
	if errors.Is(err2(s.Store.User(ctx, a.ID)), ErrSealed) {
		// The record is there but its secret was sealed by another server
		// (a settings restore onto a new install): only the secret is new,
		// the IAM user keeps its access keys.
		var row int64
		if s.Store.DB.QueryRowContext(ctx, `SELECT limit_bytes FROM s3_users WHERE user_id = ?`, a.ID).Scan(&row) == nil {
			limit = row
		}
	} else if err := root.RemoveUser(ctx, s3.IAMUser(a.ID)); err != nil && !notFound(err) {
		// A fresh IAM user: whatever had the name before (a removed
		// account's leftovers) goes with its access keys first.
		return nil, fmt.Errorf("removing an old IAM user: %w", err)
	}
	secret := s3.RandomAlnum(40, true)
	if err := root.AddUser(ctx, s3.Creds{AccessKey: s3.IAMUser(a.ID), SecretKey: secret}, a.Active); err != nil {
		return nil, err
	}
	if err := s.Store.PutUser(ctx, a.ID, secret); err != nil {
		return nil, err
	}
	u = &UserRow{UserID: a.ID, Secret: secret, Limit: limit}
	if err := s.applyUserLocked(ctx, a, u, true); err != nil {
		return nil, err
	}
	return u, nil
}

func err2[T any](_ T, err error) error { return err }

func notFound(err error) bool {
	return s3.IsStatus(err, http.StatusNotFound) || s3.IsCode(err, "XMinioAdminNoSuchUser", "NoSuchUser", "XRustfsAdminNoSuchUser", "NoSuchServiceAccount") ||
		(err != nil && strings.Contains(strings.ToLower(err.Error()), "not found"))
}

// applyUserLocked sends account a's policy and status when they changed
// (or always with force).
func (s *Service) applyUserLocked(ctx context.Context, a Account, u *UserRow, force bool) error {
	buckets, err := s.Store.Buckets(ctx)
	if err != nil {
		return err
	}
	var doc []byte
	if a.Active {
		doc = s3.PolicyFor(GrantsFor(a, buckets))
	} else {
		doc = s3.PolicyFor(nil)
	}
	h := sha256.Sum256(doc)
	if s.applied == nil {
		s.applied = map[int64]appliedUser{}
	}
	root, err := s.root(ctx)
	if err != nil {
		return err
	}
	prev, ok := s.applied[a.ID]
	if ok && !force && prev.policy == h && prev.enabled == a.Active {
		if !s.verify {
			return nil
		}
		// The reconcile checks what RustFS actually has: a restored
		// dataset brings back older policies and statuses (decision 587).
		got, err := root.Policy(ctx, s3.PolicyName(a.ID))
		if err == nil && s3.SamePolicy(got, doc) && s.userStatus[s3.IAMUser(a.ID)] == map[bool]string{true: "enabled", false: "disabled"}[a.Active] {
			return nil
		}
	}
	if err := root.AddPolicy(ctx, s3.PolicyName(a.ID), doc); err != nil {
		return fmt.Errorf("saving %s's policy: %w", a.Username, err)
	}
	if err := root.SetUserPolicy(ctx, s3.IAMUser(a.ID), s3.PolicyName(a.ID)); err != nil {
		if !notFound(err) {
			return fmt.Errorf("attaching %s's policy: %w", a.Username, err)
		}
		// The IAM user is gone (a restored dataset): make it again.
		if err := root.AddUser(ctx, u.Creds(), a.Active); err != nil {
			return err
		}
		if err := root.SetUserPolicy(ctx, s3.IAMUser(a.ID), s3.PolicyName(a.ID)); err != nil {
			return err
		}
	}
	if err := root.SetUserStatus(ctx, s3.IAMUser(a.ID), a.Active); err != nil {
		return fmt.Errorf("turning %s's access %s: %w", a.Username, map[bool]string{true: "on", false: "off"}[a.Active], err)
	}
	s.applied[a.ID] = appliedUser{policy: h, enabled: a.Active}
	return nil
}

// RotateSecret gives account uid's own IAM user a new secret: every share
// link it presigned stops working at once (decision 586).
func (s *Service) RotateSecret(ctx context.Context, uid int64) error {
	if !s.On(ctx) {
		return ErrOff
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.Store.User(ctx, uid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // never used: no links
	}
	if err != nil && !errors.Is(err, ErrSealed) {
		return err
	}
	accts, err := s.accountsByID(ctx)
	if err != nil {
		return err
	}
	a := accts[uid]
	root, err := s.root(ctx)
	if err != nil {
		return err
	}
	secret := s3.RandomAlnum(40, true)
	if err := root.AddUser(ctx, s3.Creds{AccessKey: s3.IAMUser(uid), SecretKey: secret}, a.Active); err != nil {
		return err
	}
	if err := s.Store.PutUser(ctx, uid, secret); err != nil {
		return err
	}
	if u == nil {
		u = &UserRow{UserID: uid}
	}
	u.Secret = secret
	return s.applyUserLocked(ctx, a, u, true)
}

// ---- buckets -----------------------------------------------------------

// CreateBucket makes a bucket owned by account uid.
func (s *Service) CreateBucket(ctx context.Context, uid int64, name string) error {
	if err := s3.ValidBucket(name); err != nil {
		return err
	}
	st, err := s.Store.Settings(ctx)
	if err != nil {
		return err
	}
	if !st.Enabled {
		return ErrOff
	}
	accts, err := s.accountsByID(ctx)
	if err != nil {
		return err
	}
	me, ok := accts[uid]
	if !ok || !me.Active {
		return ErrNotAllowed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	buckets, err := s.Store.Buckets(ctx)
	if err != nil {
		return err
	}
	owned := 0
	for _, b := range buckets {
		if b.Name == name {
			return ErrExists
		}
		if b.OwnerID == uid {
			owned++
		}
	}
	if owned >= st.MaxBuckets {
		return s3.Invalid("you have %d buckets, the most one person may have here; delete one first or ask an administrator", owned)
	}
	if len(buckets) >= s3.MaxBuckets {
		return s3.Invalid("this server has %d buckets, the most it manages", len(buckets))
	}
	root, err := s.root(ctx)
	if err != nil {
		return err
	}
	if err := root.CreateBucket(ctx, name); err != nil {
		if s3.IsCode(err, "BucketAlreadyExists", "BucketAlreadyOwnedByYou") {
			return ErrExists
		}
		return err
	}
	if err := s.Store.AddBucket(ctx, name, uid); err != nil {
		_ = root.DeleteBucket(context.WithoutCancel(ctx), name, false)
		return err
	}
	if _, err := s.ensureUserLocked(ctx, me, true); err != nil {
		return err
	}
	// The new bucket's quota before anyone can write to it.
	return s.quotasLocked(ctx, false, uid)
}

// DeleteBucket removes a bucket: confirm must be its name; a bucket with
// objects needs force too.
func (s *Service) DeleteBucket(ctx context.Context, uid int64, name, confirm string, force bool) error {
	if confirm != name {
		return s3.Invalid("type the bucket's name to confirm")
	}
	if _, _, err := s.Resolve(ctx, uid, name, "owner"); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	root, err := s.root(ctx)
	if err != nil {
		return err
	}
	if !force {
		l, err := root.List(ctx, name, "", "", "", 1)
		if err != nil && !s3.IsCode(err, "NoSuchBucket") {
			return err
		}
		if l != nil && len(l.Objects) > 0 {
			return s3.Invalid("%s isn't empty: choose to delete everything in it too", name)
		}
		if v, _ := root.Versioning(ctx, name); v != "" {
			force = true // old versions are invisible to the listing
		}
	}
	if err := root.DeleteBucket(ctx, name, force); err != nil && !s3.IsCode(err, "NoSuchBucket") {
		if s3.IsCode(err, "BucketNotEmpty") {
			return s3.Invalid("%s isn't empty: choose to delete everything in it too", name)
		}
		return err
	}
	if err := s.Store.RemoveBucket(ctx, name); err != nil {
		return err
	}
	return s.syncAllLocked(ctx)
}

// SetShares replaces a bucket's shares (owner or administrator).
func (s *Service) SetShares(ctx context.Context, uid int64, name string, shares []Share) error {
	if len(shares) > 200 {
		return s3.Invalid("share a bucket with at most 200 people or groups")
	}
	seen := map[string]bool{}
	for _, sh := range shares {
		if err := sh.Principal.Valid(); err != nil {
			return err
		}
		if !sh.Access.Valid() {
			return s3.Invalid("choose read or read and write")
		}
		if seen[sh.Principal.Key()] {
			return s3.Invalid("%s is listed twice", sh.Principal.Name)
		}
		seen[sh.Principal.Key()] = true
	}
	if _, _, err := s.Resolve(ctx, uid, name, "owner"); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.Store.SetShares(ctx, name, shares); err != nil {
		return err
	}
	return s.syncAllLocked(ctx)
}

// SetOwner gives a bucket to another account (administrators).
func (s *Service) SetOwner(ctx context.Context, name string, owner int64) error {
	accts, err := s.accountsByID(ctx)
	if err != nil {
		return err
	}
	if a, ok := accts[owner]; !ok || !a.Active {
		return s3.Invalid("choose an account that's turned on")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.Store.Bucket(ctx, name); err != nil {
		return ErrNoBucket
	}
	if err := s.Store.SetOwner(ctx, name, owner); err != nil {
		return err
	}
	if _, err := s.ensureUserLocked(ctx, accts[owner], false); err != nil {
		return err
	}
	return s.syncAllLocked(ctx)
}

// SetVersioning turns a bucket's versioning on or suspends it.
func (s *Service) SetVersioning(ctx context.Context, uid int64, name string, on bool) error {
	if _, _, err := s.Resolve(ctx, uid, name, "owner"); err != nil {
		return err
	}
	root, err := s.root(ctx)
	if err != nil {
		return err
	}
	return root.SetVersioning(ctx, name, on)
}

// ---- access keys -------------------------------------------------------

// MaxKeys is how many access keys one person may have.
const MaxKeys = 50

// CreateKey makes an access key for account uid; the secret is returned
// once and never kept.
func (s *Service) CreateKey(ctx context.Context, uid int64, name string, expires *time.Time) (*Key, s3.Creds, error) {
	if err := s3.ValidKeyName(name); err != nil {
		return nil, s3.Creds{}, err
	}
	if expires != nil {
		if !expires.After(s.now().Add(time.Minute)) {
			return nil, s3.Creds{}, s3.Invalid("an access key's expiry is in the future")
		}
		if expires.After(s.now().AddDate(10, 0, 0)) {
			return nil, s3.Creds{}, s3.Invalid("an access key expires within 10 years")
		}
	}
	if !s.On(ctx) {
		return nil, s3.Creds{}, ErrOff
	}
	accts, err := s.accountsByID(ctx)
	if err != nil {
		return nil, s3.Creds{}, err
	}
	me, ok := accts[uid]
	if !ok || !me.Active {
		return nil, s3.Creds{}, ErrNotAllowed
	}
	keys, err := s.Store.Keys(ctx, uid)
	if err != nil {
		return nil, s3.Creds{}, err
	}
	if len(keys) >= MaxKeys {
		return nil, s3.Creds{}, s3.Invalid("you have %d access keys, the most one person may have; revoke one first", len(keys))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.ensureUserLocked(ctx, me, true); err != nil {
		return nil, s3.Creds{}, err
	}
	root, err := s.root(ctx)
	if err != nil {
		return nil, s3.Creds{}, err
	}
	c := s3.NewAccessKey()
	var exp time.Time
	if expires != nil {
		exp = expires.UTC()
	}
	if err := root.AddServiceAccount(ctx, s3.IAMUser(uid), c, "", exp); err != nil { // the name stays in hardyd (RustFS allows ASCII only)
		return nil, s3.Creds{}, err
	}
	k := Key{AccessKey: c.AccessKey, UserID: uid, Name: name, Created: s.now().UTC()}
	if expires != nil {
		k.Expires = &exp
	}
	if err := s.Store.AddKey(ctx, k); err != nil {
		_ = root.DeleteServiceAccount(context.WithoutCancel(ctx), c.AccessKey)
		return nil, s3.Creds{}, err
	}
	return &k, c, nil
}

// RevokeKey removes an access key at once. uid 0: an administrator (any
// key); else only the person's own.
func (s *Service) RevokeKey(ctx context.Context, uid int64, access string) (*Key, error) {
	if err := s3.ValidAccessKey(access); err != nil {
		return nil, ErrNoKey
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	keys, err := s.Store.Keys(ctx, uid)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(keys, func(k Key) bool { return k.AccessKey == access })
	if i < 0 {
		return nil, ErrNoKey
	}
	if s.On(ctx) {
		root, err := s.root(ctx)
		if err != nil {
			return nil, err
		}
		if err := root.DeleteServiceAccount(ctx, access); err != nil && !notFound(err) {
			return nil, err
		}
	}
	return &keys[i], s.Store.RemoveKey(ctx, access)
}

// ---- limits ------------------------------------------------------------

// SetLimit sets account uid's storage limit (-1 default, 0 none, bytes).
func (s *Service) SetLimit(ctx context.Context, uid, limit int64) error {
	if limit < -1 {
		return s3.Invalid("a limit is -1 (the default), 0 (none) or bytes")
	}
	if limit > 0 && limit < 1<<20 {
		return s3.Invalid("a limit is at least 1 MiB")
	}
	accts, err := s.accountsByID(ctx)
	if err != nil {
		return err
	}
	a, ok := accts[uid]
	if !ok {
		return s3.Invalid("no such account")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.On(ctx) {
		if _, err := s.ensureUserLocked(ctx, a, false); err != nil {
			return err
		}
	} else if _, err := s.Store.User(ctx, uid); errors.Is(err, sql.ErrNoRows) {
		return ErrOff
	}
	if err := s.Store.SetLimit(ctx, uid, limit); err != nil {
		return err
	}
	if !s.On(ctx) {
		return nil
	}
	return s.quotasLocked(ctx, false, uid)
}

// effectiveLimit is an account's limit with the default applied.
func effectiveLimit(row int64, def int64) int64 {
	if row < 0 {
		return def
	}
	return row
}

// PersonUsage is one account's use of S3 storage.
type PersonUsage struct {
	UserID   int64  `json:"userId"`
	Username string `json:"username"`
	Buckets  int    `json:"buckets"`
	Keys     int    `json:"keys"`
	Used     int64  `json:"used"`
	// Limit is the effective limit (0: none); Custom whether it's set
	// for this person rather than the default.
	Limit  int64 `json:"limit"`
	Custom bool  `json:"custom"`
}

// People lists every account's usage (administrators).
func (s *Service) People(ctx context.Context) ([]PersonUsage, error) {
	st, err := s.Store.Settings(ctx)
	if err != nil {
		return nil, err
	}
	accts, err := s.Accounts.List(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.Store.Users(ctx)
	if err != nil {
		return nil, err
	}
	limits := map[int64]int64{}
	for _, r := range rows {
		limits[r.UserID] = r.Limit
	}
	buckets, err := s.Store.Buckets(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := s.Store.Keys(ctx, 0)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	usage := s.usage
	s.mu.Unlock()
	out := []PersonUsage{}
	for _, a := range accts {
		p := PersonUsage{UserID: a.ID, Username: a.Username}
		row, has := limits[a.ID]
		if !has {
			row = -1
		}
		p.Custom = row >= 0
		p.Limit = effectiveLimit(row, st.DefaultLimit)
		for _, b := range buckets {
			if b.OwnerID == a.ID {
				p.Buckets++
				p.Used += usage[b.Name]
			}
		}
		for _, k := range keys {
			if k.UserID == a.ID {
				p.Keys++
			}
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

// Mine is one person's usage and limit.
func (s *Service) Mine(ctx context.Context, uid int64) (used, limit int64, err error) {
	st, err := s.Store.Settings(ctx)
	if err != nil {
		return 0, 0, err
	}
	row := int64(-1)
	if u, err := s.Store.User(ctx, uid); err == nil {
		row = u.Limit
	}
	buckets, err := s.Store.Buckets(ctx)
	if err != nil {
		return 0, 0, err
	}
	s.mu.Lock()
	for _, b := range buckets {
		if b.OwnerID == uid {
			used += s.usage[b.Name]
		}
	}
	s.mu.Unlock()
	return used, effectiveLimit(row, st.DefaultLimit), nil
}

// ---- keeping RustFS in step ----------------------------------------------

// Sync brings one account's IAM user in step at once (an account was
// turned off, deleted, or gone from the domain; its keys must stop now).
func (s *Service) Sync(ctx context.Context, uid int64) error {
	if !s.On(ctx) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.Store.User(ctx, uid); errors.Is(err, sql.ErrNoRows) {
		// No record any more (deleted, or purged when the name passed to
		// another directory object): its IAM user and every access key
		// under it go now, not at the next reconcile.
		root, err := s.root(ctx)
		if err != nil {
			return err
		}
		if err := root.RemoveUser(ctx, s3.IAMUser(uid)); err != nil && !notFound(err) {
			return err
		}
		_ = root.RemovePolicy(ctx, s3.PolicyName(uid))
		delete(s.applied, uid)
	}
	return s.syncAllLocked(ctx)
}

// syncAllLocked sends every known account's policy and status, removes
// IAM users of accounts that are gone, and divides quotas again.
func (s *Service) syncAllLocked(ctx context.Context) error {
	err := s.syncUsersLocked(ctx)
	return errors.Join(err, s.quotasLocked(ctx, false, 0))
}

// syncUsersLocked sends every known account's policy and status.
func (s *Service) syncUsersLocked(ctx context.Context) error {
	accts, err := s.accountsByID(ctx)
	if err != nil {
		return err
	}
	rows, err := s.Store.Users(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, r := range rows {
		a, ok := accts[r.UserID]
		if !ok {
			continue // the row goes with the account (cascade); RustFS's side in Reconcile
		}
		if r.Secret == "" {
			// A secret sealed by another server: a new one (its keys stay).
			if _, err := s.ensureUserLocked(ctx, a, true); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		r := r
		if err := s.applyUserLocked(ctx, a, &r, false); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ErrUnsafe: RustFS doesn't look like the S3 storage hardyd's records
// describe (not running, its dataset not mounted, or none of the recorded
// users and buckets there); the reconcile changes nothing rather than
// dropping records or revoking keys.
var ErrUnsafe = errors.New("S3 storage doesn't match HardlineOS's records; nothing was changed")

// guardLocked refuses a reconcile on a RustFS that isn't the one the
// records are about: a destructive pass on an empty volume (the pool not
// mounted yet, another pool) would drop every record and then revoke every
// key once the right data came back.
func (s *Service) guardLocked(ctx context.Context, root *s3.Client, users map[string]s3.UserInfo, rows []UserRow) error {
	var st s3.Status
	if err := s.Priv.Call(ctx, s3.OpStatus, nil, &st); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafe, err)
	}
	if !st.On || !st.Mounted || st.Active != "active" {
		return fmt.Errorf("%w (dataset mounted: %v, RustFS: %s)", ErrUnsafe, st.Mounted, st.Active)
	}
	recs, err := s.Store.Buckets(ctx)
	if err != nil {
		return err
	}
	if len(rows) == 0 && len(recs) == 0 {
		return nil
	}
	for _, r := range rows {
		if _, ok := users[s3.IAMUser(r.UserID)]; ok {
			return nil
		}
	}
	names, err := root.ListBuckets(ctx)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, n := range names {
		have[n] = true
	}
	for _, b := range recs {
		if have[b.Name] {
			return nil
		}
	}
	return fmt.Errorf("%w: none of the %d recorded users and %d buckets are in RustFS", ErrUnsafe, len(rows), len(recs))
}

// Reconcile is the periodic pass (every 30 seconds): IAM users, access
// keys and buckets in RustFS are made to match hardyd's records, usage is
// read, quotas are divided again and the manifest is written. Things
// RustFS has that hardyd doesn't know are removed (IAM users and access
// keys) or recorded without an owner (buckets); records of things RustFS
// no longer has (after a restore of an older version) are dropped.
//
// The removal direction always runs, also when the guard refuses (a
// refusal must never leave revoked keys working); only dropping records
// waits for the guard. Records an account lost (a restore onto a fresh
// install) are first made again from the dataset's manifest. A pass that
// brought every IAM user and key in step opens the endpoint (Ready).
func (s *Service) Reconcile(ctx context.Context) (*ReconcileResult, error) {
	if !s.On(ctx) {
		return &ReconcileResult{}, nil
	}
	s.mu.Lock()
	res, inStep, err := s.reconcileLocked(ctx)
	s.mu.Unlock()
	s.ready.Store(err == nil && inStep)
	switch {
	case errors.Is(err, ErrUnsafe):
		s.raise(ctx, "unsafe", "s3.unsafe", notify.SeverityCritical, "S3 storage doesn't match HardlineOS's records",
			err.Error()+". Access keys HardlineOS doesn't know were removed, but nothing else was changed and S3 storage's endpoint stays closed until this is resolved; see Control Panel › S3 Storage.")
	case err == nil:
		s.clear(ctx, "unsafe", "s3.unsafe", "S3 storage matches HardlineOS's records again")
	}
	return res, err
}

func (s *Service) reconcileLocked(ctx context.Context) (*ReconcileResult, bool, error) {
	res := &ReconcileResult{}
	root, err := s.root(ctx)
	if err != nil {
		return nil, false, err
	}
	users, err := root.ListUsers(ctx)
	if err != nil {
		if s3.IsCode(err, "InvalidAccessKeyId", "SignatureDoesNotMatch") {
			return nil, false, fmt.Errorf("%w: %v", ErrRootRejected, err)
		}
		return nil, false, err
	}
	rows, err := s.Store.Users(ctx)
	if err != nil {
		return nil, false, err
	}
	known := map[int64]bool{}
	for _, r := range rows {
		known[r.UserID] = true
	}
	// Records lost with the database (a restore onto a fresh install):
	// IAM users the dataset's manifest names for an existing account (same
	// id and principal) get them back, with their access keys.
	for name := range users {
		if id, ok := s3.ParseIAMUser(name); ok && !known[id] {
			n, err := s.rebuildLocked(ctx, root, users, known)
			if err != nil {
				res.Errors = append(res.Errors, "rebuilding records from the manifest: "+err.Error())
			}
			res.Rebuilt = n
			if n > 0 {
				if rows, err = s.Store.Users(ctx); err != nil {
					return nil, false, err
				}
			}
			break
		}
	}
	inStep := true
	// IAM users of accounts hardyd has no record of (deleted accounts,
	// purged domain accounts) go, with their access keys.
	for name := range users {
		id, ok := s3.ParseIAMUser(name)
		if !ok || known[id] {
			continue
		}
		if err := root.RemoveUser(ctx, name); err != nil && !notFound(err) {
			res.Errors = append(res.Errors, "removing "+name+": "+err.Error())
			inStep = false
			continue
		}
		_ = root.RemovePolicy(ctx, s3.PolicyName(id))
		delete(s.applied, id)
		res.RemovedUsers++
	}
	// Access keys RustFS has that hardyd doesn't go.
	keys, err := s.Store.Keys(ctx, 0)
	if err != nil {
		return nil, false, err
	}
	byUser := map[int64]map[string]bool{}
	for _, k := range keys {
		if byUser[k.UserID] == nil {
			byUser[k.UserID] = map[string]bool{}
		}
		byUser[k.UserID][k.AccessKey] = true
	}
	haveKeys := map[int64]map[string]bool{}
	for _, r := range rows {
		if _, ok := users[s3.IAMUser(r.UserID)]; !ok {
			continue
		}
		sas, err := root.ListServiceAccounts(ctx, s3.IAMUser(r.UserID))
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
			inStep = false
			continue
		}
		have := map[string]bool{}
		for _, sa := range sas {
			if byUser[r.UserID][sa.AccessKey] {
				have[sa.AccessKey] = true
				continue
			}
			if err := root.DeleteServiceAccount(ctx, sa.AccessKey); err != nil && !notFound(err) {
				res.Errors = append(res.Errors, "removing a stray access key: "+err.Error())
				inStep = false
				continue
			}
			res.RemovedKeys++
		}
		haveKeys[r.UserID] = have
	}
	// Dropping records waits for the guard: on a RustFS that isn't the one
	// the records describe it would drop everything.
	if err := s.guardLocked(ctx, root, users, rows); err != nil {
		return res, false, err
	}
	for _, r := range rows {
		have, listed := haveKeys[r.UserID]
		if _, ok := users[s3.IAMUser(r.UserID)]; !ok {
			// The IAM user is missing (a restored older version): its keys
			// are gone with it; syncUsersLocked makes the user again.
			for k := range byUser[r.UserID] {
				_ = s.Store.RemoveKey(ctx, k)
				res.DroppedKeys++
			}
			delete(s.applied, r.UserID)
			continue
		}
		if !listed {
			continue
		}
		for k := range byUser[r.UserID] {
			if !have[k] {
				_ = s.Store.RemoveKey(ctx, k)
				res.DroppedKeys++
			}
		}
	}
	// Buckets.
	names, err := root.ListBuckets(ctx)
	if err != nil {
		return nil, false, err
	}
	inRustFS := map[string]bool{}
	for _, n := range names {
		inRustFS[n] = true
	}
	recs, err := s.Store.Buckets(ctx)
	if err != nil {
		return nil, false, err
	}
	inDB := map[string]bool{}
	for _, b := range recs {
		inDB[b.Name] = true
		if !inRustFS[b.Name] {
			_ = s.Store.RemoveBucket(ctx, b.Name)
			res.DroppedBuckets++
		}
	}
	for _, n := range names {
		if !inDB[n] && s3.ValidBucket(n) == nil {
			if err := s.Store.AddBucket(ctx, n, 0); err == nil {
				res.AdoptedBuckets++
			}
		}
	}
	// Buckets without an owner get theirs back from the dataset's manifest
	// (a restore onto a server whose records lost them).
	if res.AdoptedBuckets > 0 {
		var m s3.Manifest
		if err := s.Priv.Call(ctx, s3.OpManifestRead, nil, &m); err == nil {
			if n, err := s.adoptLocked(ctx, &m); err != nil {
				res.Errors = append(res.Errors, "manifest: "+err.Error())
			} else {
				res.Owned = n
			}
		}
	}
	s.userStatus = map[string]string{}
	for n, u := range users {
		s.userStatus[n] = u.Status
	}
	s.verify = true
	err = s.syncUsersLocked(ctx)
	s.verify, s.userStatus = false, nil
	if err != nil {
		res.Errors = append(res.Errors, err.Error())
		inStep = false
	}
	if err := s.quotasLocked(ctx, true, 0); err != nil {
		res.Errors = append(res.Errors, err.Error())
	}
	if err := s.writeManifestLocked(ctx); err != nil {
		res.Errors = append(res.Errors, "manifest: "+err.Error())
	}
	return res, inStep, nil
}

// rebuildLocked makes records again for IAM users hardyd has none of,
// when the dataset's manifest names them for an account that exists here
// with the same id and principal (security review of #63, L6): a new
// secret (RustFS keeps the IAM user's access keys when it's set again),
// the limit, and the access keys the manifest lists. Others are left for
// the removal that follows.
func (s *Service) rebuildLocked(ctx context.Context, root *s3.Client, users map[string]s3.UserInfo, known map[int64]bool) (int, error) {
	var m s3.Manifest
	if err := s.Priv.Call(ctx, s3.OpManifestRead, nil, &m); err != nil {
		return 0, err
	}
	if err := m.Check(); err != nil {
		return 0, err
	}
	accts, err := s.accountsByID(ctx)
	if err != nil {
		return 0, err
	}
	byID := map[int64]s3.ManifestUser{}
	for _, u := range m.Users {
		byID[u.ID] = u
	}
	n := 0
	var errs []error
	for name := range users {
		id, ok := s3.ParseIAMUser(name)
		if !ok || known[id] {
			continue
		}
		mu, inManifest := byID[id]
		a, exists := accts[id]
		if !inManifest || !exists || mu.Principal == "" || !strings.EqualFold(principalOf(a), mu.Principal) {
			continue
		}
		secret := s3.RandomAlnum(40, true)
		// Off until the reconcile sends its policy and status.
		if err := root.AddUser(ctx, s3.Creds{AccessKey: name, SecretKey: secret}, false); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := s.Store.PutUser(ctx, id, secret); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := s.Store.SetLimit(ctx, id, mu.Limit); err != nil {
			errs = append(errs, err)
		}
		for _, k := range m.Keys {
			if k.UserID != id {
				continue
			}
			if err := s.Store.AddKey(ctx, Key{AccessKey: k.AccessKey, UserID: id, Name: k.Name, Expires: k.Expires}); err != nil {
				errs = append(errs, err)
			}
		}
		known[id] = true
		delete(s.applied, id)
		n++
	}
	return n, errors.Join(errs...)
}

// ReconcileResult says what a pass changed.
type ReconcileResult struct {
	RemovedUsers   int `json:"removedUsers"`
	RemovedKeys    int `json:"removedKeys"`
	DroppedKeys    int `json:"droppedKeys"`
	DroppedBuckets int `json:"droppedBuckets"`
	AdoptedBuckets int `json:"adoptedBuckets"`
	// Owned is how many of them got their owner back from the manifest.
	Owned int `json:"owned"`
	// Rebuilt is how many accounts' records were made again from the
	// manifest (with their access keys).
	Rebuilt int      `json:"rebuilt"`
	Errors  []string `json:"errors"`
}

// Changed reports whether anything was changed.
func (r *ReconcileResult) Changed() bool {
	return r.RemovedUsers+r.RemovedKeys+r.DroppedKeys+r.DroppedBuckets+r.AdoptedBuckets+r.Rebuilt > 0
}

// readUsage refreshes the usage figures from RustFS's scanner (at most
// every 15 seconds unless forced).
func (s *Service) readUsageLocked(ctx context.Context, root *s3.Client, force bool) map[string]int64 {
	if !force && s.usage != nil && s.now().Sub(s.usageAt) < 15*time.Second {
		return s.usage
	}
	u, err := root.DataUsage(ctx)
	if err != nil {
		s.log().Warn("s3: reading usage", "err", err)
		if s.usage == nil {
			s.usage = map[string]int64{}
		}
		return s.usage
	}
	s.usage, s.usageAt = u, s.now()
	return u
}

// quotasLocked divides every person's limit over their buckets again
// (only uid's when uid > 0) and sets the quotas that changed enough.
func (s *Service) quotasLocked(ctx context.Context, fresh bool, uid int64) error {
	st, err := s.Store.Settings(ctx)
	if err != nil {
		return err
	}
	root, err := s.root(ctx)
	if err != nil {
		return err
	}
	usage := s.readUsageLocked(ctx, root, fresh)
	rows, err := s.Store.Users(ctx)
	if err != nil {
		return err
	}
	limits := map[int64]int64{}
	for _, r := range rows {
		limits[r.UserID] = r.Limit
	}
	buckets, err := s.Store.Buckets(ctx)
	if err != nil {
		return err
	}
	byOwner := map[int64][]s3.BucketUse{}
	for _, b := range buckets {
		byOwner[b.OwnerID] = append(byOwner[b.OwnerID], s3.BucketUse{Bucket: b.Name, Used: usage[b.Name]})
	}
	var errs []error
	for owner, bs := range byOwner {
		if uid > 0 && owner != uid {
			continue
		}
		limit := int64(0)
		if owner > 0 {
			row, ok := limits[owner]
			if !ok {
				row = -1
			}
			limit = effectiveLimit(row, st.DefaultLimit)
		} else {
			// Without an owner nothing more goes in until an administrator
			// gives the bucket to someone (decision 583).
			limit = 1
		}
		want := s3.Allocate(limit, bs)
		for _, b := range bs {
			cur, err := root.BucketQuota(ctx, b.Bucket)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if owner == 0 {
				want[b.Bucket] = max(b.Used, 1)
			}
			if s3.NeedsUpdate(cur, want[b.Bucket], b.Used, limit) {
				if err := root.SetBucketQuota(ctx, b.Bucket, want[b.Bucket]); err != nil {
					errs = append(errs, fmt.Errorf("setting %s's quota: %w", b.Bucket, err))
				}
			}
		}
	}
	return errors.Join(errs...)
}

// manifestLocked builds the manifest from hardyd's records.
func (s *Service) manifestLocked(ctx context.Context) (*s3.Manifest, error) {
	buckets, err := s.Store.Buckets(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.Store.Users(ctx)
	if err != nil {
		return nil, err
	}
	accts, err := s.accountsByID(ctx)
	if err != nil {
		return nil, err
	}
	m := &s3.Manifest{Format: 1, Buckets: []s3.ManifestBucket{}, Users: []s3.ManifestUser{}}
	for _, b := range buckets {
		mb := s3.ManifestBucket{Name: b.Name, Owner: b.OwnerID, Created: b.Created, Shares: []s3.ManifestShare{}}
		for _, sh := range b.Shares {
			mb.Shares = append(mb.Shares, s3.ManifestShare{Principal: sh.Principal, Access: sh.Access})
		}
		m.Buckets = append(m.Buckets, mb)
	}
	for _, r := range rows {
		p := ""
		if a, ok := accts[r.UserID]; ok {
			p = a.Principal
			if p == "" {
				p = a.Username
			}
		}
		m.Users = append(m.Users, s3.ManifestUser{ID: r.UserID, Principal: p, Limit: max(r.Limit, -1)})
	}
	keys, err := s.Store.Keys(ctx, 0)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		m.Keys = append(m.Keys, s3.ManifestKey{AccessKey: k.AccessKey, UserID: k.UserID, Name: k.Name, Expires: k.Expires})
	}
	return m, nil
}

// writeManifestLocked sends the manifest to root when it changed.
func (s *Service) writeManifestLocked(ctx context.Context) error {
	m, err := s.manifestLocked(ctx)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(m)
	h := sha256.Sum256(b)
	if h == s.manifestHash {
		return nil
	}
	m.Written = s.now().UTC()
	full, _ := json.Marshal(m)
	if err := s.Priv.Call(ctx, s3.OpManifest, s3.ManifestArgs{Manifest: full}, nil); err != nil {
		return err
	}
	s.manifestHash = h
	return nil
}

// Adopt takes ownership and shares back from a manifest (after a restore
// onto a server whose records lack them): buckets without an owner get the
// manifest's owner when that account (same id and principal) exists, and
// their shares when they have none.
func (s *Service) Adopt(ctx context.Context, m *s3.Manifest) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.adoptLocked(ctx, m)
}

func (s *Service) adoptLocked(ctx context.Context, m *s3.Manifest) (int, error) {
	if err := m.Check(); err != nil {
		return 0, err
	}
	accts, err := s.accountsByID(ctx)
	if err != nil {
		return 0, err
	}
	who := map[int64]string{}
	for _, u := range m.Users {
		who[u.ID] = u.Principal
	}
	n := 0
	for _, mb := range m.Buckets {
		b, err := s.Store.Bucket(ctx, mb.Name)
		if err != nil || b.OwnerID != 0 {
			continue
		}
		a, ok := accts[mb.Owner]
		if !ok || mb.Owner == 0 || !strings.EqualFold(principalOf(a), who[mb.Owner]) {
			continue
		}
		if err := s.Store.SetOwner(ctx, mb.Name, mb.Owner); err != nil {
			return n, err
		}
		if len(b.Shares) == 0 && len(mb.Shares) > 0 {
			var sh []Share
			for _, x := range mb.Shares {
				sh = append(sh, Share{Principal: x.Principal, Access: x.Access})
			}
			if err := s.Store.SetShares(ctx, mb.Name, sh); err != nil {
				return n, err
			}
		}
		n++
	}
	if n > 0 {
		return n, s.syncAllLocked(ctx)
	}
	return 0, nil
}

func principalOf(a Account) string {
	if a.Principal != "" {
		return a.Principal
	}
	return a.Username
}

// ---- health and alerts ---------------------------------------------------

// AlertLink is where S3 alerts open: Control Panel › S3 Storage.
const AlertLink = "control/s3"

func (s *Service) raise(ctx context.Context, key, kind, sev, title, body string) {
	s.mu.Lock()
	if s.conds == nil {
		s.conds = map[string]string{}
	}
	prev, had := s.conds[key]
	s.conds[key] = sev + "\x00" + body
	s.mu.Unlock()
	if had && prev == sev+"\x00"+body {
		return
	}
	if s.Notify != nil {
		s.Notify.Notify(ctx, notify.Event{Kind: kind, Severity: sev, Title: title, Body: body, Link: AlertLink, Time: s.now()})
	}
}

func (s *Service) clear(ctx context.Context, key, kind, title string) {
	s.mu.Lock()
	_, had := s.conds[key]
	delete(s.conds, key)
	s.mu.Unlock()
	if had && s.Notify != nil {
		s.Notify.Notify(ctx, notify.Event{Kind: kind, Severity: notify.SeverityInfo, Title: title, Body: "Resolved.", Link: AlertLink, Time: s.now()})
	}
}

// Down is how many health checks in a row found RustFS not answering.
func (s *Service) Down() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.down
}

// CheckHealth raises or clears the alerts (every minute): RustFS down
// (two checks in a row), the dataset nearly full, people near their limit.
func (s *Service) CheckHealth(ctx context.Context) {
	if !s.On(ctx) {
		s.mu.Lock()
		s.down = 0
		s.mu.Unlock()
		for _, k := range []string{"service", "capacity"} {
			s.clear(ctx, k, "s3."+k, "S3 storage is off")
		}
		return
	}
	if st, err := s.Status(ctx); err == nil && st.Held {
		// Stopped on purpose after a restore until hardyd starts it (RunS3
		// does at once): not "down".
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err := s.client(s3.Creds{}).Ready(cctx)
	cancel()
	s.mu.Lock()
	if err != nil {
		s.down++
	} else {
		s.down = 0
	}
	down := s.down
	s.mu.Unlock()
	if down >= 2 {
		s.raise(ctx, "service", "s3.service", notify.SeverityCritical, "S3 storage isn't running",
			"RustFS doesn't answer: "+err.Error()+". Buckets can't be used until it's back; see Control Panel › S3 Storage.")
	} else if down == 0 {
		s.clear(ctx, "service", "s3.service", "S3 storage is running again")
	}
	if st, err := s.Status(ctx); err == nil && st.On {
		total := st.Used + st.Available
		if st.Quota > 0 {
			total = st.Quota
		}
		switch {
		case s3.Near(st.Used, total, 95):
			s.raise(ctx, "capacity", "s3.capacity", notify.SeverityCritical, "S3 storage is almost full",
				fmt.Sprintf("Its dataset uses %d%% of the space it may use. Uploads will fail once it's full.", st.Used*100/max(total, 1)))
		case s3.Near(st.Used, total, 85):
			s.raise(ctx, "capacity", "s3.capacity", notify.SeverityWarning, "S3 storage is filling up",
				fmt.Sprintf("Its dataset uses %d%% of the space it may use.", st.Used*100/max(total, 1)))
		default:
			s.clear(ctx, "capacity", "s3.capacity", "S3 storage has room again")
		}
	}
	people, err := s.People(ctx)
	if err != nil {
		return
	}
	for _, p := range people {
		key := fmt.Sprintf("quota:%d", p.UserID)
		if p.Limit > 0 && s3.Near(p.Used, p.Limit, 90) {
			s.raise(ctx, key, "s3.quota", notify.SeverityWarning, p.Username+" is near their S3 storage limit",
				fmt.Sprintf("%s's buckets use %d%% of their limit.", p.Username, p.Used*100/p.Limit))
		} else {
			s.clear(ctx, key, "s3.quota", p.Username+" has room in S3 storage again")
		}
	}
}
