package manage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/notify"
	"github.com/hardyos/hardyos/daemon/internal/s3"
	"github.com/hardyos/hardyos/daemon/internal/store"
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
	// readyMu guards gen and every change of ready: gen counts closings
	// of the endpoint (RustFS (re)started by hardyd, a rollback or a
	// restore beginning), so a reconcile that began before one can't open
	// it (security re-review of #63, L-a).
	readyMu sync.Mutex
	gen     uint64
	// attention is what a reconcile left for an administrator, kept in
	// the database too (SettingAttention) so a restart doesn't forget it;
	// attLoaded: it was read from there. While it's waiting nothing is
	// deleted and no account gets a new IAM user until an administrator
	// decides (CleanUp, RestoreAccounts; third review of #63, M-A).
	attention *Attention
	attLoaded bool
	// attView is what GET /s3/attention serves (with the restore plan,
	// worked out at most every 30 seconds).
	attView atomic.Pointer[Attention]
	// run names this run of hardyd (restore markers).
	run string
}

// Ready reports whether RustFS's access keys may be served (see ready).
func (s *Service) Ready() bool { return s.ready.Load() }

// Close closes the endpoint and starts a new generation: a reconcile that
// began before can't open it (security re-review of #63, L-a). The
// rollback and restore jobs call it before RustFS's data is replaced.
func (s *Service) Close() {
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	s.gen++
	s.ready.Store(false)
}

func (s *Service) closeLocked() { s.Close() }

func (s *Service) generation() uint64 {
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	return s.gen
}

// setReadyFor sets ready only if the endpoint wasn't closed since gen.
func (s *Service) setReadyFor(gen uint64, v bool) {
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	if s.gen == gen {
		s.ready.Store(v)
	}
}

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
	// Domain: a domain account; Anchor is the directory object it's
	// recorded to (GUID, else SID; "" when none yet).
	Domain bool
	Anchor string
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
func (s *Service) applyArgs(ctx context.Context, st Settings) (s3.ApplyArgs, error) {
	c, err := s.Store.RootCreds(ctx)
	if err != nil {
		return s3.ApplyArgs{}, err
	}
	a := s3.ApplyArgs{Pool: st.Pool, QuotaBytes: st.QuotaBytes, Root: c}
	return a, a.Check()
}

// Apply makes RustFS run with st (turning it on when st.Enabled) and
// waits until it answers.
func (s *Service) Apply(ctx context.Context, st Settings) (*s3.Status, error) {
	st, err := st.Normalize()
	if err != nil {
		return nil, err
	}
	if !st.Enabled {
		return nil, errors.New("use Disable to turn S3 storage off")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
	a, err := s.applyArgs(ctx, st)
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
func (s *Service) Resume(ctx context.Context) (*ReconcileResult, error) {
	st, err := s.Store.Settings(ctx)
	if err != nil {
		return nil, err
	}
	if !st.Enabled {
		return &ReconcileResult{}, nil
	}
	if _, err := s.Apply(ctx, st); err != nil {
		return nil, err
	}
	return s.Reconcile(ctx)
}

// Disable turns RustFS off; buckets, objects and records stay.
func (s *Service) Disable(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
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
	} else if err := s.mayCreateLocked(ctx, root); err != nil {
		return nil, err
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

// ErrWaitingForAdmin: S3 storage has accounts HardlineOS has no records
// of and waits for an administrator's decision; until then nobody gets a
// new S3 account.
var ErrWaitingForAdmin = errors.New("S3 storage waits for an administrator (Control Panel › S3 Storage) before anyone new can use it")

// mayCreateLocked refuses a new account's IAM user while an
// administrator's decision is waiting, or while hardyd has no S3 records
// and RustFS has IAM users (the reconcile may not have seen them yet): a
// first record would make the next pass delete everyone else's accounts
// and keys and end the wait without an administrator (third review of
// #63, M-A). Anything it can't check refuses.
func (s *Service) mayCreateLocked(ctx context.Context, root *s3.Client) error {
	if waiting, err := s.waitingLocked(ctx); err != nil || waiting {
		return ErrWaitingForAdmin
	}
	empty, err := s.recordsEmptyLocked(ctx)
	if err != nil {
		return err
	}
	if !empty {
		return nil
	}
	users, err := root.ListUsers(ctx)
	if err != nil {
		return err
	}
	for name := range users {
		if _, ok := s3.ParseIAMUser(name); ok {
			return ErrWaitingForAdmin
		}
	}
	return nil
}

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
	if _, err := s.Store.User(ctx, uid); errors.Is(err, sql.ErrNoRows) {
		// Their IAM user is made below: not while an administrator's
		// decision waits (third review of #63, M-A).
		if err := s.mayCreateLocked(ctx, root); err != nil {
			return err
		}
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
		// No record (the account was deleted, purged when the name passed
		// to another directory object, or the records were lost): its keys
		// stop now, not at the next reconcile.
		root, err := s.root(ctx)
		if err != nil {
			return err
		}
		accts, err := s.accountsByID(ctx)
		if err != nil {
			return err
		}
		if _, exists := accts[uid]; exists {
			// The account is still here: its IAM user may be one an
			// administrator can restore, so it's only turned off (the
			// reconcile or CleanUp removes it later; final check of #63,
			// Low-1).
			if err := root.SetUserStatus(ctx, s3.IAMUser(uid), false); err != nil && !notFound(err) {
				return err
			}
		} else {
			// The account itself was deleted: its IAM user and every access
			// key under it go.
			if err := root.RemoveUser(ctx, s3.IAMUser(uid)); err != nil && !notFound(err) {
				return err
			}
			_ = root.RemovePolicy(ctx, s3.PolicyName(uid))
		}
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
// read, quotas are divided again and the manifest is written. Records of
// things RustFS no longer has (after a restore of an older version) are
// dropped; buckets RustFS has that hardyd doesn't know are recorded
// without an owner.
//
// IAM users and access keys RustFS has that hardyd doesn't know are
// deleted only when it's safe: the guard passes and hardyd has records.
// Otherwise (the guard refuses, or hardyd has no records at all while
// RustFS has IAM users: a fresh install, a lost database) they're turned
// off, which can be undone, the endpoint stays closed, and an
// administrator decides (Attention, CleanUp, RestoreAccounts; security
// re-review of #63, M-2). A pass that brought every user and key in step
// opens the endpoint (Ready).
func (s *Service) Reconcile(ctx context.Context) (*ReconcileResult, error) {
	if !s.On(ctx) {
		return &ReconcileResult{}, nil
	}
	s.mu.Lock()
	gen := s.generation()
	res, inStep, err := s.reconcileLocked(ctx)
	// Only for the generation the pass began in.
	s.setReadyFor(gen, err == nil && inStep)
	att := s.attention
	s.mu.Unlock()
	switch {
	case errors.Is(err, ErrUnsafe):
		s.raise(ctx, "unsafe", "s3.unsafe", notify.SeverityCritical, "S3 storage doesn't match HardlineOS's records",
			err.Error()+". Access keys HardlineOS doesn't know were turned off, nothing else was changed, and S3 storage's endpoint stays closed until this is resolved; see Control Panel › S3 Storage.")
	case err == nil:
		s.clear(ctx, "unsafe", "s3.unsafe", "S3 storage matches HardlineOS's records again")
	}
	if att != nil && att.Waiting {
		s.raise(ctx, "attention", "s3.attention", notify.SeverityCritical, "S3 storage needs an administrator",
			att.Reason+" Their access keys were turned off and S3 storage's endpoint stays closed until an administrator decides in Control Panel › S3 Storage.")
	} else if err == nil {
		s.clear(ctx, "attention", "s3.attention", "S3 storage's accounts are in step again")
	}
	return res, err
}

// ErrNeedsAdmin: RustFS has IAM users or access keys hardyd has no
// records of and it isn't safe to delete them on its own.
var ErrNeedsAdmin = errors.New("S3 storage has accounts HardlineOS has no records of; an administrator decides in Control Panel › S3 Storage")

// unknowns are RustFS's IAM users and access keys hardyd has no records of.
type unknowns struct {
	users  []string            // IAM user names (hl-u<id>)
	strays map[string][]string // recorded IAM user -> stray access keys
	byUser map[int64]map[string]bool
	have   map[int64]map[string]bool // access keys RustFS has, per recorded user it listed
	listed bool
}

func (s *Service) unknownsLocked(ctx context.Context, root *s3.Client, users map[string]s3.UserInfo, rows []UserRow) (*unknowns, error) {
	known := map[int64]bool{}
	for _, r := range rows {
		known[r.UserID] = true
	}
	u := &unknowns{strays: map[string][]string{}, byUser: map[int64]map[string]bool{}, have: map[int64]map[string]bool{}, listed: true}
	for name := range users {
		if id, ok := s3.ParseIAMUser(name); ok && !known[id] {
			u.users = append(u.users, name)
		}
	}
	sort.Strings(u.users)
	keys, err := s.Store.Keys(ctx, 0)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if u.byUser[k.UserID] == nil {
			u.byUser[k.UserID] = map[string]bool{}
		}
		u.byUser[k.UserID][k.AccessKey] = true
	}
	for _, r := range rows {
		name := s3.IAMUser(r.UserID)
		if _, ok := users[name]; !ok {
			continue
		}
		sas, err := root.ListServiceAccounts(ctx, name)
		if err != nil {
			u.listed = false
			continue
		}
		have := map[string]bool{}
		for _, sa := range sas {
			if u.byUser[r.UserID][sa.AccessKey] {
				have[sa.AccessKey] = true
			} else {
				u.strays[name] = append(u.strays[name], sa.AccessKey)
			}
		}
		u.have[r.UserID] = have
	}
	return u, nil
}

func (u *unknowns) any() bool { return len(u.users) > 0 || len(u.strays) > 0 }

// removeLocked deletes what u lists.
func (s *Service) removeLocked(ctx context.Context, root *s3.Client, u *unknowns, res *ReconcileResult) bool {
	ok := true
	for _, name := range u.users {
		id, _ := s3.ParseIAMUser(name)
		if err := root.RemoveUser(ctx, name); err != nil && !notFound(err) {
			res.Errors = append(res.Errors, "removing "+name+": "+err.Error())
			ok = false
			continue
		}
		_ = root.RemovePolicy(ctx, s3.PolicyName(id))
		delete(s.applied, id)
		res.RemovedUsers++
		res.RemovedNames = append(res.RemovedNames, name)
	}
	for _, keys := range u.strays {
		for _, k := range keys {
			if err := root.DeleteServiceAccount(ctx, k); err != nil && !notFound(err) {
				res.Errors = append(res.Errors, "removing a stray access key: "+err.Error())
				ok = false
				continue
			}
			res.RemovedKeys++
		}
	}
	return ok
}

// disableLocked turns off what u lists (reversible).
func (s *Service) disableLocked(ctx context.Context, root *s3.Client, users map[string]s3.UserInfo, u *unknowns, res *ReconcileResult) {
	for _, name := range u.users {
		if users[name].Status == "disabled" {
			continue
		}
		if err := root.SetUserStatus(ctx, name, false); err != nil && !notFound(err) {
			res.Errors = append(res.Errors, "turning off "+name+": "+err.Error())
			continue
		}
		res.DisabledUsers++
	}
	for _, keys := range u.strays {
		for _, k := range keys {
			if err := root.SetServiceAccountStatus(ctx, k, false); err != nil && !notFound(err) {
				res.Errors = append(res.Errors, "turning off a stray access key: "+err.Error())
				continue
			}
			res.DisabledKeys++
		}
	}
}

func (s *Service) reconcileLocked(ctx context.Context) (*ReconcileResult, bool, error) {
	res := &ReconcileResult{}
	root, err := s.root(ctx)
	if err != nil {
		return nil, false, err
	}
	if err := s.undoStaleMarkerLocked(ctx, root); err != nil {
		return nil, false, fmt.Errorf("undoing an unfinished restore of accounts: %w", err)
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
	u, err := s.unknownsLocked(ctx, root, users, rows)
	if err != nil {
		return nil, false, err
	}
	guard := s.guardLocked(ctx, root, users, rows)
	prev, aerr := s.attentionLocked(ctx)
	// Only CleanUp or RestoreAccounts end a wait (third review of #63,
	// M-A); an unreadable state counts as waiting.
	waiting := aerr != nil || (prev != nil && prev.Waiting)
	if guard != nil || (len(rows) == 0 && u.any()) || waiting {
		// Not safe to delete: turn off instead and wait for an
		// administrator; the endpoint stays closed.
		s.disableLocked(ctx, root, users, u, res)
		reason := fmt.Sprintf("RustFS has %d accounts and %d access keys HardlineOS has no records of.", len(u.users), countKeys(u.strays))
		switch {
		case guard != nil:
			reason = guard.Error() + "."
		case len(rows) == 0 && u.any():
			reason = fmt.Sprintf("HardlineOS has no S3 records, but RustFS has %d accounts (a fresh install or a lost database?).", len(u.users))
		case prev != nil && prev.Reason != "":
			reason = prev.Reason
		}
		unknown := u.users
		if unknown == nil {
			unknown = []string{}
		}
		// A wait is latched whenever unknown accounts or keys are seen
		// while hardyd has no records or the guard refuses (otherwise a
		// first record, or the guard passing again, would let the next
		// pass delete them), or it was already waiting. Only a refusal
		// with nothing unknown seen (RustFS not active yet, a status call
		// that failed) doesn't latch (review of #69, M2).
		att := &Attention{Waiting: waiting || (u.any() && (len(rows) == 0 || guard != nil)), Reason: reason, Unknown: unknown, StrayKeys: countKeys(u.strays), CheckedAt: s.now().UTC(),
			Restorable: []RestorableAccount{}}
		if att.Waiting {
			// The same wait keeps its latch; a new one gets a new latch.
			if prev != nil && prev.Waiting && prev.Latch != "" {
				att.Latch = prev.Latch
			} else {
				att.Latch = newLatch()
			}
		}
		if err := s.setAttentionLocked(ctx, att); err != nil {
			res.Errors = append(res.Errors, "keeping the administrator's decision pending: "+err.Error())
		}
		if guard != nil {
			return res, false, guard
		}
		// Waiting on the right storage: existing people's limits still
		// hold (quotas divided again for the recorded buckets).
		if err := s.quotasLocked(ctx, false, 0); err != nil {
			res.Errors = append(res.Errors, "dividing limits: "+err.Error())
		}
		return res, false, ErrNeedsAdmin
	}
	if prev != nil {
		_ = s.setAttentionLocked(ctx, nil)
	}
	inStep := s.removeLocked(ctx, root, u, res) && u.listed
	// Records of keys RustFS lost.
	for _, r := range rows {
		if _, ok := users[s3.IAMUser(r.UserID)]; !ok {
			// The IAM user is missing (a restored older version): its keys
			// are gone with it; syncUsersLocked makes the user again.
			for k := range u.byUser[r.UserID] {
				_ = s.Store.RemoveKey(ctx, k)
				res.DroppedKeys++
			}
			delete(s.applied, r.UserID)
			continue
		}
		have, listed := u.have[r.UserID]
		if !listed {
			continue
		}
		for k := range u.byUser[r.UserID] {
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
	for n, x := range users {
		s.userStatus[n] = x.Status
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

func countKeys(m map[string][]string) int {
	n := 0
	for _, k := range m {
		n += len(k)
	}
	return n
}

// ---- what an administrator decides ------------------------------------------

// Attention is what a reconcile couldn't decide on its own.
type Attention struct {
	// Waiting: accounts or keys were turned off and wait for a decision.
	Waiting bool   `json:"waiting"`
	Reason  string `json:"reason"`
	// Unknown are RustFS's IAM users hardyd has no records of.
	Unknown   []string `json:"unknown"`
	StrayKeys int      `json:"strayKeys"`
	// Restorable is what RestoreAccounts would bring back (only while
	// hardyd has no S3 records at all).
	Restorable []RestorableAccount `json:"restorable"`
	// CanRestore: hardyd has no S3 records and the manifest names
	// accounts that exist here.
	CanRestore bool `json:"canRestore"`
	// PlanDigest identifies Restorable (its account ids and access
	// keys); RestoreAccounts refuses when the plan changed since.
	PlanDigest string `json:"planDigest"`
	// CheckedAt is when the reconcile last looked.
	CheckedAt time.Time `json:"checkedAt"`
	// planAt is when Restorable was worked out.
	planAt time.Time
	// Latch names this wait: a random value chosen when the wait latches
	// and kept until it ends. A restore's marker records it, so a marker
	// from an earlier wait is never used or undone in a later one. Kept in
	// the database only, never served.
	Latch string `json:"latch,omitempty"`
}

func noAttention() Attention {
	return Attention{Unknown: []string{}, Restorable: []RestorableAccount{}}
}

// SettingAttention keeps a pending administrator's decision.
const SettingAttention = "s3.attention"

// attentionLocked is the pending decision (read from the database once).
func (s *Service) attentionLocked(ctx context.Context) (*Attention, error) {
	if s.attLoaded {
		return s.attention, nil
	}
	raw, err := s.Store.DB.GetSetting(ctx, SettingAttention)
	switch {
	case errors.Is(err, store.ErrNotFound) || (err == nil && raw == ""):
		s.attention = nil
	case err != nil:
		return nil, err
	default:
		var a Attention
		if err := json.Unmarshal([]byte(raw), &a); err != nil {
			return nil, err
		}
		s.attention = &a
	}
	s.attLoaded = true
	return s.attention, nil
}

// waitingLocked reports whether an administrator's decision is pending.
func (s *Service) waitingLocked(ctx context.Context) (bool, error) {
	a, err := s.attentionLocked(ctx)
	if err != nil {
		return true, err
	}
	return a != nil && a.Waiting, nil
}

// setAttentionLocked records (or with nil ends) a pending decision.
func (s *Service) setAttentionLocked(ctx context.Context, a *Attention) error {
	var err error
	if a == nil {
		err = s.Store.DB.SetSetting(ctx, SettingAttention, "")
	} else {
		b, _ := json.Marshal(a)
		err = s.Store.DB.SetSetting(ctx, SettingAttention, string(b))
	}
	s.attention, s.attLoaded = a, true
	nv := noAttention()
	if a != nil {
		nv = *a
		nv.Latch = ""
		if nv.Unknown == nil {
			nv.Unknown = []string{}
		}
		nv.Restorable = []RestorableAccount{}
		if v := s.attView.Load(); v != nil && a.Waiting {
			// Keep a recent restore plan; the rest is the reconcile's.
			nv.Restorable, nv.CanRestore, nv.PlanDigest, nv.planAt = v.Restorable, v.CanRestore, v.PlanDigest, v.planAt
		}
	}
	s.attView.Store(&nv)
	return err
}

// planDigest identifies a restore plan: its sorted account ids and
// access keys.
func planDigest(plan []restorePlan) string {
	var lines []string
	for _, p := range plan {
		lines = append(lines, fmt.Sprintf("%d:", p.view.UserID))
		for _, k := range p.keys {
			lines = append(lines, fmt.Sprintf("%d:%s", p.view.UserID, k.AccessKey))
		}
	}
	sort.Strings(lines)
	h := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(h[:])
}

// RestorableAccount is one account RestoreAccounts would bring back.
type RestorableAccount struct {
	UserID   int64    `json:"userId"`
	Username string   `json:"username"`
	Keys     []string `json:"keys"` // access keys' names
}

// Typed confirmations.
const (
	ConfirmCleanUp = "clean up S3 accounts"
	ConfirmRestore = "restore S3 accounts and keys from this storage"
)

// Attention is what waits for an administrator: what the last reconcile
// left (not RustFS asked afresh), and, while it waits with no S3 records
// here, what can be restored (worked out at most every 30 seconds). While
// a pass or a change holds the lock, the last answer is served.
func (s *Service) Attention(ctx context.Context) (*Attention, error) {
	empty := func() *Attention { a := noAttention(); return &a }
	if !s.On(ctx) {
		return empty(), nil
	}
	if !s.mu.TryLock() {
		if v := s.attView.Load(); v != nil {
			c := *v
			return &c, nil
		}
		// Not read yet since hardyd started: wait for the lock once.
		s.mu.Lock()
	}
	defer s.mu.Unlock()
	att, err := s.attentionLocked(ctx)
	if err != nil {
		return nil, err
	}
	if att == nil {
		s.attView.Store(empty())
		return empty(), nil
	}
	out := *att
	out.Latch = ""
	if out.Unknown == nil {
		out.Unknown = []string{}
	}
	out.Restorable, out.CanRestore, out.PlanDigest = []RestorableAccount{}, false, ""
	if !att.Waiting {
		s.attView.Store(&out)
		return &out, nil
	}
	if v := s.attView.Load(); v != nil && s.now().Sub(v.planAt) < 30*time.Second {
		out.Restorable, out.CanRestore, out.PlanDigest, out.planAt = v.Restorable, v.CanRestore, v.PlanDigest, v.planAt
		s.attView.Store(&out)
		return &out, nil
	}
	out.planAt = s.now()
	if empty, err := s.recordsEmptyLocked(ctx); err == nil {
		plan, err := s.planLocked(ctx)
		if err == nil && !empty {
			// Only what an interrupted restore of this plan provably left.
			if ok, werr := s.interruptedLocked(ctx, plan, planDigest(plan)); werr != nil || !ok {
				plan = nil
			}
		}
		if err == nil {
			for _, p := range plan {
				out.Restorable = append(out.Restorable, p.view)
			}
			out.CanRestore = len(plan) > 0
			out.PlanDigest = planDigest(plan)
		} else {
			out.Reason = strings.TrimSpace(out.Reason + " The dataset's record of accounts can't be read: " + err.Error())
		}
	}
	s.attView.Store(&out)
	return &out, nil
}

// planLocked works out the restore plan against RustFS now.
func (s *Service) planLocked(ctx context.Context) ([]restorePlan, error) {
	root, err := s.root(ctx)
	if err != nil {
		return nil, err
	}
	users, err := root.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	return s.restorePlanLocked(ctx, root, users)
}

// recordsEmptyLocked: hardyd has no S3 accounts and no access keys at all.
func (s *Service) recordsEmptyLocked(ctx context.Context) (bool, error) {
	var n int
	err := s.Store.DB.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM s3_users) + (SELECT COUNT(*) FROM s3_keys)`).Scan(&n)
	return n == 0, err
}

type restorePlan struct {
	view  RestorableAccount
	iam   string
	limit int64
	keys  []s3.ManifestKey
}

// restorePlanLocked lists the accounts the dataset's manifest names that
// exist here with the same id and principal and have an IAM user in
// RustFS, with the access keys the manifest lists for them.
func (s *Service) restorePlanLocked(ctx context.Context, root *s3.Client, users map[string]s3.UserInfo) ([]restorePlan, error) {
	var m s3.Manifest
	if err := s.Priv.Call(ctx, s3.OpManifestRead, nil, &m); err != nil {
		return nil, err
	}
	if err := m.Check(); err != nil {
		return nil, err
	}
	accts, err := s.accountsByID(ctx)
	if err != nil {
		return nil, err
	}
	purged, err := s.Store.Purged(ctx)
	if err != nil {
		return nil, err
	}
	var out []restorePlan
	for _, mu := range m.Users {
		a, ok := accts[mu.ID]
		name := s3.IAMUser(mu.ID)
		if _, inRustFS := users[name]; !ok || !inRustFS || mu.Principal == "" || !strings.EqualFold(principalOf(a), mu.Principal) {
			continue
		}
		if !sameIdentity(a, mu, purged[mu.ID]) {
			continue
		}
		// Only keys RustFS really has under this account are offered (a
		// manifest naming another account's key gets nothing).
		sas, err := root.ListServiceAccounts(ctx, name)
		if err != nil {
			return nil, err
		}
		under := map[string]bool{}
		for _, sa := range sas {
			under[sa.AccessKey] = true
		}
		p := restorePlan{view: RestorableAccount{UserID: a.ID, Username: a.Username, Keys: []string{}}, iam: name, limit: mu.Limit}
		for _, k := range m.Keys {
			if k.UserID == mu.ID && under[k.AccessKey] {
				p.keys = append(p.keys, k)
				p.view.Keys = append(p.view.Keys, k.Name)
			}
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].view.UserID < out[j].view.UserID })
	return out, nil
}

// sameIdentity reports whether manifest entry mu is account a's own (final
// check of #63, M1): a domain account needs the same directory anchor
// (manifests written before anchors were kept don't match one), and an
// account row that passed to another person (purged: the predecessors'
// anchors in s3_purged) matches only an entry with its current anchor,
// and never while either side still names a predecessor (a non-interactive
// replace keeps the old anchor recorded until the new owner signs in;
// review of #69). Local accounts match on id and name.
func sameIdentity(a Account, mu s3.ManifestUser, purgedFrom []string) bool {
	purged := len(purgedFrom) > 0
	if purged {
		for _, f := range purgedFrom {
			if f != "" && (strings.EqualFold(f, mu.Anchor) || strings.EqualFold(f, a.Anchor)) {
				return false
			}
		}
	}
	anchored := mu.Anchor != "" && a.Anchor != "" && strings.EqualFold(mu.Anchor, a.Anchor)
	if a.Domain || mu.Domain || purged {
		return anchored
	}
	return true
}

// Purge removes, now, the IAM user and every access key of account uid,
// whose row passed to another person (the domain purge path; its records
// went in that transaction, with a tombstone so the predecessor's keys are
// never offered for restore). Unlike Sync it never only turns it off,
// whatever waits (final check of #63, M1).
func (s *Service) Purge(ctx context.Context, uid int64) error {
	if !s.On(ctx) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	root, err := s.root(ctx)
	if err != nil {
		return err
	}
	if err := root.RemoveUser(ctx, s3.IAMUser(uid)); err != nil && !notFound(err) {
		return err
	}
	_ = root.RemovePolicy(ctx, s3.PolicyName(uid))
	delete(s.applied, uid)
	s.attView.Store(nil)
	return nil
}

// RestoreAccounts makes hardyd's S3 records again from the dataset's
// manifest, only while hardyd has none at all (a fresh install or a lost
// database) and only on an administrator's typed confirmation (security
// re-review of #63, M-3): each account the manifest names that exists here
// with the same id and principal gets a new secret (RustFS keeps its
// access keys), its limit, and the access keys the manifest lists for it,
// turned on again. Everything else stays off until CleanUp or the next
// safe reconcile removes it. Returns what was restored.
func (s *Service) RestoreAccounts(ctx context.Context, confirm, digest string) ([]RestorableAccount, error) {
	if strings.TrimSpace(confirm) != ConfirmRestore {
		return nil, s3.Invalid("type %q to confirm", ConfirmRestore)
	}
	if digest == "" {
		return nil, s3.Invalid("look at what will be restored first (Control Panel › S3 Storage)")
	}
	if !s.On(ctx) {
		return nil, ErrOff
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	empty, err := s.recordsEmptyLocked(ctx)
	if err != nil {
		return nil, err
	}
	waiting, err := s.waitingLocked(ctx)
	if err != nil {
		return nil, err
	}
	if !waiting {
		// Only an administrator's answer to a wait (a pass that hasn't
		// looked yet has nothing to answer); every marker is then bound to
		// that wait's latch.
		if !empty {
			return nil, s3.Invalid("HardlineOS already has S3 records; accounts and keys are only restored from the storage onto a server that has none")
		}
		return nil, s3.Invalid("S3 storage isn't waiting for an administrator's decision; look again in Control Panel › S3 Storage after its next check")
	}
	latch, err := s.latchLocked(ctx)
	if err != nil {
		return nil, err
	}
	root, err := s.root(ctx)
	if err != nil {
		return nil, err
	}
	users, err := root.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	plan, err := s.restorePlanLocked(ctx, root, users)
	if err != nil {
		return nil, err
	}
	// Exactly what the administrator was shown (third review of #63, L-1).
	if planDigest(plan) != digest {
		return nil, s3.Invalid("what can be restored changed since you looked; look again and confirm what's listed now")
	}
	if len(plan) == 0 {
		return nil, s3.Invalid("the storage's record names no account that can be restored here")
	}
	mk := markerFor(plan, digest, s.runID())
	mk.Latch = latch
	if !empty {
		// Records while waiting: only what an interrupted restore of this
		// same plan provably left (its marker, written before the first
		// record) may be there; then it's finished (review of #69).
		ok, err := s.interruptedLocked(ctx, plan, digest)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, s3.Invalid("HardlineOS already has S3 records; accounts and keys are only restored from the storage onto a server that has none")
		}
	}
	// Before the first record: what this restore may make, so an undo (or
	// a restart) takes back exactly that and nothing else.
	if err := s.saveMarkerLocked(ctx, mk); err != nil {
		return nil, err
	}
	out := []RestorableAccount{}
	var errs []error
	for _, p := range plan {
		secret := s3.RandomAlnum(40, true)
		// Off until the reconcile sends its policy and status.
		if err := root.AddUser(ctx, s3.Creds{AccessKey: p.iam, SecretKey: secret}, false); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := s.Store.PutUser(ctx, p.view.UserID, secret); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := s.Store.SetLimit(ctx, p.view.UserID, p.limit); err != nil {
			errs = append(errs, err)
		}
		for _, k := range p.keys {
			if owner, err := s.Store.KeyOwner(ctx, k.AccessKey); err == nil && owner == p.view.UserID {
				// Left by an interrupted restore of this plan.
			} else if err := s.Store.AddKey(ctx, Key{AccessKey: k.AccessKey, UserID: p.view.UserID, Name: k.Name, Expires: k.Expires}); err != nil {
				errs = append(errs, err)
				continue
			}
			if err := root.SetServiceAccountStatus(ctx, k.AccessKey, true); err != nil && !notFound(err) {
				errs = append(errs, err)
			}
		}
		delete(s.applied, p.view.UserID)
		out = append(out, p.view)
	}
	if err := errors.Join(errs...); err != nil {
		// Partly failed: undo what this call made, so it's again "no
		// records, waiting" and the administrator can try again (final
		// check of #63, Low-3).
		if uerr := s.undoMarkerLocked(ctx, root, mk); uerr != nil {
			return nil, fmt.Errorf("restoring S3 accounts: %w; undoing it: %v", err, uerr)
		}
		return nil, fmt.Errorf("restoring S3 accounts failed and nothing was kept, try again: %w", err)
	}
	// The administrator decided: the next pass removes what's left. The
	// marker and the wait end together (one transaction), so a marker never
	// outlives its wait and a later run never undoes live records.
	if err := s.endWaitLocked(ctx); err != nil {
		return out, fmt.Errorf("the accounts were restored but the wait couldn't be ended (try again to finish): %w", err)
	}
	return out, nil
}

// restoreMarker is what a restore of accounts may make, saved before its
// first record (SettingRestoreMarker; review of #69): an interrupted one
// can be finished only when the records are exactly a subset of it, and an
// undo (after a failure, or at the first pass of a later run) removes only
// what it lists.
type restoreMarker struct {
	Run    string `json:"run"`
	Digest string `json:"digest"`
	// Latch is the wait's latch when the marker was written: the marker
	// belongs to that wait only (a marker without one, or from an earlier
	// wait, is never used to finish or undo anything).
	Latch string           `json:"latch"`
	Users []markerUser     `json:"users"`
	Keys  []s3.ManifestKey `json:"keys"`
}

type markerUser struct {
	UserID int64  `json:"userId"`
	IAM    string `json:"iam"`
}

// SettingRestoreMarker keeps a restore of accounts in progress.
const SettingRestoreMarker = "s3.restore-in-progress"

func markerFor(plan []restorePlan, digest, run string) *restoreMarker {
	mk := &restoreMarker{Run: run, Digest: digest, Users: []markerUser{}, Keys: []s3.ManifestKey{}}
	for _, p := range plan {
		mk.Users = append(mk.Users, markerUser{UserID: p.view.UserID, IAM: p.iam})
		for _, k := range p.keys {
			k.UserID = p.view.UserID
			mk.Keys = append(mk.Keys, k)
		}
	}
	return mk
}

// runID names this run of hardyd (a marker from another run is stale).
func (s *Service) runID() string {
	if s.run == "" {
		s.run = s3.RandomAlnum(16, false)
	}
	return s.run
}

func (s *Service) markerLocked(ctx context.Context) (*restoreMarker, error) {
	raw, err := s.Store.DB.GetSetting(ctx, SettingRestoreMarker)
	if errors.Is(err, store.ErrNotFound) || (err == nil && raw == "") {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var mk restoreMarker
	if err := json.Unmarshal([]byte(raw), &mk); err != nil {
		return nil, err
	}
	return &mk, nil
}

func (s *Service) saveMarkerLocked(ctx context.Context, mk *restoreMarker) error {
	if mk == nil {
		return s.Store.DB.SetSetting(ctx, SettingRestoreMarker, "")
	}
	b, _ := json.Marshal(mk)
	return s.Store.DB.SetSetting(ctx, SettingRestoreMarker, string(b))
}

func sameExpiry(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.UTC().Truncate(time.Second).Equal(b.UTC().Truncate(time.Second))
}

// interruptedLocked reports whether the records here are provably what an
// interrupted restore of this plan left: a marker for this digest and
// plan exists, the wait is latched, and every account and key record is
// one the marker lists (key names and expiry included).
func (s *Service) interruptedLocked(ctx context.Context, plan []restorePlan, digest string) (bool, error) {
	att, err := s.attentionLocked(ctx)
	if err != nil || att == nil || !att.Waiting || att.Latch == "" {
		return false, err
	}
	mk, err := s.markerLocked(ctx)
	if err != nil || mk == nil || mk.Digest != digest || planDigest(plan) != digest {
		return false, err
	}
	// Only a marker written during this wait (an older one is left from a
	// restore that finished, whatever happened since).
	if mk.Latch != att.Latch {
		return false, nil
	}
	want := markerFor(plan, digest, "")
	if !sameMarkerSets(mk, want) {
		return false, nil
	}
	users := map[int64]bool{}
	for _, u := range mk.Users {
		users[u.UserID] = true
	}
	keys := map[string]s3.ManifestKey{}
	for _, k := range mk.Keys {
		keys[k.AccessKey] = k
	}
	rows, err := s.Store.Users(ctx)
	if err != nil {
		return false, err
	}
	for _, r := range rows {
		if !users[r.UserID] {
			return false, nil
		}
	}
	have, err := s.Store.Keys(ctx, 0)
	if err != nil {
		return false, err
	}
	for _, k := range have {
		m, ok := keys[k.AccessKey]
		if !ok || m.UserID != k.UserID || m.Name != k.Name || !sameExpiry(m.Expires, k.Expires) {
			return false, nil
		}
	}
	return true, nil
}

func sameMarkerSets(a, b *restoreMarker) bool {
	if len(a.Users) != len(b.Users) || len(a.Keys) != len(b.Keys) {
		return false
	}
	us := map[markerUser]bool{}
	for _, u := range a.Users {
		us[u] = true
	}
	for _, u := range b.Users {
		if !us[u] {
			return false
		}
	}
	ks := map[string]s3.ManifestKey{}
	for _, k := range a.Keys {
		ks[k.AccessKey] = k
	}
	for _, k := range b.Keys {
		m, ok := ks[k.AccessKey]
		if !ok || m.UserID != k.UserID || m.Name != k.Name || !sameExpiry(m.Expires, k.Expires) {
			return false
		}
	}
	return true
}

// undoMarkerLocked takes back what a restore listed in mk may have made:
// only those key records and account records (an account record only
// when no other key record is under it), and in RustFS the listed IAM
// users and keys turned off again. The marker is cleared after.
func (s *Service) undoMarkerLocked(ctx context.Context, root *s3.Client, mk *restoreMarker) error {
	var errs []error
	for _, k := range mk.Keys {
		if _, err := s.Store.DB.ExecContext(ctx, `DELETE FROM s3_keys WHERE access_key = ? AND user_id = ?`, k.AccessKey, k.UserID); err != nil {
			errs = append(errs, err)
		}
		if root != nil {
			if err := root.SetServiceAccountStatus(ctx, k.AccessKey, false); err != nil && !notFound(err) {
				errs = append(errs, err)
			}
		}
	}
	for _, u := range mk.Users {
		if _, err := s.Store.DB.ExecContext(ctx, `DELETE FROM s3_users WHERE user_id = ? AND NOT EXISTS (SELECT 1 FROM s3_keys WHERE user_id = ?)`, u.UserID, u.UserID); err != nil {
			errs = append(errs, err)
		}
		if root != nil {
			if err := root.SetUserStatus(ctx, u.IAM, false); err != nil && !notFound(err) {
				errs = append(errs, err)
			}
		}
		delete(s.applied, u.UserID)
	}
	if len(errs) == 0 {
		errs = append(errs, s.saveMarkerLocked(ctx, nil))
	}
	return errors.Join(errs...)
}

// undoStaleMarkerLocked undoes a restore of accounts a previous run of
// hardyd didn't finish (its marker is from another run), only while the
// wait it was written in is still latched. A marker with no wait, or from
// an earlier wait (without a latch, or another one), belongs to a restore
// that ended: its records are live, so the marker is only dropped.
func (s *Service) undoStaleMarkerLocked(ctx context.Context, root *s3.Client) error {
	mk, err := s.markerLocked(ctx)
	if err != nil || mk == nil || mk.Run == s.runID() {
		return err
	}
	att, err := s.attentionLocked(ctx)
	if err != nil {
		return err
	}
	if att == nil || !att.Waiting || att.Latch == "" || mk.Latch != att.Latch {
		s.log().Warn("s3: dropping a restore-of-accounts marker from a wait that ended; nothing undone")
		return s.saveMarkerLocked(ctx, nil)
	}
	s.log().Warn("s3: undoing a restore of accounts that a previous run didn't finish")
	return s.undoMarkerLocked(ctx, root, mk)
}

// newLatch names a new wait.
func newLatch() string { return s3.RandomAlnum(24, false) }

// latchLocked returns the current wait's latch, giving a wait recorded
// without one (by an earlier version) one now. Only while waiting.
func (s *Service) latchLocked(ctx context.Context) (string, error) {
	att, err := s.attentionLocked(ctx)
	if err != nil {
		return "", err
	}
	if att == nil || !att.Waiting {
		return "", errors.New("S3 storage isn't waiting for an administrator's decision")
	}
	if att.Latch != "" {
		return att.Latch, nil
	}
	a := *att
	a.Latch = newLatch()
	if err := s.setAttentionLocked(ctx, &a); err != nil {
		return "", err
	}
	return a.Latch, nil
}

// endWaitLocked ends the wait and drops any restore marker in one
// transaction (an administrator's decision: RestoreAccounts, Dismiss,
// CleanUp), so neither outlives the other.
func (s *Service) endWaitLocked(ctx context.Context) error {
	tx, err := s.Store.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, k := range []string{SettingAttention, SettingRestoreMarker} {
		if _, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?, '', ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, k, store.Now()); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.attention, s.attLoaded = nil, true
	nv := noAttention()
	s.attView.Store(&nv)
	return nil
}

// ConfirmDismiss ends a wait that has nothing left to decide.
const ConfirmDismiss = "dismiss the S3 wait"

// ErrStillUnknown: a wait can't be dismissed while RustFS still has
// accounts or keys hardyd has no records of.
var ErrStillUnknown = errors.New("RustFS still has accounts or access keys HardlineOS has no records of: restore or remove them instead")

// Dismiss ends a wait when nothing unknown is left (review of #69, L1):
// on the right storage (the guard passes) RustFS must have no IAM user or
// access key hardyd has no records of right now. It never removes
// anything.
func (s *Service) Dismiss(ctx context.Context, confirm string) error {
	if strings.TrimSpace(confirm) != ConfirmDismiss {
		return s3.Invalid("type %q to confirm", ConfirmDismiss)
	}
	if !s.On(ctx) {
		return ErrOff
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if waiting, err := s.waitingLocked(ctx); err != nil {
		return err
	} else if !waiting {
		// Nothing waits; a marker left over has no wait to belong to.
		return s.saveMarkerLocked(ctx, nil)
	}
	root, err := s.root(ctx)
	if err != nil {
		return err
	}
	users, err := root.ListUsers(ctx)
	if err != nil {
		return err
	}
	rows, err := s.Store.Users(ctx)
	if err != nil {
		return err
	}
	if err := s.guardLocked(ctx, root, users, rows); err != nil {
		return err
	}
	u, err := s.unknownsLocked(ctx, root, users, rows)
	if err != nil {
		return err
	}
	if !u.listed {
		return errors.New("couldn't list every account's access keys; try again")
	}
	if u.any() {
		return ErrStillUnknown
	}
	return s.endWaitLocked(ctx)
}

// CleanUp deletes RustFS's IAM users and access keys hardyd has no
// records of, on an administrator's typed confirmation, when the
// reconcile wouldn't on its own (security re-review of #63, M-2). RustFS
// must be running on its mounted dataset.
func (s *Service) CleanUp(ctx context.Context, confirm string) (*ReconcileResult, error) {
	if strings.TrimSpace(confirm) != ConfirmCleanUp {
		return nil, s3.Invalid("type %q to confirm", ConfirmCleanUp)
	}
	if !s.On(ctx) {
		return nil, ErrOff
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var st s3.Status
	if err := s.Priv.Call(ctx, s3.OpStatus, nil, &st); err != nil {
		return nil, err
	}
	if !st.On || !st.Mounted || st.Active != "active" {
		return nil, s3.Invalid("S3 storage isn't running on its dataset; nothing was removed")
	}
	root, err := s.root(ctx)
	if err != nil {
		return nil, err
	}
	users, err := root.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.Store.Users(ctx)
	if err != nil {
		return nil, err
	}
	u, err := s.unknownsLocked(ctx, root, users, rows)
	if err != nil {
		return nil, err
	}
	res := &ReconcileResult{}
	s.removeLocked(ctx, root, u, res)
	if len(res.Errors) == 0 {
		// The administrator decided; a failed removal keeps the wait.
		if err := s.endWaitLocked(ctx); err != nil {
			return res, err
		}
	}
	return res, nil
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
	// DisabledUsers and DisabledKeys were turned off rather than removed
	// (not safe to remove on its own; an administrator decides).
	DisabledUsers int `json:"disabledUsers"`
	DisabledKeys  int `json:"disabledKeys"`
	// RemovedNames are the IAM users removed (for the audit).
	RemovedNames []string `json:"removedNames,omitempty"`
	Errors       []string `json:"errors"`
}

// Changed reports whether anything was changed.
func (r *ReconcileResult) Changed() bool {
	return r.RemovedUsers+r.RemovedKeys+r.DroppedKeys+r.DroppedBuckets+r.AdoptedBuckets+r.DisabledUsers+r.DisabledKeys > 0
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
		mu := s3.ManifestUser{ID: r.UserID, Limit: max(r.Limit, -1)}
		if a, ok := accts[r.UserID]; ok {
			mu.Principal = a.Principal
			if mu.Principal == "" {
				mu.Principal = a.Username
			}
			mu.Domain, mu.Anchor = a.Domain, a.Anchor
		}
		m.Users = append(m.Users, mu)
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

// NoteHeld raises or clears the alert about a restore that failed
// (Status.HeldReason).
func (s *Service) NoteHeld(ctx context.Context, reason string) {
	switch reason {
	case s3.HeldRestoreFailed:
		s.raise(ctx, "restore", "s3.restore", notify.SeverityCritical, "Restoring S3 storage failed",
			"The restore stopped half way and the data from before it couldn't be put back, so S3 storage stays stopped. Roll back to the hardyos-before-restore snapshot (Control Panel › S3 Storage › Snapshots), or restore again.")
	case s3.HeldRestoreUndone:
		s.raise(ctx, "restore", "s3.restore", notify.SeverityWarning, "Restoring S3 storage failed",
			"The restore stopped half way; the data from before it was put back and S3 storage starts again with it.")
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
