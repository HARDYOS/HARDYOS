package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"

	"github.com/hardyos/hardyos/daemon/internal/store"
)

// Passkeys and security keys (WebAuthn), decisions 540-549,
// docs/plans/passkeys.md. A passkey is a second factor wherever an
// authenticator code is (FactorPasskey), and, when its owner turns it on
// for that passkey, a sign-in on its own that counts as both factors, but
// only when the authenticator verified the person (PIN, fingerprint,
// face) at that sign-in.

// FactorPasskey is a passkey used as the second factor; FactorPasswordless
// a passkey that signed in on its own with user verification.
const (
	FactorPasskey      Factor = "passkey"
	FactorPasswordless Factor = "passkey_uv"
)

// Limits.
const (
	// MaxPasskeys per account.
	MaxPasskeys = 20
	// CeremonyTTL is how long a started registration or sign-in waits for
	// the browser's answer (the browser's own timeout is shorter).
	CeremonyTTL = 5 * time.Minute
	// passkeyTimeout is what the browser is told (milliseconds in the
	// options).
	passkeyTimeout = 3 * time.Minute
	maxCeremonies  = 5000
	// DiscoverPerSource passwordless ceremonies may wait per address (IPv6
	// per /64); a new one evicts that address's oldest.
	DiscoverPerSource = 10
	maxPasskeyName    = 64
	// MaxCredentialJSON bounds a browser's answer.
	MaxCredentialJSON = 64 << 10
)

// Errors.
var (
	ErrNoCeremony        = errors.New("this passkey request has expired; try again")
	ErrNoPasskey         = errors.New("this account has no passkey that works at this address")
	ErrPasskeyRejected   = errors.New("that passkey wasn't accepted")
	ErrPasskeyCloned     = errors.New("this passkey's counter went backwards, so it may have been copied; it has been turned off. Use another passkey, your authenticator app or a recovery code, and remove it in Security")
	ErrPasskeyNoUV       = errors.New("this passkey didn't check your PIN, fingerprint or face, so it can't sign in without your password; add it without that option, or use a passkey that can")
	ErrPasskeyName       = fmt.Errorf("give the passkey a name of 1-%d characters", maxPasskeyName)
	ErrTooManyPasskeys   = fmt.Errorf("an account can have at most %d passkeys; remove one first", MaxPasskeys)
	ErrTooManyCeremonies = errors.New("too many passkey requests are waiting; try again in a few minutes")
	ErrPasskeyNotFound   = errors.New("no such passkey")
	ErrPasskeyAnchor     = errors.New("this passkey belongs to an earlier owner of this account name; it no longer works")
	ErrAnchorUnknown     = errors.New("sign in with your password once before using a passkey without it")
	ErrLastFactor        = errors.New("administrators (and accounts that must use two-factor sign-in) must keep a second factor: set up an authenticator app or add another passkey before removing this one")
	// ErrPasskeyStale: a shared passkey is used only once the cluster
	// accepted the use (decision 555); this server can't reach it now.
	ErrPasskeyStale = errors.New("this server can't reach the rest of the cluster right now, so it can't be sure this passkey still works; sign in with your authenticator app, a recovery code or your password instead")
	// ErrPasskeyClusterDown: changes to shared passkeys are cluster-state
	// changes (decision 554).
	ErrPasskeyClusterDown = errors.New("this passkey works on every server of the cluster, so it can only be changed while this server reaches the cluster; try again in a moment")
	// ErrPasskeyChurn: too many passkey changes for one account (decision 559).
	ErrPasskeyChurn = errors.New("too many passkey changes for this account; wait a few minutes")
)

// ---- the cluster ------------------------------------------------------------------

// PasskeyCluster shares domain accounts' passkeys with the other members
// of a cluster under one base domain (decisions 550-559,
// docs/plans/cluster-passkeys.md). Every change it makes is committed to
// the cluster's replicated state before it returns. hardyd: package
// passkeysync; nil outside a cluster.
type PasskeyCluster interface {
	// Status is how sharing stands on this server.
	Status(ctx context.Context) ClusterPasskeyStatus
	// Sync brings this server's copies up to the state it has applied.
	Sync(ctx context.Context) error
	// Handle is the user handle anchor's shared passkeys are made with
	// (nil: none yet).
	Handle(anchor string) []byte
	// Fresh: this server holds a quorum lease now (a hint for offering
	// shared passkeys; Used is what decides).
	Fresh() bool
	Add(ctx context.Context, c ClusterCred) error
	Update(ctx context.Context, id []byte, anchor string, name *string, passwordless *bool) error
	// Remove removes some of anchor's passkeys; keepOne refuses
	// (ErrLastFactor) to remove the last usable one.
	Remove(ctx context.Context, anchor string, ids [][]byte, keepOne bool) error
	// Purge removes every passkey of anchor.
	Purge(ctx context.Context, anchor string) error
	// Used asks the cluster to accept a verified assertion: nil once it
	// did; ErrPasskeyCloned when the counter showed a copy (the passkey is
	// off everywhere now); ErrPasskeyStale when the cluster can't be
	// reached; ErrPasskeyRejected when the passkey is gone or not allowed.
	Used(ctx context.Context, id []byte, anchor string, count uint32, passwordless bool) error
}

// ClusterPasskeyStatus is how sharing stands on this server.
type ClusterPasskeyStatus struct {
	InCluster bool `json:"inCluster"`
	// Base is the cluster's shared base ("": not shared).
	Base string `json:"base"`
	// Taking: this server takes part (its own base is Base and its desktop
	// is registered under it).
	Taking bool `json:"taking"`
	// OwnBase is this server's own passkey base.
	OwnBase string `json:"ownBase"`
}

// ClusterCred is a shared passkey as this package sees it.
type ClusterCred struct {
	ID, Handle, PublicKey, AAGUID []byte
	Anchor                        string
	SignCount                     uint32
	Transports                    []string
	Format                        string
	Flags                         uint8
	RPID, Name                    string
	Passwordless                  bool
	Created                       time.Time
	LastUsed, CloneWarning        *time.Time
}

// SyncView is the shared passkeys this server should hold copies of.
type SyncView struct {
	// Active: this server takes part and Creds is what the cluster
	// shares; otherwise its copies are kept, dormant (decision 560).
	Active bool
	Creds  []ClusterCred
	// Gone reports positive evidence that a passkey left the cluster (it
	// was removed, or its anchor purged after it was made): only then
	// does a copy go. Nil: no evidence of anything.
	Gone func(id []byte, anchor string, created time.Time) bool
}

// Scopes of a passkey: on every cluster server, or this server only.
const (
	ScopeCluster = "cluster"
	ScopeServer  = "server"
)

// Why a passkey works on this server only.
const (
	ScopeLocalAccount  = "local_account"  // local accounts are each server's own
	ScopeNoCluster     = "no_cluster"     // this server isn't in a cluster
	ScopeNotShared     = "not_shared"     // the cluster doesn't share passkeys
	ScopeOtherBase     = "other_base"     // this server's base isn't the shared one
	ScopeOldBase       = "old_base"       // made for another base domain
	ScopeAnchorUnknown = "anchor_unknown" // sign in with the password once
	ScopePending       = "pending"        // being shared now
	// A shared passkey this server can't confirm with the cluster now
	// (scope cluster): it doesn't sign in here, but still counts as the
	// account's second factor (decision 560).
	ScopeDormant = "dormant"
)

// RP is where a ceremony runs: the relying party id (the base domain) and
// the one origin the browser is on (decision 542).
type RP struct {
	ID     string
	Origin string
	// Name is what authenticators show (HardlineOS and the server's name).
	Name string
}

func (r RP) valid() bool { return r.ID != "" && strings.HasPrefix(r.Origin, "https://") }

// Passkey is a registered passkey as people see it (never anything
// secret: there is nothing secret on the server's side).
type Passkey struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Passwordless bool   `json:"passwordless"`
	// UserVerified: the authenticator verified the person when it was
	// added (a passkey that didn't can't be passwordless).
	UserVerified bool `json:"userVerified"`
	// Synced: the passkey can be backed up or synced (a phone or password
	// manager passkey rather than a security key).
	Synced     bool       `json:"synced"`
	AAGUID     string     `json:"aaguid"`
	Transports []string   `json:"transports"`
	RPID       string     `json:"rpId"`
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
	LastUsedIP string     `json:"lastUsedIp"`
	// CloneWarningAt: its counter went backwards (it may have been copied)
	// and it no longer works.
	CloneWarningAt *time.Time `json:"cloneWarningAt"`
	// Scope: "cluster" (works on every server of the cluster, kept in the
	// cluster's state) or "server" (this server only), and why
	// (ScopeLocalAccount, …; decision 553).
	Scope       string `json:"scope"`
	ScopeReason string `json:"scopeReason,omitempty"`
}

// ---- ceremonies ------------------------------------------------------------------

// Ceremony is a started registration or sign-in waiting for the browser:
// the challenge (inside Session), who it is for, and where. It lives in
// memory only, for CeremonyTTL, and is used once (Take).
type Ceremony struct {
	Kind    string // "register", "login" (second factor), "discover" (passwordless)
	UserID  int64
	RP      RP
	Session webauthn.SessionData
	expires time.Time
	source  string
	// anchor is the account's directory anchor when a registration began:
	// it must still be the same when it finishes.
	anchor string
	// handle is the user handle a registration began with.
	handle []byte
}

// Ceremonies holds started ceremonies by key (what they are bound to: a
// sign-in challenge, a desktop session, a provider sign-in request).
type Ceremonies struct {
	mu  sync.Mutex
	m   map[string]*Ceremony
	Now func() time.Time
	// PerSource, when set, is how many ceremonies one source (an address,
	// IPv6 by /64) may have waiting: a new one evicts that source's
	// oldest. Evict makes a full store drop its oldest ceremony instead of
	// refusing. The passwordless store, which anyone can fill, has both
	// (decision 545).
	PerSource int
	Evict     bool
}

func (c *Ceremonies) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Put stores cer under key, replacing what was there.
func (c *Ceremonies) Put(key string, cer *Ceremony) error { return c.PutFrom(key, "", cer) }

// PutFrom is Put for a ceremony started by source (see PerSource).
func (c *Ceremonies) PutFrom(key, source string, cer *Ceremony) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]*Ceremony{}
	}
	now := c.now()
	for k, v := range c.m {
		if now.After(v.expires) {
			delete(c.m, k)
		}
	}
	delete(c.m, key)
	if c.PerSource > 0 && source != "" {
		for c.count(source) >= c.PerSource {
			c.evictOldest(source)
		}
	}
	if len(c.m) >= maxCeremonies {
		if !c.Evict {
			return ErrTooManyCeremonies
		}
		c.evictOldest("")
	}
	cer.source, cer.expires = source, now.Add(CeremonyTTL)
	c.m[key] = cer
	return nil
}

func (c *Ceremonies) count(source string) int {
	n := 0
	for _, v := range c.m {
		if v.source == source {
			n++
		}
	}
	return n
}

// evictOldest drops the ceremony that expires first (of source, or of
// anyone when source is "").
func (c *Ceremonies) evictOldest(source string) {
	oldest := ""
	for k, v := range c.m {
		if (source == "" || v.source == source) && (oldest == "" || v.expires.Before(c.m[oldest].expires)) {
			oldest = k
		}
	}
	delete(c.m, oldest)
}

// Take removes and returns the ceremony under key (nil: none, or
// expired). A ceremony is answered once, right or wrong: a replayed or
// second answer finds nothing.
func (c *Ceremonies) Take(key string) *Ceremony {
	c.mu.Lock()
	defer c.mu.Unlock()
	cer := c.m[key]
	delete(c.m, key)
	if cer == nil || c.now().After(cer.expires) {
		return nil
	}
	return cer
}

// DropUser forgets every ceremony of uid (passkeys removed, reset).
func (c *Ceremonies) DropUser(uid int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range c.m {
		if v.UserID == uid {
			delete(c.m, k)
		}
	}
}

// CeremonyKey names a ceremony by what it is bound to without keeping the
// token itself.
func CeremonyKey(kind, token string) string { return BindHash(kind, token) }

// ---- the service -----------------------------------------------------------------

// PasskeyEvent is something administrators should hear about.
type PasskeyEvent struct {
	UserID  int64
	Passkey string // its name
	Kind    string // "clone_warning"; "shared_clash" (Passkey: the credential id)
	IP      string
}

// Passkeys keeps accounts' passkeys.
type Passkeys struct {
	DB         *store.DB
	Ceremonies *Ceremonies
	// Discover holds passwordless ceremonies apart: anyone can start
	// those, so filling it up never blocks a second factor or a
	// registration (default: its own).
	Discover *Ceremonies
	// Anchor says which directory object a domain account row belongs to
	// now (hardyd: the sign-in provider). A passkey works only while that
	// is the one it was registered under (decision 541); nil: no domain
	// account's passkey works.
	Anchor IdentityAnchor
	// Notify hears about clone warnings (nil: nobody).
	Notify func(ctx context.Context, e PasskeyEvent)
	// Cluster shares domain accounts' passkeys across the cluster (nil:
	// every passkey is this server's own).
	Cluster PasskeyCluster
	// Actor names uid in ctx for the cluster log's entry of a use (nil:
	// ctx as it is).
	Actor func(ctx context.Context, uid int64) context.Context
	Now   func() time.Time

	once sync.Once
	// applyMu: one ApplySynced at a time; clashSeen (under it): shared
	// passkeys already reported for a clashing credential id.
	applyMu   sync.Mutex
	clashSeen map[string]bool
	// lim counts failed passkey answers per account and place (at home one
	// bucket, from outside per address), caps per account from outside
	// across addresses (decision 545).
	lim, caps *LoginLimiter
}

func (p *Passkeys) init() {
	p.once.Do(func() {
		if p.Ceremonies == nil {
			p.Ceremonies = &Ceremonies{}
		}
		if p.Discover == nil {
			p.Discover = &Ceremonies{Now: p.Ceremonies.Now, PerSource: DiscoverPerSource, Evict: true}
		}
		p.lim = &LoginLimiter{MaxFailures: 10, Window: 15 * time.Minute, Lockout: 15 * time.Minute}
		p.caps = &LoginLimiter{MaxFailures: 30, Window: 15 * time.Minute, Lockout: 15 * time.Minute}
	})
}

func (p *Passkeys) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// webAuthn is the library configured for one relying party and origin.
func (p *Passkeys) webAuthn(rp RP, uv protocol.UserVerificationRequirement) (*webauthn.WebAuthn, error) {
	if !rp.valid() {
		return nil, ErrNoPasskey
	}
	name := rp.Name
	if name == "" {
		name = "HardlineOS"
	}
	return webauthn.New(&webauthn.Config{
		RPID:                  rp.ID,
		RPDisplayName:         name,
		RPOrigins:             []string{rp.Origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: uv,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Timeout: passkeyTimeout, TimeoutUVD: passkeyTimeout},
			Registration: webauthn.TimeoutConfig{Timeout: passkeyTimeout, TimeoutUVD: passkeyTimeout},
		},
	})
}

// handle is uid's random user handle on this server, made the first time.
func (p *Passkeys) handle(ctx context.Context, uid int64) ([]byte, error) {
	var h []byte
	err := p.DB.QueryRowContext(ctx, `SELECT handle FROM user_webauthn_handles WHERE user_id = ?`, uid).Scan(&h)
	if err == nil {
		return h, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	h = make([]byte, 32)
	if _, err := rand.Read(h); err != nil {
		return nil, err
	}
	if _, err := p.DB.ExecContext(ctx, `INSERT INTO user_webauthn_handles (user_id, handle) VALUES (?, ?) ON CONFLICT(user_id) DO NOTHING`, uid, h); err != nil {
		return nil, err
	}
	err = p.DB.QueryRowContext(ctx, `SELECT handle FROM user_webauthn_handles WHERE user_id = ?`, uid).Scan(&h)
	return h, err
}

type pkRow struct {
	// anchor is the directory object the account belonged to when the
	// passkey was registered ('' for local accounts).
	anchor       string
	id           int64
	userID       int64
	credID, pub  []byte
	signCount    int64
	aaguid       []byte
	transports   string
	format       string
	flags        int64
	rpID, name   string
	passwordless bool
	created      string
	lastUsed     sql.NullString
	lastIP       string
	clone        sql.NullString
	// synced: this server's copy of a passkey kept in the cluster's state
	// (decision 553); changes to it are cluster-state changes.
	synced bool
	// handle is the user handle it was made with when that isn't the
	// account's handle here (nil: the account's).
	handle []byte
	// dormant: a copy this server can't confirm with the cluster now: it
	// never signs in but still counts as a second factor (decision 560).
	dormant bool
}

const pkCols = `id, user_id, credential_id, public_key, sign_count, aaguid, transports, attestation_format, flags, rp_id, name, passwordless, created_at, last_used_at, last_used_ip, clone_warning_at, anchor, synced, handle, dormant`

func scanPK(row interface{ Scan(...any) error }) (*pkRow, error) {
	var r pkRow
	err := row.Scan(&r.id, &r.userID, &r.credID, &r.pub, &r.signCount, &r.aaguid, &r.transports, &r.format, &r.flags,
		&r.rpID, &r.name, &r.passwordless, &r.created, &r.lastUsed, &r.lastIP, &r.clone, &r.anchor, &r.synced, &r.handle, &r.dormant)
	return &r, err
}

func (r *pkRow) credential() webauthn.Credential {
	var tr []protocol.AuthenticatorTransport
	var names []string
	_ = json.Unmarshal([]byte(r.transports), &names)
	for _, t := range names {
		tr = append(tr, protocol.AuthenticatorTransport(t))
	}
	return webauthn.Credential{
		ID: r.credID, PublicKey: r.pub, AttestationFormat: r.format, Transport: tr,
		Flags:         webauthn.CredentialFlagsFromMsgpByte(byte(r.flags)),
		Authenticator: webauthn.Authenticator{AAGUID: r.aaguid, SignCount: uint32(r.signCount)},
	}
}

func (r *pkRow) public() Passkey {
	f := webauthn.CredentialFlagsFromMsgpByte(byte(r.flags))
	var names []string
	_ = json.Unmarshal([]byte(r.transports), &names)
	if names == nil {
		names = []string{}
	}
	aa := ""
	if id, err := uuid.FromBytes(r.aaguid); err == nil && id != uuid.Nil {
		aa = id.String()
	}
	scope, reason := ScopeServer, ""
	if r.synced {
		scope = ScopeCluster
		if r.dormant {
			reason = ScopeDormant
		}
	}
	return Passkey{ScopeReason: reason, ID: r.id, Name: r.name, Passwordless: r.passwordless, UserVerified: f.UserVerified, Synced: f.BackupEligible,
		AAGUID: aa, Transports: names, RPID: r.rpID, CreatedAt: store.ParseTime(r.created), LastUsedAt: timePtr(r.lastUsed),
		LastUsedIP: r.lastIP, CloneWarningAt: timePtr(r.clone), Scope: scope}
}

// syncNow brings the cluster copies up to date (best effort: a server
// that can't is refused at the use itself).
func (p *Passkeys) syncNow(ctx context.Context) {
	if p.Cluster != nil {
		_ = p.Cluster.Sync(ctx)
	}
}

// scopeReason says why a passkey of uid that isn't shared works on this
// server only (decision 553).
func (p *Passkeys) scopeReason(ctx context.Context, uid int64, r *pkRow, st ClusterPasskeyStatus) string {
	var source string
	if err := p.DB.QueryRowContext(ctx, `SELECT source FROM users WHERE id = ?`, uid).Scan(&source); err != nil || source != SourceDomain {
		return ScopeLocalAccount
	}
	switch {
	case !st.InCluster:
		return ScopeNoCluster
	case st.Base == "":
		return ScopeNotShared
	case !st.Taking:
		return ScopeOtherBase
	case r.rpID != st.Base:
		return ScopeOldBase
	}
	if a, err := p.currentAnchor(ctx, uid); err != nil || a == "" || a != r.anchor {
		return ScopeAnchorUnknown
	}
	return ScopePending
}

// shares reports whether a new passkey of u at rp goes into the cluster's
// state: a domain account with a recorded anchor, on a server taking part
// under rp's base (decision 553).
func (p *Passkeys) shares(ctx context.Context, u *User, rp RP, anchor string) bool {
	if p.Cluster == nil || u.Source != SourceDomain || anchor == "" {
		return false
	}
	st := p.Cluster.Status(ctx)
	return st.Taking && st.Base == rp.ID
}

func (p *Passkeys) rows(ctx context.Context, uid int64) ([]*pkRow, error) {
	rows, err := p.DB.QueryContext(ctx, `SELECT `+pkCols+` FROM user_webauthn WHERE user_id = ? ORDER BY id`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*pkRow
	for rows.Next() {
		r, err := scanPK(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// List is uid's passkeys.
func (p *Passkeys) List(ctx context.Context, uid int64) ([]Passkey, error) {
	p.syncNow(ctx)
	rs, err := p.rows(ctx, uid)
	if err != nil {
		return nil, err
	}
	var st ClusterPasskeyStatus
	if p.Cluster != nil {
		st = p.Cluster.Status(ctx)
	}
	out := []Passkey{}
	for _, r := range rs {
		pk := r.public()
		if !r.synced {
			pk.ScopeReason = p.scopeReason(ctx, uid, r, st)
		}
		out = append(out, pk)
	}
	return out, nil
}

// passkeyCount is how many passkeys uid has (any relying party: one made
// under an old base domain still means the account has a second factor).
func passkeyCount(ctx context.Context, db *store.DB, uid int64) (int, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_webauthn WHERE user_id = ?`, uid).Scan(&n)
	return n, err
}

// Count is passkeyCount.
func (p *Passkeys) Count(ctx context.Context, uid int64) (int, error) {
	return passkeyCount(ctx, p.DB, uid)
}

// Usable reports how many of uid's passkeys work for rp (made for it and
// not turned off by a clone warning), and how many of those may sign in
// without the password.
func (p *Passkeys) Usable(ctx context.Context, uid int64, rpID string) (n, passwordless int, err error) {
	err = p.DB.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(passwordless), 0) FROM user_webauthn WHERE user_id = ? AND rp_id = ? AND clone_warning_at IS NULL AND dormant = 0`,
		uid, rpID).Scan(&n, &passwordless)
	return
}

// waUser is an account as the library sees it.
type waUser struct {
	handle      []byte
	name, label string
	creds       []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.handle }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.label }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// user loads u for rp: its handle and the passkeys made for rp that still
// work (all of them, for excluding on registration, when all is set).
func (p *Passkeys) user(ctx context.Context, u *User, rp RP, all bool) (*waUser, []*pkRow, error) {
	h, err := p.handle(ctx, u.ID)
	if err != nil {
		return nil, nil, err
	}
	rs, err := p.rows(ctx, u.ID)
	if err != nil {
		return nil, nil, err
	}
	wu := &waUser{handle: h, name: u.IdentityPrincipal(), label: u.DisplayName}
	if wu.label == "" {
		wu.label = wu.name
	}
	if rp.Name != "" && rp.Name != "HardlineOS" && rp.Name != "HardyOS" {
		// Which server, in the authenticator's list (decision 543). Names
		// from before the rename (decision 570) lose their prefix too.
		wu.label += " · " + strings.TrimPrefix(strings.TrimPrefix(rp.Name, "HardlineOS "), "HardyOS ")
	}
	var used []*pkRow
	for _, r := range rs {
		if r.rpID != rp.ID || (!all && (r.clone.Valid || r.dormant)) {
			continue
		}
		wu.creds = append(wu.creds, r.credential())
		used = append(used, r)
	}
	return wu, used, nil
}

// options is the publicKey member the browser passes to
// navigator.credentials.create/get, as JSON.
func options(v any) (json.RawMessage, error) {
	b, err := json.Marshal(v)
	return json.RawMessage(b), err
}

// BeginRegistration starts adding a passkey for u at rp, bound to key.
func (p *Passkeys) BeginRegistration(ctx context.Context, u *User, rp RP, key string) (json.RawMessage, error) {
	p.init()
	p.syncNow(ctx)
	if n, err := p.Count(ctx, u.ID); err != nil {
		return nil, err
	} else if n >= MaxPasskeys {
		return nil, ErrTooManyPasskeys
	}
	wa, err := p.webAuthn(rp, protocol.VerificationPreferred)
	if err != nil {
		return nil, err
	}
	wu, _, err := p.user(ctx, u, rp, true)
	if err != nil {
		return nil, err
	}
	anchor, err := p.currentAnchor(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	if p.shares(ctx, u, rp, anchor) {
		// One handle per account across the cluster, so the passkey's user
		// handle is the same wherever it's used (decision 553).
		if h := p.Cluster.Handle(anchor); len(h) > 0 {
			wu.handle = h
		}
	}
	creation, sess, err := wa.BeginRegistration(wu, webauthn.WithExclusions(webauthn.Credentials(wu.creds).CredentialDescriptors()),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation))
	if err != nil {
		return nil, err
	}
	if err := p.Ceremonies.Put(key, &Ceremony{Kind: "register", UserID: u.ID, RP: rp, Session: *sess, anchor: anchor, handle: wu.handle}); err != nil {
		return nil, err
	}
	return options(creation.Response)
}

// CleanPasskeyName checks a passkey's name.
func CleanPasskeyName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len([]rune(name)) > maxPasskeyName {
		return "", ErrPasskeyName
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", ErrPasskeyName
		}
	}
	return name, nil
}

func (p *Passkeys) take(key, kind string, uid int64, rp RP) (*Ceremony, error) {
	store := p.Ceremonies
	if kind == "discover" {
		store = p.Discover
	}
	cer := store.Take(key)
	if cer == nil || cer.Kind != kind || (uid != 0 && cer.UserID != uid) || cer.RP != rp {
		return nil, ErrNoCeremony
	}
	return cer, nil
}

// FinishRegistration checks the browser's answer to the registration
// bound to key and keeps the passkey. passwordless asks for it to sign in
// on its own, which needs user verification now.
func (p *Passkeys) FinishRegistration(ctx context.Context, u *User, rp RP, key string, answer []byte, name string, passwordless bool) (*Passkey, error) {
	p.init()
	name, err := CleanPasskeyName(name)
	if err != nil {
		return nil, err
	}
	cer, err := p.take(key, "register", u.ID, rp)
	if err != nil {
		return nil, err
	}
	if len(answer) == 0 || len(answer) > MaxCredentialJSON {
		return nil, ErrPasskeyRejected
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(answer)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrPasskeyRejected, protoDetail(err))
	}
	wa, err := p.webAuthn(rp, protocol.VerificationPreferred)
	if err != nil {
		return nil, err
	}
	wu, _, err := p.user(ctx, u, rp, true)
	if err != nil {
		return nil, err
	}
	if len(cer.handle) > 0 {
		wu.handle = cer.handle
	}
	cred, err := wa.CreateCredential(wu, cer.Session, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrPasskeyRejected, protoDetail(err))
	}
	if passwordless && !cred.Flags.UserVerified {
		return nil, ErrPasskeyNoUV
	}
	// Under the account's factor lock: a re-anchoring (which removes the
	// previous owner's factors) can't happen between this check and the
	// insert, and a registration begun under another anchor is refused.
	unlock := lockFactors(u.ID)
	defer unlock()
	anchor, err := p.currentAnchor(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	if anchor != cer.anchor {
		return nil, ErrPasskeyAnchor
	}
	var tr []string
	for _, t := range cred.Transport {
		tr = append(tr, string(t))
	}
	if tr == nil {
		tr = []string{}
	}
	trJSON, _ := json.Marshal(tr)
	if p.shares(ctx, u, rp, anchor) {
		// A domain account's passkey under the shared base goes into the
		// cluster's state; this server's copy appears once it's committed
		// (decision 554).
		if n, err := p.Count(ctx, u.ID); err != nil {
			return nil, err
		} else if n >= MaxPasskeys {
			return nil, ErrTooManyPasskeys
		}
		err := p.Cluster.Add(ctx, ClusterCred{ID: cred.ID, Anchor: anchor, Handle: wu.handle, PublicKey: cred.PublicKey,
			SignCount: cred.Authenticator.SignCount, AAGUID: cred.Authenticator.AAGUID, Transports: tr, Format: cred.AttestationFormat,
			Flags: cred.Flags.MsgpByte(), RPID: rp.ID, Name: name, Passwordless: passwordless})
		if err != nil {
			return nil, err
		}
		if err := p.Cluster.Sync(ctx); err != nil {
			return nil, err
		}
		return p.byCredential(ctx, u.ID, cred.ID)
	}
	var own []byte // the handle when it isn't the account's here
	if acct, err := p.handle(ctx, u.ID); err != nil {
		return nil, err
	} else if !bytes.Equal(acct, wu.handle) {
		own = wu.handle
	}
	tx, err := p.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_webauthn WHERE user_id = ?`, u.ID).Scan(&n); err != nil {
		return nil, err
	}
	if n >= MaxPasskeys {
		return nil, ErrTooManyPasskeys
	}
	now := store.FormatTime(p.now())
	res, err := tx.ExecContext(ctx, `INSERT INTO user_webauthn (user_id, credential_id, public_key, sign_count, aaguid, transports, attestation_format, flags, rp_id, name, passwordless, created_at, anchor, handle)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(credential_id) DO NOTHING`,
		u.ID, cred.ID, cred.PublicKey, int64(cred.Authenticator.SignCount), cred.Authenticator.AAGUID, string(trJSON), cred.AttestationFormat,
		int64(cred.Flags.MsgpByte()), rp.ID, name, passwordless, now, anchor, own)
	if err != nil {
		return nil, err
	}
	if k, _ := res.RowsAffected(); k != 1 {
		// The same credential id already belongs to someone: refused.
		return nil, fmt.Errorf("%w: this passkey is already registered", ErrPasskeyRejected)
	}
	id, _ := res.LastInsertId()
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return p.Get(ctx, u.ID, id)
}

// Get is one of uid's passkeys.
func (p *Passkeys) Get(ctx context.Context, uid, id int64) (*Passkey, error) {
	r, err := p.row(ctx, uid, id)
	if err != nil {
		return nil, err
	}
	pk := r.public()
	return &pk, nil
}

func (p *Passkeys) row(ctx context.Context, uid, id int64) (*pkRow, error) {
	r, err := scanPK(p.DB.QueryRowContext(ctx, `SELECT `+pkCols+` FROM user_webauthn WHERE user_id = ? AND id = ?`, uid, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPasskeyNotFound
	}
	return r, err
}

// byCredential is uid's passkey with that credential id.
func (p *Passkeys) byCredential(ctx context.Context, uid int64, credID []byte) (*Passkey, error) {
	r, err := scanPK(p.DB.QueryRowContext(ctx, `SELECT `+pkCols+` FROM user_webauthn WHERE user_id = ? AND credential_id = ?`, uid, credID))
	if errors.Is(err, sql.ErrNoRows) {
		// Committed, but this server's copy isn't there (its anchor
		// changed meanwhile): it isn't this account's here.
		return nil, ErrPasskeyNotFound
	}
	if err != nil {
		return nil, err
	}
	pk := r.public()
	return &pk, nil
}

// BeginLogin starts using a passkey as u's second factor at rp, bound to
// key. ErrNoPasskey when u has none that works there.
func (p *Passkeys) BeginLogin(ctx context.Context, u *User, rp RP, key string) (json.RawMessage, error) {
	p.init()
	p.syncNow(ctx)
	wa, err := p.webAuthn(rp, protocol.VerificationPreferred)
	if err != nil {
		return nil, err
	}
	wu, used, err := p.user(ctx, u, rp, false)
	if err != nil {
		return nil, err
	}
	if p.Cluster != nil && !p.Cluster.Fresh() {
		// Shared passkeys work only once the cluster accepts the use: not
		// offered while this server can't reach it (decision 555).
		var keep []webauthn.Credential
		stale := false
		for i, r := range used {
			if r.synced {
				stale = true
				continue
			}
			keep = append(keep, wu.creds[i])
		}
		wu.creds = keep
		if stale && len(keep) == 0 {
			return nil, ErrPasskeyStale
		}
	}
	if len(wu.creds) == 0 {
		// Only dormant copies here (decision 560): the person is told to
		// use another way, as when the cluster can't be reached.
		var dormant int
		if err := p.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_webauthn WHERE user_id = ? AND rp_id = ? AND dormant = 1 AND clone_warning_at IS NULL`,
			u.ID, rp.ID).Scan(&dormant); err != nil {
			return nil, err
		}
		if dormant > 0 {
			return nil, ErrPasskeyStale
		}
		return nil, ErrNoPasskey
	}
	assertion, sess, err := wa.BeginLogin(wu)
	if err != nil {
		return nil, err
	}
	if err := p.Ceremonies.Put(key, &Ceremony{Kind: "login", UserID: u.ID, RP: rp, Session: *sess}); err != nil {
		return nil, err
	}
	return options(assertion.Response)
}

// FinishLogin checks the answer to the second-factor ceremony bound to
// key. Failures count per account and place (decision 545).
func (p *Passkeys) FinishLogin(ctx context.Context, u *User, rp RP, key string, answer []byte, o Origin) (*Passkey, error) {
	p.init()
	bucket := o.bucket("mfa-pk", u.ID)
	capKey := ""
	if o.Outside {
		capKey = "mfa-pk:" + strconv.FormatInt(u.ID, 10) + ":out-all"
		if ok, wait := p.caps.Try(capKey); !ok {
			return nil, &CodeRateLimited{Wait: wait}
		}
	}
	if ok, wait := p.lim.Try(bucket); !ok {
		return nil, &CodeRateLimited{Wait: wait}
	}
	cer, err := p.take(key, "login", u.ID, rp)
	if err != nil {
		return nil, err
	}
	parsed, err := parseAssertion(answer)
	if err != nil {
		return nil, err
	}
	wa, err := p.webAuthn(rp, protocol.VerificationPreferred)
	if err != nil {
		return nil, err
	}
	wu, used, err := p.user(ctx, u, rp, false)
	if err != nil {
		return nil, err
	}
	// The ceremony offered only some of them (shared ones left out while
	// the cluster can't be reached): the same set is checked.
	allowed := map[string]bool{}
	for _, d := range cer.Session.AllowedCredentialIDs {
		allowed[string(d)] = true
	}
	var creds []webauthn.Credential
	var rows []*pkRow
	for i, r := range used {
		if allowed[string(r.credID)] {
			creds, rows = append(creds, wu.creds[i]), append(rows, r)
		}
	}
	wu.creds = creds
	sess := cer.Session
	for _, r := range rows {
		if bytes.Equal(r.credID, parsed.RawID) && len(r.handle) > 0 {
			// Made with another handle (on another member, or kept after
			// leaving the cluster): its assertion carries that one.
			wu.handle, sess.UserID = r.handle, r.handle
		}
	}
	cred, err := wa.ValidateLogin(wu, sess, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrPasskeyRejected, protoDetail(err))
	}
	pk, err := p.used(ctx, u.ID, rows, cred, o, false)
	if err != nil {
		return nil, err
	}
	p.lim.Succeed(bucket)
	if capKey != "" {
		p.caps.Succeed(capKey)
	}
	return pk, nil
}

func parseAssertion(answer []byte) (*protocol.ParsedCredentialAssertionData, error) {
	if len(answer) == 0 || len(answer) > MaxCredentialJSON {
		return nil, ErrPasskeyRejected
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(answer)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrPasskeyRejected, protoDetail(err))
	}
	return parsed, nil
}

// used records a successful use: the new counter (compare-and-set, so two
// answers racing with the same counter can't both win), when and from
// where. A counter that didn't go up (other than authenticators that
// always send 0) marks a clone warning and refuses the passkey from then
// on (decision 541).
func (p *Passkeys) used(ctx context.Context, uid int64, rows []*pkRow, cred *webauthn.Credential, o Origin, passwordless bool) (*Passkey, error) {
	var row *pkRow
	for _, r := range rows {
		if bytes.Equal(r.credID, cred.ID) {
			row = r
		}
	}
	if row == nil {
		return nil, ErrPasskeyRejected
	}
	// The account must still be the directory object the passkey was
	// registered under: a name given to someone else never inherits it,
	// even if removing the old passkeys didn't happen yet.
	anchor, err := p.currentAnchor(ctx, uid)
	if err != nil {
		return nil, err
	}
	if row.anchor != anchor {
		return nil, ErrPasskeyAnchor
	}
	now := store.FormatTime(p.now())
	if row.synced {
		return p.usedShared(ctx, uid, row, cred, o, passwordless, now)
	}
	if cred.Authenticator.CloneWarning {
		_, _ = p.DB.ExecContext(ctx, `UPDATE user_webauthn SET clone_warning_at = ? WHERE id = ? AND clone_warning_at IS NULL`, now, row.id)
		if p.Notify != nil {
			p.Notify(context.WithoutCancel(ctx), PasskeyEvent{UserID: uid, Passkey: row.name, Kind: "clone_warning", IP: o.IP})
		}
		return nil, ErrPasskeyCloned
	}
	res, err := p.DB.ExecContext(ctx, `UPDATE user_webauthn SET sign_count = ?, last_used_at = ?, last_used_ip = ? WHERE id = ? AND sign_count = ? AND clone_warning_at IS NULL AND anchor = ?`,
		int64(cred.Authenticator.SignCount), now, clip(o.IP, 64), row.id, row.signCount, anchor)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, ErrPasskeyRejected
	}
	return p.Get(ctx, uid, row.id)
}

// BeginDiscoverable starts a passwordless sign-in at rp (no account yet:
// the authenticator offers its passkeys for rp), bound to key. User
// verification is required.
func (p *Passkeys) BeginDiscoverable(rp RP, key, source string) (json.RawMessage, error) {
	p.init()
	wa, err := p.webAuthn(rp, protocol.VerificationRequired)
	if err != nil {
		return nil, err
	}
	assertion, sess, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, err
	}
	if err := p.Discover.PutFrom(key, AddrKey(source), &Ceremony{Kind: "discover", RP: rp, Session: *sess}); err != nil {
		return nil, err
	}
	return options(assertion.Response)
}

// FinishDiscoverable checks a passwordless answer and returns whose it
// is. The passkey must be one its owner allowed to sign in on its own,
// its user handle must be that account's, and the authenticator must have
// verified the person (the library refuses an answer without the UV flag
// when verification is required; it's checked here again).
func (p *Passkeys) FinishDiscoverable(ctx context.Context, rp RP, key string, answer []byte, o Origin) (int64, *Passkey, error) {
	p.init()
	cer, err := p.take(key, "discover", 0, rp)
	if err != nil {
		return 0, nil, err
	}
	parsed, err := parseAssertion(answer)
	if err != nil {
		return 0, nil, err
	}
	if !parsed.Response.AuthenticatorData.Flags.UserVerified() {
		return 0, nil, ErrPasskeyNoUV
	}
	wa, err := p.webAuthn(rp, protocol.VerificationRequired)
	if err != nil {
		return 0, nil, err
	}
	p.syncNow(ctx)
	var owner int64
	var rows []*pkRow
	dormant := false
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		r, err := scanPK(p.DB.QueryRowContext(ctx, `SELECT `+pkCols+` FROM user_webauthn WHERE credential_id = ?`, rawID))
		if err != nil || r.rpID != rp.ID || !r.passwordless || r.clone.Valid {
			return nil, ErrPasskeyRejected
		}
		if r.dormant {
			// Not confirmed by the cluster now (decision 560).
			dormant = true
			return nil, ErrPasskeyStale
		}
		h := r.handle // made with its own handle (another member's)
		if len(h) == 0 {
			if err := p.DB.QueryRowContext(ctx, `SELECT handle FROM user_webauthn_handles WHERE user_id = ?`, r.userID).Scan(&h); err != nil {
				return nil, ErrPasskeyRejected
			}
		}
		if len(userHandle) == 0 || !bytes.Equal(h, userHandle) {
			return nil, ErrPasskeyRejected
		}
		owner, rows = r.userID, []*pkRow{r}
		return &waUser{handle: h, creds: []webauthn.Credential{r.credential()}}, nil
	}
	_, cred, err := wa.ValidatePasskeyLogin(handler, cer.Session, parsed)
	if err != nil {
		if dormant {
			return 0, nil, ErrPasskeyStale
		}
		return 0, nil, fmt.Errorf("%w: %s", ErrPasskeyRejected, protoDetail(err))
	}
	if !cred.Flags.UserVerified {
		return 0, nil, ErrPasskeyNoUV
	}
	pk, err := p.used(ctx, owner, rows, cred, o, true)
	if err != nil {
		return 0, nil, err
	}
	return owner, pk, nil
}

// Update renames a passkey or changes whether it may sign in on its own
// (only one whose authenticator verified the person when it was added).
func (p *Passkeys) Update(ctx context.Context, uid, id int64, name *string, passwordless *bool) (*Passkey, error) {
	r, err := p.row(ctx, uid, id)
	if err != nil {
		return nil, err
	}
	pk := r.public()
	if name != nil {
		n, err := CleanPasskeyName(*name)
		if err != nil {
			return nil, err
		}
		name = &n
	}
	if passwordless != nil && *passwordless && !pk.UserVerified {
		return nil, ErrPasskeyNoUV
	}
	if r.synced {
		// A cluster-state change, committed before it counts (decision 554);
		// a dormant copy can't be changed until the cluster confirms it
		// again (decision 560).
		if r.dormant {
			return nil, ErrPasskeyClusterDown
		}
		if err := p.clusterReady(); err != nil {
			return nil, err
		}
		if err := p.Cluster.Update(ctx, r.credID, r.anchor, name, passwordless); err != nil {
			return nil, err
		}
		if err := p.Cluster.Sync(ctx); err != nil {
			return nil, err
		}
		return p.byCredential(ctx, uid, r.credID)
	}
	if name != nil {
		n := *name
		if _, err := p.DB.ExecContext(ctx, `UPDATE user_webauthn SET name = ? WHERE user_id = ? AND id = ? AND synced = 0`, n, uid, id); err != nil {
			return nil, err
		}
	}
	if passwordless != nil {
		if *passwordless && !pk.UserVerified {
			return nil, ErrPasskeyNoUV
		}
		if _, err := p.DB.ExecContext(ctx, `UPDATE user_webauthn SET passwordless = ? WHERE user_id = ? AND id = ? AND synced = 0`, *passwordless, uid, id); err != nil {
			return nil, err
		}
	}
	return p.Get(ctx, uid, id)
}

// Remove deletes one of uid's passkeys (an administrator's removal: a
// shared one goes from every server, committed first; decision 554).
func (p *Passkeys) Remove(ctx context.Context, uid, id int64) error {
	r, err := p.row(ctx, uid, id)
	if err != nil {
		return err
	}
	if r.synced && !r.dormant {
		if err := p.clusterReady(); err != nil {
			return err
		}
		if err := p.Cluster.Remove(ctx, r.anchor, [][]byte{r.credID}, false); err != nil {
			return err
		}
		return p.Cluster.Sync(ctx)
	}
	return immediateTx(ctx, p.DB, func(q txConn) error { return deleteLocal(ctx, q, r, p.now(), false, true) })
}

// deleteLocal deletes a passkey of this server's own, or a dormant copy:
// that one is remembered (never copied here again) and removed from the
// cluster once it can be (decision 560). admin: an administrator's removal
// of the passkey everywhere (Remove), whose keepOne replaces a pending
// one's; a person's own removal only ever adds keep-one (decision 560).
func deleteLocal(ctx context.Context, q txConn, r *pkRow, now time.Time, keepOne, admin bool) error {
	if r.synced {
		// One record per credential id and anchor; a new removal of the
		// same pair pends again with what is known now.
		keep := "MAX(keep_one, excluded.keep_one)"
		if admin {
			keep = "excluded.keep_one"
		}
		if _, err := q.ExecContext(ctx, `INSERT INTO passkey_sync_removed (credential_id, anchor, passkey_created, keep_one, created_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (credential_id, anchor) DO UPDATE SET passkey_created = excluded.passkey_created, keep_one = `+keep+`, done = 0, created_at = excluded.created_at`,
			r.credID, r.anchor, r.created, keepOne, store.FormatTime(now)); err != nil {
			return err
		}
	}
	res, err := q.ExecContext(ctx, `DELETE FROM user_webauthn WHERE user_id = ? AND id = ? AND (synced = 0 OR dormant = 1)`, r.userID, r.id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrPasskeyNotFound
	}
	return nil
}

// RemoveAll deletes every passkey of uid and returns how many. A domain
// account's shared passkeys go from every server first (decision 554).
func (p *Passkeys) RemoveAll(ctx context.Context, uid int64) (int, error) {
	n, err := p.Count(ctx, uid)
	if err != nil {
		return 0, err
	}
	if err := p.PurgeUser(ctx, uid); err != nil {
		return 0, err
	}
	if _, err := p.DB.ExecContext(ctx, `DELETE FROM user_webauthn WHERE user_id = ?`, uid); err != nil {
		return 0, err
	}
	return n, nil
}

// protoDetail is the library's reason, short, for the audit log.
func protoDetail(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) && pe.Details != "" {
		return clip(pe.Details, 160)
	}
	return clip(err.Error(), 160)
}

// ---- keeping a second factor ---------------------------------------------------------

// factorLocks serialize changes to one account's second factors (turning
// the authenticator off, removing a passkey), so two requests can't each
// see the other's factor and remove both (decision 544).
var factorLocks sync.Map // user id -> *sync.Mutex

// LockFactors takes the account's factor lock (released by calling the
// returned function). Order: the lock first, then any transaction.
func LockFactors(uid int64) func() { return lockFactors(uid) }

func lockFactors(uid int64) func() {
	v, _ := factorLocks.LoadOrStore(uid, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// usablePasskeys counts uid's passkeys that work for rpID (made for it and
// not turned off by a clone warning), other than except. No relying party
// ("") means none work.
func usablePasskeys(ctx context.Context, q rowQuerier, uid int64, rpID string, except int64) (int, error) {
	if rpID == "" {
		return 0, nil
	}
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_webauthn WHERE user_id = ? AND rp_id = ? AND clone_warning_at IS NULL AND dormant = 0 AND id != ?`,
		uid, rpID, except).Scan(&n)
	return n, err
}

// RemoveKeepingFactor removes one of u's passkeys. For an administrator it
// refuses (ErrLastFactor) unless a second factor that works is left: an
// authenticator app, or another passkey usable for rpID ("" where no
// relying party is available). Check and delete run under the account's
// factor lock, in one transaction.
func (p *Passkeys) RemoveKeepingFactor(ctx context.Context, u *User, id int64, rpID string) error {
	unlock := lockFactors(u.ID)
	defer unlock()
	r, err := p.row(ctx, u.ID, id)
	if err != nil {
		return err
	}
	if r.synced && !r.dormant {
		return p.removeShared(ctx, u, r, rpID)
	}
	return immediateTx(ctx, p.DB, func(q txConn) error {
		keepOne := false
		if MustKeepFactor(ctx, q, u) {
			var totp int
			if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND enabled_at IS NOT NULL AND secret IS NOT NULL`, u.ID).Scan(&totp); err != nil {
				return err
			}
			n, err := usablePasskeys(ctx, q, u.ID, rpID, id)
			if err != nil {
				return err
			}
			if totp == 0 && n == 0 {
				return ErrLastFactor
			}
			// A dormant copy's removal reaches the cluster later: there it
			// keeps the administrator one shared passkey unless an
			// authenticator app or a passkey of this server's own is left
			// (as removeShared, decision 556).
			if r.synced && totp == 0 {
				var own int
				if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_webauthn WHERE user_id = ? AND rp_id = ? AND clone_warning_at IS NULL AND synced = 0`,
					u.ID, rpID).Scan(&own); err != nil {
					return err
				}
				keepOne = own == 0
			}
		}
		return deleteLocal(ctx, q, r, p.now(), keepOne, false)
	})
}

// TxConn is what ImmediateTx's function runs its statements on.
type TxConn = txConn

// ImmediateTx is immediateTx for other packages (the sign-in provider's
// re-anchoring).
func ImmediateTx(ctx context.Context, db *store.DB, f func(q TxConn) error) error {
	return immediateTx(ctx, db, f)
}

// txConn is what immediateTx's function runs its statements on.
type txConn interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// immediateTx runs f in a BEGIN IMMEDIATE transaction on a connection of
// its own: the write lock is taken before f reads, so a check can't go
// stale under another process's write, and a busy database waits for
// busy_timeout instead of failing a deferred transaction's upgrade.
func immediateTx(ctx context.Context, db *store.DB, f func(q txConn) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	if err := f(conn); err != nil {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`)
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`)
		return err
	}
	return nil
}

// UsableExcept is usablePasskeys for callers outside the package.
func (p *Passkeys) UsableExcept(ctx context.Context, uid int64, rpID string, except int64) (int, error) {
	return usablePasskeys(ctx, p.DB, uid, rpID, except)
}

// LosingAccount is an account whose only working second factors are
// passkeys that would stop working (the relying party changes or goes):
// it keeps its recovery codes.
type LosingAccount struct {
	UserID            int64  `json:"userId"`
	Username          string `json:"username"`
	Passkeys          int    `json:"passkeys"`
	RecoveryCodesLeft int    `json:"recoveryCodesLeft"`
}

// LosingAccounts lists the accounts without an authenticator app that have
// passkeys working for fromRP and none for toRP ("" when passkeys would
// work nowhere).
func (p *Passkeys) LosingAccounts(ctx context.Context, fromRP, toRP string) ([]LosingAccount, error) {
	out := []LosingAccount{}
	if fromRP == "" || fromRP == toRP {
		return out, nil
	}
	rows, err := p.DB.QueryContext(ctx, `SELECT u.id, u.username, COUNT(w.id),
		(SELECT COUNT(*) FROM user_recovery_codes rc WHERE rc.user_id = u.id AND rc.used_at IS NULL)
		FROM users u JOIN user_webauthn w ON w.user_id = u.id AND w.rp_id = ? AND w.clone_warning_at IS NULL AND w.dormant = 0
		WHERE NOT EXISTS (SELECT 1 FROM user_totp t WHERE t.user_id = u.id AND t.enabled_at IS NOT NULL AND t.secret IS NOT NULL)
		  AND NOT EXISTS (SELECT 1 FROM user_webauthn w2 WHERE w2.user_id = u.id AND w2.rp_id = ? AND w2.clone_warning_at IS NULL AND w2.dormant = 0)
		GROUP BY u.id ORDER BY u.username`, fromRP, toRP)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a LosingAccount
		if err := rows.Scan(&a.UserID, &a.Username, &a.Passkeys, &a.RecoveryCodesLeft); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// currentAnchor is the directory object uid's row belongs to now: ” for
// a local account; for a domain account the anchor recorded for it, and
// ErrAnchorUnknown when none is (or nothing records anchors).
func (p *Passkeys) currentAnchor(ctx context.Context, uid int64) (string, error) {
	var source string
	if err := p.DB.QueryRowContext(ctx, `SELECT source FROM users WHERE id = ?`, uid).Scan(&source); err != nil {
		return "", err
	}
	if source != SourceDomain {
		return "", nil
	}
	if p.Anchor == nil {
		return "", ErrAnchorUnknown
	}
	a, err := p.Anchor.RecordedAnchor(ctx, uid)
	if err != nil {
		return "", err
	}
	if a == "" {
		return "", ErrAnchorUnknown
	}
	return a, nil
}
