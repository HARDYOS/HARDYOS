package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/auth/webauthntest"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

var (
	testRP  = RP{ID: "home.example.net", Origin: "https://nas.home.example.net", Name: "HardlineOS (nas)"}
	testSSO = RP{ID: "home.example.net", Origin: "https://sso.home.example.net", Name: "HardlineOS (nas)"}
)

type pkFixture struct {
	*mfaFixture
	p  *Passkeys
	a  *webauthntest.Authenticator
	ev []PasskeyEvent
}

func newPK(t *testing.T) *pkFixture {
	t.Helper()
	f := &pkFixture{mfaFixture: newMFA(t), a: webauthntest.New()}
	f.p = &Passkeys{DB: f.m.DB, Now: func() time.Time { return f.now },
		Notify: func(_ context.Context, e PasskeyEvent) { f.ev = append(f.ev, e) }}
	return f
}

// register adds a passkey for u at rp with authenticator a.
func (f *pkFixture) register(t *testing.T, u *User, rp RP, a *webauthntest.Authenticator, passwordless bool) *Passkey {
	t.Helper()
	ctx := context.Background()
	opts, err := f.p.BeginRegistration(ctx, u, rp, "reg:1")
	if err != nil {
		t.Fatal(err)
	}
	ans, err := a.Create(opts, rp.Origin)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := f.p.FinishRegistration(ctx, u, rp, "reg:1", ans, "Phone", passwordless)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func TestPasskeyRegisterAndSecondFactor(t *testing.T) {
	f := newPK(t)
	ctx := context.Background()
	opts, err := f.p.BeginRegistration(ctx, f.u, testRP, "reg:1")
	if err != nil {
		t.Fatal(err)
	}
	var o map[string]any
	_ = json.Unmarshal(opts, &o)
	if o["attestation"] != "none" {
		t.Errorf("attestation %v", o["attestation"])
	}
	if sel, _ := o["authenticatorSelection"].(map[string]any); sel["userVerification"] != "preferred" || sel["residentKey"] != "preferred" {
		t.Errorf("selection %v", sel)
	}
	if rp, _ := o["rp"].(map[string]any); rp["id"] != "home.example.net" {
		t.Errorf("rp %v", rp)
	}
	ans, _ := f.a.Create(opts, testRP.Origin)
	// Bound to its key, its user and its origin.
	if _, err := f.p.FinishRegistration(ctx, f.adm, testRP, "reg:1", ans, "Phone", false); !errors.Is(err, ErrNoCeremony) {
		t.Fatalf("another account finished it: %v", err)
	}
	// Taken once: the ceremony is gone even after a wrong answer.
	if _, err := f.p.FinishRegistration(ctx, f.u, testRP, "reg:1", ans, "Phone", false); !errors.Is(err, ErrNoCeremony) {
		t.Fatalf("second answer: %v", err)
	}
	pk := f.register(t, f.u, testRP, f.a, false)
	if !pk.UserVerified || pk.RPID != "home.example.net" || pk.Name != "Phone" || len(pk.Transports) != 2 || pk.AAGUID == "" {
		t.Errorf("passkey %+v", pk)
	}
	// It is a second factor now: the policy sees it.
	if need, _ := f.m.Requirement(ctx, f.u, true); need != NeedCode {
		t.Errorf("need %q", need)
	}
	if ok, _ := f.m.PasswordAllowed(ctx, f.u, false); ok {
		t.Error("own password still allowed for services after a passkey")
	}
	st, _ := f.m.Status(ctx, f.u)
	if !st.Active || st.Enabled || st.Passkeys != 1 {
		t.Errorf("status %+v", st)
	}
	// Using it.
	opts, err = f.p.BeginLogin(ctx, f.u, testRP, "login:1")
	if err != nil {
		t.Fatal(err)
	}
	ans, _ = f.a.Get(opts, testRP.Origin)
	got, err := f.p.FinishLogin(ctx, f.u, testRP, "login:1", ans, away)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastUsedAt == nil || got.LastUsedIP != away.IP {
		t.Errorf("use not recorded: %+v", got)
	}
	// The same answer again (replay): its challenge is gone.
	if _, err := f.p.FinishLogin(ctx, f.u, testRP, "login:1", ans, away); !errors.Is(err, ErrNoCeremony) {
		t.Fatalf("replay: %v", err)
	}
	// A replay against a fresh challenge fails on the challenge.
	if _, err := f.p.BeginLogin(ctx, f.u, testRP, "login:2"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.p.FinishLogin(ctx, f.u, testRP, "login:2", ans, away); !errors.Is(err, ErrPasskeyRejected) {
		t.Fatalf("old answer on a new challenge: %v", err)
	}
}

func TestPasskeyOriginAndRPChecks(t *testing.T) {
	f := newPK(t)
	ctx := context.Background()
	f.register(t, f.u, testRP, f.a, false)
	// Started on the desktop, answered from an app's host under the same
	// base: the origin in the answer isn't the ceremony's.
	opts, _ := f.p.BeginLogin(ctx, f.u, testRP, "k")
	ans, _ := f.a.Get(opts, "https://photos.home.example.net")
	if _, err := f.p.FinishLogin(ctx, f.u, testRP, "k", ans, home); !errors.Is(err, ErrPasskeyRejected) {
		t.Fatalf("answer from an app host: %v", err)
	}
	// A ceremony started at one origin can't be finished as another.
	opts, _ = f.p.BeginLogin(ctx, f.u, testRP, "k")
	ans, _ = f.a.Get(opts, testSSO.Origin)
	if _, err := f.p.FinishLogin(ctx, f.u, testSSO, "k", ans, home); !errors.Is(err, ErrNoCeremony) {
		t.Fatalf("finished at another origin: %v", err)
	}
	// The same passkey works on sso.<base> (same relying party).
	opts, err := f.p.BeginLogin(ctx, f.u, testSSO, "k")
	if err != nil {
		t.Fatal(err)
	}
	ans, _ = f.a.Get(opts, testSSO.Origin)
	if _, err := f.p.FinishLogin(ctx, f.u, testSSO, "k", ans, home); err != nil {
		t.Fatalf("sso: %v", err)
	}
	// Another relying party (a new base domain) has no passkeys.
	other := RP{ID: "other.example.org", Origin: "https://nas.other.example.org"}
	if _, err := f.p.BeginLogin(ctx, f.u, other, "k"); !errors.Is(err, ErrNoPasskey) {
		t.Fatalf("other rp: %v", err)
	}
	// No relying party (no base domain, plain http) means no passkeys.
	if _, err := f.p.BeginLogin(ctx, f.u, RP{ID: "", Origin: "https://10.0.0.2"}, "k"); !errors.Is(err, ErrNoPasskey) {
		t.Fatalf("no rp: %v", err)
	}
	if _, err := f.p.BeginRegistration(ctx, f.u, RP{ID: "home.example.net", Origin: "http://nas.home.example.net"}, "k"); !errors.Is(err, ErrNoPasskey) {
		t.Fatalf("http origin: %v", err)
	}
	// A signature made by another key is refused.
	a2 := webauthntest.New()
	f.register(t, f.adm, testRP, a2, false)
	opts, _ = f.p.BeginLogin(ctx, f.u, testRP, "k")
	c := f.a.Creds()[0]
	saved := c.Key
	c.Key = a2.Creds()[0].Key
	ans, _ = f.a.Get(opts, testRP.Origin)
	c.Key = saved
	if _, err := f.p.FinishLogin(ctx, f.u, testRP, "k", ans, home); !errors.Is(err, ErrPasskeyRejected) {
		t.Fatalf("wrong key: %v", err)
	}
	// Someone else's passkey isn't a second factor for u.
	opts, _ = f.p.BeginLogin(ctx, f.u, testRP, "k")
	ans, _ = a2.Assert(a2.Creds()[0], webauthntest.ChallengeOf(opts), testRP.ID, testRP.Origin)
	if _, err := f.p.FinishLogin(ctx, f.u, testRP, "k", ans, home); !errors.Is(err, ErrPasskeyRejected) {
		t.Fatalf("another account's passkey: %v", err)
	}
}

func TestPasskeyCloneWarning(t *testing.T) {
	f := newPK(t)
	ctx := context.Background()
	f.register(t, f.u, testRP, f.a, false)
	login := func() error {
		opts, err := f.p.BeginLogin(ctx, f.u, testRP, "k")
		if err != nil {
			return err
		}
		ans, err := f.a.Get(opts, testRP.Origin)
		if err != nil {
			return err
		}
		_, err = f.p.FinishLogin(ctx, f.u, testRP, "k", ans, home)
		return err
	}
	for range 3 {
		if err := login(); err != nil {
			t.Fatal(err)
		}
	}
	// A copy of the key with an older counter.
	f.a.Creds()[0].Counter = 1
	if err := login(); !errors.Is(err, ErrPasskeyCloned) {
		t.Fatalf("regression: %v", err)
	}
	if len(f.ev) != 1 || f.ev[0].Kind != "clone_warning" {
		t.Errorf("events %+v", f.ev)
	}
	list, _ := f.p.List(ctx, f.u.ID)
	if list[0].CloneWarningAt == nil {
		t.Error("clone warning not recorded")
	}
	// It stays off, even with a higher counter.
	f.a.Creds()[0].Counter = 100
	if err := login(); !errors.Is(err, ErrNoPasskey) {
		t.Fatalf("after a clone warning: %v", err)
	}
	// An authenticator that always says 0 (many synced passkeys) is fine.
	f2 := newPK(t)
	f2.register(t, f2.u, testRP, f2.a, false)
	f2.a.Creds()[0].FixedCounter = true
	for range 3 {
		opts, _ := f2.p.BeginLogin(ctx, f2.u, testRP, "k")
		ans, _ := f2.a.Get(opts, testRP.Origin)
		if _, err := f2.p.FinishLogin(ctx, f2.u, testRP, "k", ans, home); err != nil {
			t.Fatalf("zero counter: %v", err)
		}
	}
}

func TestPasskeyPasswordless(t *testing.T) {
	f := newPK(t)
	ctx := context.Background()
	pk := f.register(t, f.u, testRP, f.a, false)
	discover := func(a *webauthntest.Authenticator) (int64, error) {
		opts, err := f.p.BeginDiscoverable(testRP, "d", "203.0.113.1")
		if err != nil {
			return 0, err
		}
		var o map[string]any
		_ = json.Unmarshal(opts, &o)
		if o["userVerification"] != "required" || o["allowCredentials"] != nil {
			t.Errorf("discoverable options %v", o)
		}
		ans, err := a.Get(opts, testRP.Origin)
		if err != nil {
			return 0, err
		}
		uid, _, err := f.p.FinishDiscoverable(ctx, testRP, "d", ans, home)
		return uid, err
	}
	// Not turned on for this passkey: refused.
	if _, err := discover(f.a); !errors.Is(err, ErrPasskeyRejected) {
		t.Fatalf("passwordless while off: %v", err)
	}
	on := true
	if _, err := f.p.Update(ctx, f.u.ID, pk.ID, nil, &on); err != nil {
		t.Fatal(err)
	}
	uid, err := discover(f.a)
	if err != nil || uid != f.u.ID {
		t.Fatalf("passwordless: %d %v", uid, err)
	}
	// Without user verification at this sign-in: refused.
	f.a.UV = false
	if _, err := discover(f.a); !errors.Is(err, ErrPasskeyNoUV) {
		t.Fatalf("no UV: %v", err)
	}
	f.a.UV = true
	// Without the user handle (or another account's): refused.
	f.a.NoUserHandle = true
	if _, err := discover(f.a); !errors.Is(err, ErrPasskeyRejected) {
		t.Fatalf("no user handle: %v", err)
	}
	f.a.NoUserHandle = false
	// A security key that didn't verify the person when it was added
	// can't be made passwordless.
	a2 := webauthntest.New()
	a2.UV = false
	opts, _ := f.p.BeginRegistration(ctx, f.adm, testRP, "r")
	ans, _ := a2.Create(opts, testRP.Origin)
	if _, err := f.p.FinishRegistration(ctx, f.adm, testRP, "r", ans, "Key", true); !errors.Is(err, ErrPasskeyNoUV) {
		t.Fatalf("passwordless without UV: %v", err)
	}
	pk2 := f.register(t, f.adm, testRP, a2, false)
	if pk2.UserVerified {
		t.Error("UV recorded")
	}
	if _, err := f.p.Update(ctx, f.adm.ID, pk2.ID, nil, &on); !errors.Is(err, ErrPasskeyNoUV) {
		t.Fatalf("turned passwordless: %v", err)
	}
}

func TestPasskeyNamesLimitsAndPolicy(t *testing.T) {
	f := newPK(t)
	ctx := context.Background()
	for _, bad := range []string{"", "  ", strings.Repeat("x", 65), "a\nb"} {
		if _, err := CleanPasskeyName(bad); !errors.Is(err, ErrPasskeyName) {
			t.Errorf("name %q accepted", bad)
		}
	}
	pk := f.register(t, f.adm, testRP, f.a, false)
	// An administrator with only a passkey meets the rule: no grace
	// deadline, no forced enrollment.
	f.now = f.now.Add(400 * 24 * time.Hour)
	if must, _ := f.m.MustEnroll(ctx, f.adm); must {
		t.Error("admin with a passkey must enroll")
	}
	if need, _ := f.m.Requirement(ctx, f.adm, false); need != NeedCode {
		t.Errorf("need %q", need)
	}
	// Recovery codes work for a passkey-only account; 6-digit codes don't
	// count against anything.
	codes, err := f.m.IssueRecoveryCodes(ctx, f.adm.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.Verify(ctx, f.adm, "123456", away); !errors.Is(err, ErrNoAuthenticator) {
		t.Fatalf("6 digits: %v", err)
	}
	if fac, err := f.m.Verify(ctx, f.adm, codes[0], away); err != nil || fac != FactorRecovery {
		t.Fatalf("recovery: %v %v", fac, err)
	}
	// An administrator may turn off the authenticator app when a passkey
	// is left, and the recovery codes stay.
	if err := f.m.Disable(ctx, f.adm, testRP.ID); err != nil {
		t.Fatalf("disable with a passkey: %v", err)
	}
	if st, _ := f.m.Status(ctx, f.adm); st.RecoveryCodesLeft != 9 {
		t.Errorf("recovery codes %d", st.RecoveryCodesLeft)
	}
	n := "Laptop"
	if got, err := f.p.Update(ctx, f.adm.ID, pk.ID, &n, nil); err != nil || got.Name != "Laptop" {
		t.Fatalf("rename: %v %v", got, err)
	}
	if _, err := f.p.Update(ctx, f.u.ID, pk.ID, &n, nil); !errors.Is(err, ErrPasskeyNotFound) {
		t.Fatalf("renamed someone else's: %v", err)
	}
	// Reset removes passkeys too, and an administrator then enrolls at
	// the next sign-in.
	if err := f.m.Reset(ctx, f.adm.ID, true); err != nil {
		t.Fatal(err)
	}
	if c, _ := f.p.Count(ctx, f.adm.ID); c != 0 {
		t.Errorf("passkeys after reset: %d", c)
	}
	if must, _ := f.m.MustEnroll(ctx, f.adm); !must {
		t.Error("admin after reset need not enroll")
	}
	// Removing the last passkey of an administrator by another: enroll now.
	f.register(t, f.adm, testRP, webauthntest.New(), false)
	if _, err := f.p.RemoveAll(ctx, f.adm.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.m.EnrollNowIfNone(ctx, f.adm); err != nil {
		t.Fatal(err)
	}
	if must, _ := f.m.MustEnroll(ctx, f.adm); !must {
		t.Error("admin without factors need not enroll")
	}
	// The ceremony store is bounded.
	c := &Ceremonies{}
	for i := range maxCeremonies {
		if err := c.Put(strings.Repeat("k", 1)+string(rune(i+1000)), &Ceremony{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Put("one more", &Ceremony{}); !errors.Is(err, ErrTooManyCeremonies) {
		t.Fatalf("unbounded: %v", err)
	}
}

func TestPasskeyRateLimitPerPlace(t *testing.T) {
	f := newPK(t)
	ctx := context.Background()
	f.register(t, f.u, testRP, f.a, false)
	f.p.init()
	f.p.lim.now = func() time.Time { return f.now }
	bad := []byte(`{"id":"x"}`)
	for range 10 {
		_, _ = f.p.BeginLogin(ctx, f.u, testRP, "k")
		if _, err := f.p.FinishLogin(ctx, f.u, testRP, "k", bad, away); err == nil {
			t.Fatal("garbage accepted")
		}
	}
	_, _ = f.p.BeginLogin(ctx, f.u, testRP, "k")
	var rl *CodeRateLimited
	if _, err := f.p.FinishLogin(ctx, f.u, testRP, "k", bad, away); !errors.As(err, &rl) {
		t.Fatalf("not limited from outside: %v", err)
	}
	// Home has its own bucket.
	opts, _ := f.p.BeginLogin(ctx, f.u, testRP, "k")
	ans, _ := f.a.Get(opts, testRP.Origin)
	if _, err := f.p.FinishLogin(ctx, f.u, testRP, "k", ans, home); err != nil {
		t.Fatalf("home blocked by outside: %v", err)
	}
}

func TestCeremonyExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := &Ceremonies{Now: func() time.Time { return now }}
	_ = c.Put("k", &Ceremony{Kind: "login", UserID: 1})
	now = now.Add(CeremonyTTL + time.Second)
	if c.Take("k") != nil {
		t.Error("expired ceremony taken")
	}
	_ = c.Put("k", &Ceremony{Kind: "login", UserID: 1})
	c.DropUser(1)
	if c.Take("k") != nil {
		t.Error("dropped ceremony taken")
	}
}

// Keeping a second factor counts only passkeys that work: made for the
// current relying party and not clone-warned (review M1).
func TestPasskeyLastFactorCountsUsableOnly(t *testing.T) {
	f := newPK(t)
	ctx := context.Background()
	f.enroll(t, f.adm)
	old := RP{ID: "old.example.org", Origin: "https://nas.old.example.org"}
	f.register(t, f.adm, old, webauthntest.New(), false)
	// TOTP + a passkey for an old base: the authenticator app must stay.
	if err := f.m.Disable(ctx, f.adm, testRP.ID); !errors.Is(err, ErrAdminMustKeep) {
		t.Fatalf("disable with only an old-RP passkey: %v", err)
	}
	// No relying party at all: nothing counts.
	if err := f.m.Disable(ctx, f.adm, ""); !errors.Is(err, ErrAdminMustKeep) {
		t.Fatalf("disable without an RP: %v", err)
	}
	// One working and one cloned passkey, no TOTP: the working one stays.
	g := newPK(t)
	working := g.register(t, g.adm, testRP, g.a, false)
	a2 := webauthntest.New()
	cloned := g.register(t, g.adm, testRP, a2, false)
	_, _ = g.m.DB.ExecContext(ctx, `UPDATE user_webauthn SET clone_warning_at = ? WHERE id = ?`, store.Now(), cloned.ID)
	if err := g.p.RemoveKeepingFactor(ctx, g.adm, working.ID, testRP.ID); !errors.Is(err, ErrLastFactor) {
		t.Fatalf("removed the only working passkey: %v", err)
	}
	if err := g.p.RemoveKeepingFactor(ctx, g.adm, cloned.ID, testRP.ID); err != nil {
		t.Fatalf("remove the cloned one: %v", err)
	}
	// A user (not an administrator) may remove their last one.
	k := g.register(t, g.u, testRP, webauthntest.New(), false)
	if err := g.p.RemoveKeepingFactor(ctx, g.u, k.ID, testRP.ID); err != nil {
		t.Fatalf("user remove: %v", err)
	}
	// Who would be left without a working factor if the base changed.
	lose, err := g.p.LosingAccounts(ctx, testRP.ID, "")
	if err != nil || len(lose) != 1 || lose[0].Username != "owner" || lose[0].Passkeys != 1 {
		t.Fatalf("losing accounts %+v %v", lose, err)
	}
	if lose, _ := g.p.LosingAccounts(ctx, testRP.ID, testRP.ID); len(lose) != 0 {
		t.Fatalf("same RP %+v", lose)
	}
	// An authenticator app means not losing.
	if lose, _ := f.p.LosingAccounts(ctx, old.ID, ""); len(lose) != 0 {
		t.Fatalf("with TOTP %+v", lose)
	}
}

// The check and the removal are one step: two requests racing to remove
// an administrator's two factors leave one (review L1).
func TestPasskeyLastFactorConcurrent(t *testing.T) {
	for round := range 5 {
		f := newPK(t)
		ctx := context.Background()
		f.enroll(t, f.adm)
		pk := f.register(t, f.adm, testRP, f.a, false)
		var wg sync.WaitGroup
		var errDisable, errRemove error
		wg.Add(2)
		go func() { defer wg.Done(); errDisable = f.m.Disable(ctx, f.adm, testRP.ID) }()
		go func() { defer wg.Done(); errRemove = f.p.RemoveKeepingFactor(ctx, f.adm, pk.ID, testRP.ID) }()
		wg.Wait()
		if (errDisable == nil) == (errRemove == nil) {
			t.Fatalf("round %d: disable %v, remove %v", round, errDisable, errRemove)
		}
		if on, _ := f.m.Active(ctx, f.adm.ID); !on {
			t.Fatalf("round %d: administrator left without a second factor", round)
		}
		st, _ := f.m.Status(ctx, f.adm)
		if !st.Enabled && st.Passkeys == 0 {
			t.Fatalf("round %d: no factor", round)
		}
	}
	// Two passkeys, both removed at once: one stays.
	f := newPK(t)
	ctx := context.Background()
	p1 := f.register(t, f.adm, testRP, f.a, false)
	p2 := f.register(t, f.adm, testRP, webauthntest.New(), false)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, id := range []int64{p1.ID, p2.ID} {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = f.p.RemoveKeepingFactor(ctx, f.adm, id, testRP.ID) }()
	}
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("both or neither removed: %v", errs)
	}
	if n, _ := f.p.Count(ctx, f.adm.ID); n != 1 {
		t.Fatalf("%d passkeys left", n)
	}
}

// One source can't fill the passwordless store (review M3).
func TestDiscoverStorePerSource(t *testing.T) {
	f := newPK(t)
	for i := range DiscoverPerSource + 5 {
		if _, err := f.p.BeginDiscoverable(testRP, fmt.Sprintf("d%d", i), "2001:db8:1:2::"+fmt.Sprint(i+1)); err != nil {
			t.Fatal(err)
		}
	}
	// The same /64: only the newest DiscoverPerSource wait; the oldest went.
	if f.p.Discover.Take("d0") != nil {
		t.Error("oldest ceremony of a busy source kept")
	}
	if f.p.Discover.Take(fmt.Sprintf("d%d", DiscoverPerSource+4)) == nil {
		t.Error("newest ceremony dropped")
	}
	// Another address isn't affected.
	if _, err := f.p.BeginDiscoverable(testRP, "other", "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	if f.p.Discover.Take("other") == nil {
		t.Error("another source's ceremony dropped")
	}
	// Full: the oldest is evicted instead of refusing.
	c := &Ceremonies{Evict: true}
	for i := range maxCeremonies + 3 {
		if err := c.PutFrom(fmt.Sprint(i), fmt.Sprint(i), &Ceremony{}); err != nil {
			t.Fatalf("put %d: %v", i, err)
		}
	}
	if len(c.m) != maxCeremonies {
		t.Fatalf("store size %d", len(c.m))
	}
	// The second-factor store still refuses rather than evict (its keys
	// belong to people who typed a right password).
	if (&Ceremonies{}).Evict {
		t.Fatal("main store evicts")
	}
}

// A passkey remembers the directory object its account belonged to and
// works only while the account is still that one (follow-up of review
// H1: no race with removing the old owner's passkeys).
func TestPasskeyAnchorBound(t *testing.T) {
	f := newPK(t)
	ctx := context.Background()
	if _, err := f.m.DB.ExecContext(ctx, `UPDATE users SET source = 'domain' WHERE id = ?`, f.u.ID); err != nil {
		t.Fatal(err)
	}
	f.u.Source = SourceDomain
	anch := &fakeAnchor{known: map[int64]string{}}
	// No anchor recorded (nothing records them, or not yet): no passkey.
	if _, err := f.p.BeginRegistration(ctx, f.u, testRP, "r"); !errors.Is(err, ErrAnchorUnknown) {
		t.Fatalf("registration without an anchor: %v", err)
	}
	f.p.Anchor = anch
	anch.known[f.u.ID] = "guid-a"
	// Begun under one anchor, finished under another (the name changed
	// owner meanwhile): refused.
	opts, err := f.p.BeginRegistration(ctx, f.u, testRP, "r")
	if err != nil {
		t.Fatal(err)
	}
	ans, _ := f.a.Create(opts, testRP.Origin)
	anch.known[f.u.ID] = "guid-z"
	if _, err := f.p.FinishRegistration(ctx, f.u, testRP, "r", ans, "Phone", false); !errors.Is(err, ErrPasskeyAnchor) {
		t.Fatalf("registration across an owner change: %v", err)
	}
	anch.known[f.u.ID] = "guid-a"
	f.a = webauthntest.New()
	f.register(t, f.u, testRP, f.a, false)
	login := func() error {
		opts, err := f.p.BeginLogin(ctx, f.u, testRP, "k")
		if err != nil {
			return err
		}
		ans, _ := f.a.Get(opts, testRP.Origin)
		_, err = f.p.FinishLogin(ctx, f.u, testRP, "k", ans, home)
		return err
	}
	if err := login(); err != nil {
		t.Fatalf("same owner: %v", err)
	}
	// The name now belongs to another directory object (its old passkeys
	// not removed yet): refused.
	anch.known[f.u.ID] = "guid-b"
	if err := login(); !errors.Is(err, ErrPasskeyAnchor) {
		t.Fatalf("other owner: %v", err)
	}
	// Recorded anchor gone: refused too.
	delete(anch.known, f.u.ID)
	if err := login(); !errors.Is(err, ErrAnchorUnknown) {
		t.Fatalf("no anchor: %v", err)
	}
	// Local accounts have no anchor and aren't affected.
	f.register(t, f.adm, testRP, webauthntest.New(), false)
}
