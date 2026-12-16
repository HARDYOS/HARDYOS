package signup

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

func TestUsernames(t *testing.T) {
	for _, n := range []string{"alice", "Bob", " emma.r ", "liam_2", "zoe-k", "mia"} {
		got, err := NormalizeUsername(n)
		if err != nil || Reserved(got) {
			t.Errorf("%q refused: %v (reserved %t)", n, err, Reserved(got))
		}
	}
	for _, n := range []string{"a", "1abc", "alice.", "al..ice", "way-too-long-username-here", "al ice", "ålice", "root;", ""} {
		if _, err := NormalizeUsername(n); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
	// Reserved names and anything that looks like them.
	for _, n := range []string{"admin", "administrator", "adm1n", "4dmin", "a.d.m.i.n", "myadmin", "admin2", "root", "r00t", "root2",
		"guest", "gue5t", "krbtgt", "hardyd", "hardyos", "hardy0s", "hardline", "hardllne", "system", "systemd", "5ystem",
		"service", "servlce", "domain-admins", "domain.users", "enterprise-admins", "schema-admins", "dnsadmins",
		"www-data", "postmaster", "nobody", "daemon", "hardyos-files", "radicale", "rnail", "everyone",
		"aclmin", "c1adm", "localsystem", "networkservice", "localservice", "defaultaccount", "wdagutilityaccount", "trustedinstaller"} {
		norm, err := NormalizeUsername(n)
		if err == nil && !Reserved(norm) {
			t.Errorf("%q isn't reserved", n)
		}
	}
	if !SameName("emma", "ernma") || !SameName("liam", "l1am") || SameName("alice", "alicia") {
		t.Error("SameName")
	}
}

func TestPasswordsAndFields(t *testing.T) {
	if err := CheckPassword("Family-Photos-2026", "alice"); err != nil {
		t.Errorf("good password: %v", err)
	}
	for pw, want := range map[string]error{
		"Short1!":                 auth.ErrWeakPassword,
		"alllowercaseletters":     ErrPasswordClasses,
		"Alice-is-my-name-1":      ErrPasswordName,
		strings.Repeat("Aa1", 90): ErrPasswordLong,
	} {
		if err := CheckPassword(pw, "alice"); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", pw, err, want)
		}
	}
	if _, err := CleanDisplayName(""); err == nil {
		t.Error("empty name")
	}
	if _, err := CleanDisplayName("Alice‮evil"); err == nil {
		t.Error("direction override in a name")
	}
	if _, err := CleanDisplayName(strings.Repeat("x", 65)); err == nil {
		t.Error("long name")
	}
	for _, e := range []string{"a@b", "Alice <a@b.com>", "a@b.com\r\nBcc: x@y.z", "a@b.com, c@d.com", "not an address"} {
		if _, err := CleanEmail(e); err == nil {
			t.Errorf("email %q accepted", e)
		}
	}
	if e, err := CleanEmail(" alice@example.com "); err != nil || e != "alice@example.com" {
		t.Errorf("email = %q %v", e, err)
	}
	if n, err := CleanNote("hi\u0000 there\nthanks​"); err != nil || n != "hi there\nthanks" {
		t.Errorf("note = %q %v", n, err)
	}
	if _, err := CleanNote(strings.Repeat("x", 501)); err == nil {
		t.Error("long note")
	}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newStore(t *testing.T) (*Store, *clock) {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	c := &clock{t: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)}
	return &Store{DB: db, Now: c.now}, c
}

var testHash = func() string { h, _ := auth.HashPassword("Family-Photos-2026"); return h }()

func newReq(name, addr string) New {
	return New{Username: name, DisplayName: "Person " + name, PasswordHash: testHash, AddrKey: addr, AddrCoarse: "192.168.1.0/24 (home network)", Origin: OriginHome}
}

func TestStoreCapsAndNames(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	if st, _ := s.LoadSettings(ctx); st.Enabled || st.AllowPublic {
		t.Fatal("sign-up must be off by default")
	}
	if _, err := s.Create(ctx, newReq("alice", "a")); err != nil {
		t.Fatal(err)
	}
	// The same name, or one that looks like it, can't wait twice.
	for _, n := range []string{"alice", "a1ice"} {
		if _, err := s.Create(ctx, newReq(n, "b")); !errors.Is(err, ErrNameUnavailable) {
			t.Errorf("%s again: %v", n, err)
		}
	}
	for i := 0; i < MaxPendingPerAddr-1; i++ {
		if _, err := s.Create(ctx, newReq(fmt.Sprintf("kid%c", 'a'+i), "a")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Create(ctx, newReq("another", "a")); !errors.Is(err, ErrAddrFull) {
		t.Errorf("past the per-address cap: %v", err)
	}
	n := MaxPendingPerAddr
	for i := 0; n < MaxPending; i++ {
		const letters = "abcdefghjkpqstuxyz" // none that look like each other
		if _, err := s.Create(ctx, newReq(fmt.Sprintf("p%c%c", letters[i/len(letters)], letters[i%len(letters)]), fmt.Sprintf("addr%d", i))); err != nil {
			t.Fatal(err)
		}
		n++
	}
	if _, err := s.Create(ctx, newReq("toomany", "fresh")); !errors.Is(err, ErrFull) {
		t.Errorf("past the total cap: %v", err)
	}
}

// Requests from the internet can't take the places kept for home.
func TestStorePublicCap(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	const letters = "abcdefghjkpqstuxyz"
	for i := 0; i < MaxPendingPublic; i++ {
		n := newReq(fmt.Sprintf("p%c%c", letters[i/len(letters)], letters[i%len(letters)]), fmt.Sprintf("pub%d", i))
		n.Origin = OriginPublic
		if _, err := s.Create(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	n := newReq("outsider", "pubx")
	n.Origin = OriginPublic
	if _, err := s.Create(ctx, n); !errors.Is(err, ErrFull) {
		t.Fatalf("past the public cap: %v", err)
	}
	if _, err := s.Create(ctx, newReq("family", "home1")); err != nil {
		t.Fatalf("home request refused: %v", err)
	}
}

func TestStoreDecisionsAndExpiry(t *testing.T) {
	s, c := newStore(t)
	ctx := context.Background()
	a, _ := s.Create(ctx, newReq("alice", "a"))
	b, _ := s.Create(ctx, newReq("bob", "b"))
	old, _ := s.Create(ctx, newReq("carl", "c"))
	if a.State != StatePending || !a.hasHash || a.From == "" {
		t.Fatalf("created %+v", a)
	}
	d := Decision{Username: "alice", Source: SourceLocal, Principal: "alice", By: "cade"}
	if _, err := s.Approve(ctx, a.ID, d); err != nil {
		t.Fatal(err)
	}
	// Approving twice, or rejecting what was approved, changes nothing.
	if _, err := s.Approve(ctx, a.ID, d); !errors.Is(err, ErrNotPending) {
		t.Errorf("second approval: %v", err)
	}
	if _, err := s.Reject(ctx, a.ID, "", "cade"); !errors.Is(err, ErrNotPending) {
		t.Errorf("reject after approve: %v", err)
	}
	// Another request can't be approved under a name an approval holds.
	if _, err := s.Approve(ctx, b.ID, Decision{Username: "alice", Source: SourceLocal, Principal: "alice"}); !errors.Is(err, ErrNameUnavailable) {
		t.Errorf("approved under a taken name: %v", err)
	}
	r, err := s.Reject(ctx, b.ID, "we don't know you", "cade")
	if err != nil || r.State != StateRejected || r.hasHash || r.RejectReason != "we don't know you" {
		t.Fatalf("reject = %+v %v", r, err)
	}
	// 30 days later the last one expired: its hash is gone and it can't be
	// approved any more.
	c.t = c.t.Add(RequestTTL + time.Minute)
	if n, err := s.Tidy(ctx); err != nil || n != 1 {
		t.Fatalf("tidy = %d %v", n, err)
	}
	if r, _ := s.Get(ctx, old.ID); r.State != StateExpired || r.hasHash {
		t.Errorf("expired = %+v", r)
	}
	if _, err := s.Approve(ctx, old.ID, Decision{Username: "carl", Source: SourceLocal, Principal: "carl"}); !errors.Is(err, ErrExpired) {
		t.Errorf("approval after expiry: %v", err)
	}
	// Closed requests are forgotten after KeepClosed.
	c.t = c.t.Add(KeepClosed + time.Hour)
	if _, err := s.Tidy(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, b.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("old rejected request kept: %v", err)
	}
	if _, err := s.Get(ctx, a.ID); err != nil {
		t.Errorf("approved request forgotten: %v", err)
	}
}

// An approval racing another approval and a rejection: exactly one wins.
func TestApproveRace(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	r, _ := s.Create(ctx, newReq("alice", "a"))
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var err error
			if i%2 == 0 {
				_, err = s.Approve(ctx, r.ID, Decision{Username: "alice", Source: SourceLocal, Principal: "alice"})
			} else {
				_, err = s.Reject(ctx, r.ID, "", "x")
			}
			if err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d decisions won", wins)
	}
}

// ---- provisioning ----

type fakeDir struct {
	mu       sync.Mutex
	accounts map[string]*DomainAccount
	pw       map[string]string
	groups   map[string][]string
	failOnce error
	n        int
	// onSetEnabled runs (unlocked) before each SetEnabled; onCreate after
	// each Create.
	onSetEnabled func(u string)
	onCreate     func(u string)
	setEnabled   int
}

func (d *fakeDir) Lookup(_ context.Context, u string) (*DomainAccount, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if a, ok := d.accounts[strings.ToLower(u)]; ok {
		return a, nil
	}
	return &DomainAccount{}, nil
}

func (d *fakeDir) Create(_ context.Context, u, _, pw string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failOnce != nil {
		err := d.failOnce
		d.failOnce = nil
		return "", err
	}
	if _, ok := d.accounts[u]; ok {
		return "", errors.New("a user called " + u + " already exists")
	}
	d.n++
	g := fmt.Sprintf("0000000%d-1111-2222-3333-444444444444", d.n)
	d.accounts[u] = &DomainAccount{Exists: true, GUID: g, Enabled: true, PwdLastSet: 1000}
	d.pw[u] = pw
	if d.onCreate != nil {
		d.mu.Unlock()
		d.onCreate(u)
		d.mu.Lock()
	}
	return g, nil
}

func (d *fakeDir) SetEnabled(_ context.Context, u, guid string, on bool) error {
	if d.onSetEnabled != nil {
		d.onSetEnabled(u)
	}
	d.mu.Lock()
	d.setEnabled++
	defer d.mu.Unlock()
	a, ok := d.accounts[strings.ToLower(u)]
	if !ok {
		return errors.New("no such user")
	}
	if !strings.EqualFold(a.GUID, guid) {
		return errors.New("replaced")
	}
	a.Enabled = on
	return nil
}

func (d *fakeDir) AddToGroups(_ context.Context, u string, groups []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, g := range groups {
		if !strings.Contains(strings.Join(d.groups[g], ","), u) {
			d.groups[g] = append(d.groups[g], u)
		}
	}
	return nil
}

type fakeHomes struct {
	off   string
	fail  error
	made  map[string]*uint64
	calls int
}

func (h *fakeHomes) Available(context.Context) string { return h.off }
func (h *fakeHomes) Ensure(_ context.Context, u string, q *uint64) (string, error) {
	h.calls++
	if h.fail != nil {
		return "", h.fail
	}
	h.made[u] = q
	return "made tank/homes/home." + u, nil
}

type fakeMail struct{ boxes map[string]string }

func (m *fakeMail) Available(context.Context) string { return "" }
func (m *fakeMail) EnsureMailbox(_ context.Context, a string) (string, error) {
	m.boxes[a] = a + "@family.example"
	return m.boxes[a], nil
}

type fakeApps struct{ granted []string }

func (a *fakeApps) Grant(_ context.Context, p string) ([]string, error) {
	a.granted = append(a.granted, p)
	return []string{"Photos: allowed", "Office: everyone can use it"}, nil
}

type fakeMailer struct {
	sent []string
	fail error
}

func (m *fakeMailer) Available(context.Context) string { return "" }
func (m *fakeMailer) Send(_ context.Context, to, subject, body string) error {
	if m.fail != nil {
		return m.fail
	}
	m.sent = append(m.sent, to+"|"+subject+"|"+body)
	return nil
}

func stepStatus(r *Request) map[string]string {
	m := map[string]string{}
	for _, s := range r.Steps {
		m[s.Name] = s.Status
	}
	return m
}

func TestProvisionLocal(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	users := &auth.Users{DB: s.DB}
	n := newReq("alice", "a")
	n.Email = "alice@example.com"
	r, _ := s.Create(ctx, n)
	// A pending request is no account: nothing signs in with it.
	if _, err := users.Authenticate(ctx, "alice", "Family-Photos-2026"); !errors.Is(err, auth.ErrBadCredentials) {
		t.Fatalf("pending request signed in: %v", err)
	}
	if _, err := s.Approve(ctx, r.ID, Decision{Username: "alice", Source: SourceLocal, Principal: "alice", By: "cade"}); err != nil {
		t.Fatal(err)
	}
	mailer := &fakeMailer{fail: errors.New("smtp down")}
	apps := &fakeApps{}
	p := &Provisioner{Store: s, Users: users, Apps: apps, Mailer: mailer, ServerName: "nas"}
	res, err := p.Run(ctx, r.ID)
	if !errors.Is(err, ErrIncomplete) || len(res.Failed) != 1 || res.Failed[0] != StepEmail {
		t.Fatalf("run = %+v %v", res, err)
	}
	st := stepStatus(res.Request)
	if st[StepAccount] != StepOK || st[StepGroups] != StepSkipped || st[StepHome] != StepSkipped || st[StepTwoFactor] != StepOK || res.Request.Provisioned {
		t.Fatalf("steps %+v", res.Request.Steps)
	}
	// The account has the password asked for, is a user, and must set up
	// two-factor sign-in; the contact address isn't its e-mail.
	u, err := users.Authenticate(ctx, "alice", "Family-Photos-2026")
	if err != nil || u.Role != auth.RoleUser || u.Email != "" {
		t.Fatalf("sign-in = %+v %v", u, err)
	}
	if !auth.PolicyRequired(ctx, s.DB, u) {
		t.Error("two-factor sign-in isn't required")
	}
	mfa := &auth.MFA{DB: s.DB}
	if need, err := mfa.Requirement(ctx, u, false); err != nil || need != auth.NeedEnroll {
		t.Errorf("first sign-in needs %v %v, want enroll", need, err)
	}
	if h, _ := s.passwordHash(ctx, r.ID); h != "" {
		t.Error("the hash stayed on the request")
	}
	// Running again finishes the failed step only: no second account, the
	// e-mail goes once.
	mailer.fail = nil
	res, err = p.Run(ctx, r.ID)
	if err != nil || !res.Request.Provisioned || len(mailer.sent) != 1 || len(apps.granted) != 1 {
		t.Fatalf("retry = %+v %v sent=%d granted=%v", res, err, len(mailer.sent), apps.granted)
	}
	if !strings.Contains(mailer.sent[0], "alice@example.com|Your account is ready|") || strings.Contains(mailer.sent[0], "Family-Photos") ||
		strings.Contains(mailer.sent[0], "Person") {
		t.Errorf("mail = %q", mailer.sent[0])
	}
	if _, err := p.Run(ctx, r.ID); err != nil || len(mailer.sent) != 1 {
		t.Errorf("third run: %v sent=%d", err, len(mailer.sent))
	}
	list, _ := users.List(ctx)
	if len(list) != 1 {
		t.Errorf("%d accounts", len(list))
	}
}

// A run that made the local account but stopped before recording it: the
// next run recognizes the account by the request's own hash; an account of
// that name made by someone else isn't taken over.
func TestProvisionLocalAdoptsOnlyItsOwn(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	users := &auth.Users{DB: s.DB}
	r, _ := s.Create(ctx, newReq("alice", "a"))
	_, _ = s.Approve(ctx, r.ID, Decision{Username: "alice", Source: SourceLocal, Principal: "alice"})
	if _, err := users.CreateHashed(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser}, testHash); err != nil {
		t.Fatal(err)
	}
	p := &Provisioner{Store: s, Users: users}
	if res, err := p.Run(ctx, r.ID); err != nil || res.Request.AccountRef() == "" {
		t.Fatalf("adopt = %+v %v", res, err)
	}

	b, _ := s.Create(ctx, newReq("bob", "b"))
	_, _ = s.Approve(ctx, b.ID, Decision{Username: "bob", Source: SourceLocal, Principal: "bob"})
	if _, err := users.Create(ctx, auth.NewUser{Username: "bob", Password: "someone-elses1", Role: auth.RoleAdmin}); err != nil {
		t.Fatal(err)
	}
	res, err := p.Run(ctx, b.ID)
	if !errors.Is(err, ErrIncomplete) || stepStatus(res.Request)[StepAccount] != StepFailed || !strings.Contains(res.Request.Steps[0].Detail, "another account") {
		t.Fatalf("taken name = %+v %v", res, err)
	}
	if _, err := users.Authenticate(ctx, "bob", "Family-Photos-2026"); err == nil {
		t.Error("the request's password works on someone else's account")
	}
	// Renamed, it goes on.
	if err := s.Rename(ctx, b.ID, "bobby", "bobby"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Run(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := users.Authenticate(ctx, "bobby", "Family-Photos-2026"); err != nil {
		t.Error(err)
	}
	if err := s.Rename(ctx, b.ID, "rob", "rob"); err == nil {
		t.Error("renamed after the account was made")
	}
}

func TestProvisionDomain(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	users := &auth.Users{DB: s.DB}
	dir := &fakeDir{accounts: map[string]*DomainAccount{}, pw: map[string]string{}, groups: map[string][]string{}, failOnce: errors.New("the DC didn't answer")}
	homes := &fakeHomes{made: map[string]*uint64{}, fail: errors.New("pool busy")}
	mail := &fakeMail{boxes: map[string]string{}}
	apps := &fakeApps{}
	r, _ := s.Create(ctx, newReq("alice", "a"))
	q := uint64(20 << 30)
	if _, err := s.Approve(ctx, r.ID, Decision{Username: "alice", Source: SourceDomain, Principal: `HOME\alice`, Groups: []string{"Family"}, QuotaBytes: &q, By: "cade"}); err != nil {
		t.Fatal(err)
	}
	p := &Provisioner{Store: s, Users: users, Domain: dir, Homes: homes, Mail: mail, Apps: apps, RandomPassword: func() string { return "Rand0m-Very-Long-Password!" }}
	// The directory fails: nothing else runs, everything can run again.
	res, err := p.Run(ctx, r.ID)
	if !errors.Is(err, ErrIncomplete) || stepStatus(res.Request)[StepAccount] != StepFailed || len(res.Request.Steps) != 1 {
		t.Fatalf("first run = %+v %v", res.Request.Steps, err)
	}
	// Then the home folder fails; the rest is done.
	res, err = p.Run(ctx, r.ID)
	st := stepStatus(res.Request)
	if !errors.Is(err, ErrIncomplete) || st[StepAccount] != StepOK || st[StepHome] != StepFailed || st[StepMailbox] != StepOK || st[StepGroups] != StepOK {
		t.Fatalf("second run = %+v %v", res.Request.Steps, err)
	}
	if dir.pw["alice"] != "Rand0m-Very-Long-Password!" || dir.groups["Family"][0] != "alice" || mail.boxes["alice"] == "" || apps.granted[0] != `HOME\alice` {
		t.Errorf("dir %+v groups %v mail %v apps %v", dir.pw, dir.groups, mail.boxes, apps.granted)
	}
	// The chosen password waits as a claim; the request holds it no more.
	if h, _ := s.passwordHash(ctx, r.ID); h != "" {
		t.Error("hash still on the request")
	}
	if _, ok := s.MatchClaim(ctx, "ALICE", "wrong-Password-1"); ok {
		t.Error("claim matched a wrong password")
	}
	if c, ok := s.MatchClaim(ctx, "Alice", "Family-Photos-2026"); !ok || c.RequestID != r.ID {
		t.Error("claim doesn't match the chosen password")
	}
	var anchors int
	_ = s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM mfa_required WHERE anchor = ?`, res.Request.AccountRef()).Scan(&anchors)
	if anchors != 1 {
		t.Error("two-factor sign-in isn't required for the account's anchor")
	}
	// The account is off until its first second factor; its claim is
	// bound to the account and its password's last-set time.
	if dir.accounts["alice"].Enabled {
		t.Error("the new account is on before two-factor sign-in")
	}
	if c, ok := s.GetClaim(ctx, "alice"); !ok || c.GUID != res.Request.AccountRef() || c.PwdLastSet != 1000 || c.PasswordSet {
		t.Errorf("claim = %+v", c)
	}
	homes.fail = nil
	res, err = p.Run(ctx, r.ID)
	if err != nil || !res.Request.Provisioned || *homes.made["alice"] != q || dir.n != 1 || len(dir.groups["Family"]) != 1 {
		t.Fatalf("third run = %+v %v (accounts made %d)", res.Request.Steps, err, dir.n)
	}
	// The domain account replaced by another with the same name: reported,
	// never taken as this request's.
	dir.accounts["alice"] = &DomainAccount{Exists: true, GUID: "99999999-1111-2222-3333-444444444444"}
	_ = s.saveSteps(ctx, r.ID, nil, false)
	if res, err := p.Run(ctx, r.ID); err == nil || stepStatus(res.Request)[StepAccount] != StepFailed {
		t.Errorf("replaced account = %v", err)
	}
	// Claims expire.
	s.Now = func() time.Time { return time.Now().Add(ClaimTTL + time.Hour) }
	if _, ok := s.MatchClaim(ctx, "alice", "Family-Photos-2026"); ok {
		t.Error("an expired claim matched")
	}
}

// Only the account whose objectGUID the request recorded is ever its own:
// an account found under the name is someone else's, however it got there
// (made 48 hours after an interrupted run, or a minute before), and is
// never changed.
func TestProvisionDomainNeverAdopts(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	dir := &fakeDir{accounts: map[string]*DomainAccount{}, pw: map[string]string{}, groups: map[string][]string{}}
	p := &Provisioner{Store: s, Users: &auth.Users{DB: s.DB}, Domain: dir}
	r, _ := s.Create(ctx, newReq("alice", "a"))
	_, _ = s.Approve(ctx, r.ID, Decision{Username: "alice", Source: SourceDomain, Principal: `HOME\alice`})
	// An interrupted run left the step "running" two days ago; an
	// administrator made an account "alice" since.
	_ = s.saveSteps(ctx, r.ID, []Step{{Name: StepAccount, Status: StepRunning, At: s.now().Add(-48 * time.Hour)}}, false)
	dir.accounts["alice"] = &DomainAccount{Exists: true, GUID: "admins-own", Enabled: true, PwdLastSet: 5}
	res, err := p.Run(ctx, r.ID)
	if err == nil || stepStatus(res.Request)[StepAccount] != StepFailed || res.Request.AccountRef() != "" {
		t.Fatalf("someone else's account adopted: %+v %v", res.Request.Steps, err)
	}
	if !dir.accounts["alice"].Enabled || s.HasClaim(ctx, "alice") {
		t.Fatal("someone else's account was changed or claimed")
	}
	var n int
	_ = s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM mfa_required WHERE anchor = 'admins-own'`).Scan(&n)
	if n != 0 {
		t.Error("requirement written for someone else's account")
	}
	// A crash just now ("running" since this second) and an account that
	// appeared in the same second: still not adopted without its GUID.
	_ = s.saveSteps(ctx, r.ID, []Step{{Name: StepAccount, Status: StepRunning, At: s.now()}}, false)
	dir.accounts["alice"] = &DomainAccount{Exists: true, GUID: "fresh-other", Enabled: true, PwdLastSet: 6}
	if res, err := p.Run(ctx, r.ID); err == nil || res.Request.AccountRef() != "" || !dir.accounts["alice"].Enabled {
		t.Fatalf("recent account adopted: %+v %v", res.Request.Steps, err)
	}
	// With its own recorded objectGUID a retry carries on.
	delete(dir.accounts, "alice")
	if res, err := p.Run(ctx, r.ID); err != nil || res.Request.AccountRef() == "" || dir.accounts["alice"].Enabled {
		t.Fatalf("own account = %+v %v", res.Request.Steps, err)
	}
	ref := strings.ToLower(dir.accounts["alice"].GUID)
	// A later run finds it by its objectGUID; one replaced under the name
	// (another GUID) isn't it and is left alone.
	if res, err := p.Run(ctx, r.ID); err != nil || res.Request.AccountRef() != ref {
		t.Fatalf("rerun = %v", err)
	}
	dir.accounts["alice"] = &DomainAccount{Exists: true, GUID: "replacement", Enabled: true, PwdLastSet: 9}
	_ = s.saveSteps(ctx, r.ID, nil, false)
	if res, err := p.Run(ctx, r.ID); err == nil || stepStatus(res.Request)[StepAccount] != StepFailed || !dir.accounts["alice"].Enabled {
		t.Fatalf("replacement = %+v %v", res.Request.Steps, err)
	}
}

// An approval whose account never got made doesn't keep the hash past the
// claim time; a rename can't strand an account made with the request's
// hash.
func TestApprovedHashAndRename(t *testing.T) {
	s, c := newStore(t)
	ctx := context.Background()
	users := &auth.Users{DB: s.DB}
	r, _ := s.Create(ctx, newReq("alice", "a"))
	_, _ = s.Approve(ctx, r.ID, Decision{Username: "alice", Source: SourceLocal, Principal: "alice"})
	if _, err := users.CreateHashed(ctx, auth.NewUser{Username: "alice", Role: auth.RoleUser}, testHash); err != nil {
		t.Fatal(err)
	}
	if err := s.Rename(ctx, r.ID, "alicia", "alicia"); err == nil {
		t.Fatal("renamed away from the request's own account")
	}
	b, _ := s.Create(ctx, newReq("bob", "b"))
	_, _ = s.Approve(ctx, b.ID, Decision{Username: "bob", Source: SourceLocal, Principal: "bob"})
	c.t = c.t.Add(ClaimTTL + time.Hour)
	if _, err := s.Tidy(ctx); err != nil {
		t.Fatal(err)
	}
	if h, _ := s.passwordHash(ctx, b.ID); h != "" {
		t.Fatal("an approval without an account kept the hash")
	}
}

func TestRejectMail(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	n := newReq("alice", "a")
	n.Email = "alice@example.com"
	r, _ := s.Create(ctx, n)
	m := &fakeMailer{}
	p := &Provisioner{Store: s, Mailer: m, ServerName: "nas"}
	if _, _, err := p.Rejected(ctx, r.ID, false); !errors.Is(err, ErrNotPending) {
		t.Errorf("mail before the rejection: %v", err)
	}
	if _, err := s.Reject(ctx, r.ID, "Ask Dad first.", "cade"); err != nil {
		t.Fatal(err)
	}
	// Not told unless the administrator chose to.
	if _, st, err := p.Rejected(ctx, r.ID, false); err != nil || st.Status != StepSkipped || len(m.sent) != 0 {
		t.Fatalf("unasked mail: %+v %v %v", st, err, m.sent)
	}
	if _, st, err := p.Rejected(ctx, r.ID, true); err != nil || st.Status != StepOK {
		t.Fatal(st, err)
	}
	if _, _, err := p.Rejected(ctx, r.ID, true); err != nil || len(m.sent) != 1 || !strings.Contains(m.sent[0], "Ask Dad first.") {
		t.Errorf("sent %v", m.sent)
	}
}

func TestRandomPassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		pw := RandomPassword()
		if len(pw) != 32 || CheckPassword(pw, "x") != nil || seen[pw] {
			t.Fatalf("%q", pw)
		}
		seen[pw] = true
	}
}
