package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/domain"
	"github.com/hardyos/hardyos/daemon/internal/events"
	"github.com/hardyos/hardyos/daemon/internal/jobs"
	"github.com/hardyos/hardyos/daemon/internal/notify"
	"github.com/hardyos/hardyos/daemon/internal/priv"
	"github.com/hardyos/hardyos/daemon/internal/signup"
	"github.com/hardyos/hardyos/daemon/internal/smb"
	"github.com/hardyos/hardyos/daemon/internal/store"
	"github.com/hardyos/hardyos/daemon/internal/updates"
)

// signupEnv is a server whose sign-in page offers "Request an account",
// optionally with a domain (the fake DC of the domain sign-in tests, plus
// the account, group and home folder ops an approval uses). It believes
// X-Forwarded-For from loopback, so requests can come from the LAN
// (192.168.1.0/24) or the internet.
type signupEnv struct {
	*testEnv
	server *Server
	dc     *signinDC
	admin  *client
	center *notify.Center
	homes  *signupHomesFake
	mailer *signupMailer
}

type signupHomesFake struct {
	mu     sync.Mutex
	quotas map[string]*uint64
}

type signupMailer struct {
	mu   sync.Mutex
	sent []string
}

func (m *signupMailer) Available(context.Context) string { return "" }
func (m *signupMailer) Send(_ context.Context, to, subject, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, to+" "+subject)
	return nil
}

func newSignupEnv(t *testing.T, withDomain bool) *signupEnv {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(t.TempDir(), "priv.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ps := &priv.Server{AllowedUIDs: []uint32{uint32(os.Getuid())}}
	priv.RegisterBuiltins(ps)
	dc := &signinDC{provisioned: true, reachable: true, accounts: map[string]*domain.UserGroups{}, passwords: map[string]string{},
		adminsSID: signinAdminsSID, groups: []domain.Group{{Name: "Family", SID: signinDomainSID + "-1104", Members: []string{}},
			{Name: "Domain Admins", SID: signinDomainSID + "-512", Members: []string{"Helpers"}},
			{Name: "Helpers", SID: signinDomainSID + "-1110", Members: []string{}},
			{Name: "Odd Name", SID: signinDomainSID + "-516", Members: []string{}}}}
	homes := &signupHomesFake{quotas: map[string]*uint64{}}
	if withDomain {
		dc.register(ps)
		registerSignupDCOps(ps, dc, homes)
	}
	go func() { _ = ps.Serve(ctx, ln) }()
	pc := priv.NewClient(sock)
	broker := events.NewBroker()
	m := &jobs.Manager{DB: db, Events: broker}
	RegisterJobKinds(m, pc)
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	center := &notify.Center{DB: db, Events: broker}
	upd := &updates.Service{Priv: pc, Jobs: m, DB: db, Dir: t.TempDir(), Notify: center}
	s := New(Config{DB: db, Jobs: m, Events: broker, Priv: pc, Insecure: true, Kerberos: dc, DomainInfoTTL: time.Millisecond,
		Notify: center, Updates: upd, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	s.inside.lanFor = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")} }
	s.inside.routerFor = func() (netip.Addr, string) { return netip.MustParseAddr("192.168.1.1"), testRouterMAC }
	s.signup.minFill = 0
	mailer := &signupMailer{}
	srv := httptest.NewServer(s)
	t.Cleanup(func() {
		srv.Close()
		cancel()
		m.Wait()
		db.Close()
	})
	e := &signupEnv{testEnv: &testEnv{srv: srv, db: db, broker: broker}, server: s, dc: dc, center: center, homes: homes, mailer: mailer}
	if withDomain {
		// Everything an approval does goes through the root helper, except
		// mail and apps (not installed here) and the e-mail.
		s.signup.deps = &signupDeps{Directory: &privDirectoryWriter{pc: pc}, Homes: &privHomes{pc: pc}, Mailer: mailer}
	} else {
		s.signup.deps = &signupDeps{Mailer: mailer, DomainOn: func(context.Context) (string, bool) { return "", false }}
	}
	e.admin = e.client(t)
	e.admin.do("POST", "/api/v1/setup/admin", map[string]string{"username": "cade", "password": "supersecret1"}, nil)
	e.admin.do("POST", "/api/v1/users", map[string]string{"username": "kid", "password": "kidpassword1"}, nil)
	return e
}

// registerSignupDCOps adds what an approval asks the root helper for.
func registerSignupDCOps(ps *priv.Server, dc *signinDC, homes *signupHomesFake) {
	ps.Handle(priv.OpDomainUsers, func(context.Context, json.RawMessage) (any, error) {
		dc.mu.Lock()
		defer dc.mu.Unlock()
		res := priv.DomainUsersResult{Users: []domain.User{}}
		for _, g := range dc.accounts {
			res.Users = append(res.Users, domain.User{Username: g.Username, Enabled: g.Enabled, ObjectGUID: g.ObjectGUID, Created: "2026-01-01T00:00:00Z"})
		}
		return res, nil
	})
	ps.Handle(priv.OpDomainUserCreate, func(_ context.Context, raw json.RawMessage) (any, error) {
		var a domain.NewUser
		_ = json.Unmarshal(raw, &a)
		if err := domain.CheckUsername(a.Username); err != nil {
			return nil, priv.Errorf(priv.CodeBadArgs, "%v", err)
		}
		if err := domain.CheckPassword(a.Password, a.Username); err != nil {
			return nil, priv.Errorf(priv.CodeBadArgs, "%v", err)
		}
		dc.mu.Lock()
		_, exists := dc.accounts[strings.ToLower(a.Username)]
		dc.mu.Unlock()
		if exists {
			return nil, priv.Errorf(priv.CodeBadArgs, "a user called %s already exists", a.Username)
		}
		g := dc.add(a.Username, a.Password)
		dc.mu.Lock()
		g.PwdLastSet = time.Now().Unix() - 100
		dc.nextRID++
		g.ObjectGUID = fmt.Sprintf("%08d-aaaa-bbbb-cccc-dddddddddddd", dc.nextRID)
		g.SID = fmt.Sprintf("%s-%d", signinDomainSID, 1200+dc.nextRID)
		dc.mu.Unlock()
		return domain.User{Username: a.Username, Enabled: true, ObjectGUID: g.ObjectGUID, Created: time.Now().UTC().Format(time.RFC3339)}, nil
	})
	ps.Handle(priv.OpDomainUserPassword, func(_ context.Context, raw json.RawMessage) (any, error) {
		var a domain.PasswordReset
		_ = json.Unmarshal(raw, &a)
		if dc.onWrite != nil {
			dc.onWrite("password", a.Username)
		}
		if err := domain.CheckPassword(a.Password, a.Username); err != nil {
			return nil, priv.Errorf(priv.CodeBadArgs, "%v", err)
		}
		dc.mu.Lock()
		defer dc.mu.Unlock()
		g, ok := dc.accounts[strings.ToLower(a.Username)]
		if !ok {
			return nil, priv.Errorf(priv.CodeBadArgs, "no such user")
		}
		if a.ObjectGUID != "" && !strings.EqualFold(a.ObjectGUID, g.ObjectGUID) {
			return nil, priv.Errorf(priv.CodeBadArgs, "%s isn't the expected account any more", a.Username)
		}
		dc.passwords[strings.ToLower(a.Username)] = a.Password
		dc.accounts[strings.ToLower(a.Username)].PwdLastSet = time.Now().Unix()
		return domain.User{Username: a.Username}, nil
	})
	ps.Handle(priv.OpDomainUserEnable, func(_ context.Context, raw json.RawMessage) (any, error) {
		var a priv.DomainUserEnableArgs
		_ = json.Unmarshal(raw, &a)
		if dc.onWrite != nil {
			dc.onWrite("enabled", a.Username)
		}
		dc.mu.Lock()
		defer dc.mu.Unlock()
		g, ok := dc.accounts[strings.ToLower(a.Username)]
		if !ok {
			return nil, priv.Errorf(priv.CodeBadArgs, "no such user")
		}
		if a.ObjectGUID != "" && !strings.EqualFold(a.ObjectGUID, g.ObjectGUID) {
			return nil, priv.Errorf(priv.CodeBadArgs, "%s isn't the expected account any more", a.Username)
		}
		g.Enabled = a.Enabled
		return domain.User{Username: a.Username, Enabled: a.Enabled}, nil
	})
	ps.Handle(priv.OpDomainUserDelete, func(_ context.Context, raw json.RawMessage) (any, error) {
		var a priv.DomainUserRef
		_ = json.Unmarshal(raw, &a)
		if dc.onWrite != nil {
			dc.onWrite("delete", a.Username)
		}
		dc.mu.Lock()
		defer dc.mu.Unlock()
		if _, ok := dc.accounts[strings.ToLower(a.Username)]; !ok {
			return nil, priv.Errorf(priv.CodeBadArgs, "no such user")
		}
		delete(dc.accounts, strings.ToLower(a.Username))
		delete(dc.passwords, strings.ToLower(a.Username))
		return map[string]string{"deleted": a.Username}, nil
	})
	ps.Handle(priv.OpDomainGroupUpdate, func(_ context.Context, raw json.RawMessage) (any, error) {
		var a domain.GroupUpdate
		_ = json.Unmarshal(raw, &a)
		dc.mu.Lock()
		defer dc.mu.Unlock()
		for i := range dc.groups {
			if dc.groups[i].Name == a.Name {
				dc.groups[i].Members = append(dc.groups[i].Members, a.Add...)
				for _, u := range a.Add {
					if g := dc.accounts[strings.ToLower(u)]; g != nil {
						g.Groups = append(g.Groups, a.Name)
						g.GroupSIDs = append(g.GroupSIDs, dc.groups[i].SID)
					}
				}
				return dc.groups[i], nil
			}
		}
		return nil, priv.Errorf(priv.CodeBadArgs, "no such group")
	})
	ps.Handle(priv.OpFilesStatus, func(context.Context, json.RawMessage) (any, error) {
		return smb.Status{Available: true, Joined: true, Settings: smb.Settings{Homes: smb.HomesSettings{Enabled: true, Pool: "tank", QuotaBytes: 50 << 30}}}, nil
	})
	ps.Handle(priv.OpFilesHomeEnsure, func(_ context.Context, raw json.RawMessage) (any, error) {
		var a smb.HomeArgs
		_ = json.Unmarshal(raw, &a)
		homes.mu.Lock()
		defer homes.mu.Unlock()
		homes.quotas[a.Username] = a.QuotaBytes
		return smb.HomeResult{Dataset: "tank/homes/home." + a.Username, Created: true}, nil
	})
}

// form asks for the form (from ip; "" is the loopback, which is home).
func (e *signupEnv) form(t *testing.T, c *client, ip string) SignupInfo {
	t.Helper()
	var info SignupInfo
	if code := doFrom(c, ip, "GET", "/api/v1/signup", nil, &info); code != 200 {
		t.Fatalf("GET /signup = %d", code)
	}
	return info
}

func (e *signupEnv) ask(t *testing.T, c *client, ip string, req SignupRequest) (int, map[string]any) {
	t.Helper()
	if req.FormToken == "" {
		req.FormToken = e.form(t, c, ip).FormToken
	}
	var out map[string]any
	code := doFrom(c, ip, "POST", "/api/v1/signup", req, &out)
	return code, out
}

func (e *signupEnv) settings(t *testing.T, enabled, public bool) {
	t.Helper()
	if code := e.admin.do("PUT", "/api/v1/signup/settings", signup.Settings{Enabled: enabled, AllowPublic: public}, nil); code != 200 {
		t.Fatalf("settings = %d", code)
	}
}

func (e *signupEnv) requests(t *testing.T, state string) []map[string]any {
	t.Helper()
	var list []map[string]any
	if code := e.admin.do("GET", "/api/v1/signup/requests?state="+state, nil, &list); code != 200 {
		t.Fatalf("list = %d", code)
	}
	return list
}

const signupPW = "Family-Photos-2026"

func person(name string) SignupRequest {
	return SignupRequest{DisplayName: "Person " + name, Username: name, Password: signupPW}
}

func TestSignupOffByDefaultAndHomeOnly(t *testing.T) {
	e := newSignupEnv(t, false)
	anon := e.client(t)
	if info := e.form(t, anon, ""); info.Offered || info.FormToken != "" {
		t.Fatalf("offered while off: %+v", info)
	}
	if code, out := e.ask(t, anon, "", person("alice")); code != 404 || out["code"] != "signup_off" {
		t.Fatalf("request while off = %d %v", code, out)
	}
	// Only administrators change it.
	kid := e.client(t)
	kid.do("POST", "/api/v1/auth/login", map[string]string{"username": "kid", "password": "kidpassword1"}, nil)
	if code := kid.do("PUT", "/api/v1/signup/settings", signup.Settings{Enabled: true}, nil); code != 403 {
		t.Fatalf("kid turned it on: %d", code)
	}
	e.settings(t, true, false)
	// At home and on the LAN: offered. From the internet: not.
	for _, ip := range []string{"", "192.168.1.40"} {
		if info := e.form(t, anon, ip); !info.Offered || info.FormToken == "" || info.UsernameMax != 20 || info.PasswordMin != 10 {
			t.Fatalf("form from %q = %+v", ip, info)
		}
	}
	if info := e.form(t, anon, outsideIP); info.Offered {
		t.Fatal("offered on the internet without allowing it")
	}
	tok := e.form(t, anon, "192.168.1.40").FormToken
	if code, _ := e.ask(t, anon, outsideIP, SignupRequest{DisplayName: "X", Username: "xavier", Password: signupPW, FormToken: tok}); code != 404 {
		t.Fatalf("request from the internet = %d", code)
	}
	e.settings(t, true, true)
	if info := e.form(t, anon, outsideIP); !info.Offered {
		t.Fatal("not offered on the internet once allowed")
	}
	// A token is bound to the address it was given to.
	if code, out := e.ask(t, anon, outsideIP, SignupRequest{DisplayName: "X", Username: "xavier", Password: signupPW, FormToken: tok}); code != 400 || out["code"] != "form_expired" {
		t.Fatalf("token from another address = %d %v", code, out)
	}
	code, _ := e.ask(t, anon, outsideIP, person("xavier"))
	if code != 202 {
		t.Fatalf("public request = %d", code)
	}
	list := e.requests(t, "pending")
	if len(list) != 1 || list[0]["origin"] != "public" || list[0]["from"] != "203.0.113.0/24 (the internet)" {
		t.Fatalf("list = %v", list)
	}
	// Turned off again: the form and the endpoint are gone.
	e.settings(t, false, true)
	if info := e.form(t, anon, ""); info.Offered {
		t.Fatal("offered after turning off")
	}
	if code, _ := e.ask(t, anon, "", person("yara")); code != 404 {
		t.Fatalf("request after turning off = %d", code)
	}
}

func TestSignupValidationAndRobots(t *testing.T) {
	e := newSignupEnv(t, false)
	e.settings(t, true, false)
	c := e.client(t)
	// Names: rules, reserved, look-alikes and existing accounts all get the
	// same "can't use that name".
	for i, name := range []string{"admin", "Adm1n", "r00t", "domain-admins", "krbtgt", "cade", "cad3", "k1d", "hardyd"} {
		code, out := e.ask(t, c, fmt.Sprintf("192.168.1.%d", 100+i), person(name))
		if code != 400 || out["code"] != "name_unavailable" || out["message"] != signup.ErrNameUnavailable.Error() {
			t.Errorf("%s = %d %v", name, code, out)
		}
	}
	e2 := newSignupEnv(t, false) // a fresh limiter for the rest
	e2.settings(t, true, false)
	c = e2.client(t)
	for _, tc := range []struct {
		req  SignupRequest
		code string
	}{
		{SignupRequest{DisplayName: "A", Username: "a", Password: signupPW}, "invalid"},
		{SignupRequest{DisplayName: "", Username: "anna", Password: signupPW}, "invalid"},
		{SignupRequest{DisplayName: "Anna", Username: "anna", Password: "short"}, "weak_password"},
		{SignupRequest{DisplayName: "Anna", Username: "anna", Password: "Anna-likes-cats-1"}, "weak_password"},
		{SignupRequest{DisplayName: "Anna", Username: "anna", Password: signupPW, Email: "anna@x.com\r\nBcc: a@b.c"}, "invalid"},
	} {
		if code, out := e2.ask(t, c, "192.168.1.11", tc.req); code != 400 || out["code"] != tc.code {
			t.Errorf("%+v = %d %v", tc.req, code, out)
		}
	}
	// Oversized bodies are refused.
	big := person("bigbody")
	big.Note = strings.Repeat("x", 10<<10)
	if code, _ := e2.ask(t, e2.client(t), "192.168.1.12", big); code != 400 {
		t.Errorf("big body = %d", code)
	}
	// The honeypot and a form sent too fast: answered like a request,
	// nothing stored.
	hp := person("robot")
	hp.Website = "http://spam.example"
	if code, out := e2.ask(t, e2.client(t), "192.168.1.13", hp); code != 202 || out["status"] != "pending" {
		t.Errorf("honeypot = %d %v", code, out)
	}
	e2.server.signup.minFill = time.Hour
	if code, _ := e2.ask(t, e2.client(t), "192.168.1.14", person("speedy")); code != 202 {
		t.Errorf("too fast = %d", code)
	}
	e2.server.signup.minFill = 0
	if got := e2.requests(t, ""); len(got) != 0 {
		t.Errorf("robots stored: %v", got)
	}
	// A missing or forged token.
	if code, out := e2.ask(t, e2.client(t), "192.168.1.15", SignupRequest{DisplayName: "N", Username: "nora", Password: signupPW, FormToken: "AAAA"}); code != 400 || out["code"] != "form_expired" {
		t.Errorf("forged token = %d %v", code, out)
	}
}

func TestSignupRateLimitsAndCaps(t *testing.T) {
	e := newSignupEnv(t, false)
	e.settings(t, true, true)
	c := e.client(t)
	// Three waiting requests per address (IPv6: per /64), whatever the
	// address within it.
	for i, ip := range []string{"2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::9"} {
		if code, out := e.ask(t, c, ip, person(fmt.Sprintf("kid%c", 'a'+i))); code != 202 {
			t.Fatalf("request %d = %d %v", i, code, out)
		}
	}
	if code, out := e.ask(t, c, "2001:db8:1:2::3", person("kidd")); code != 429 || out["code"] != "signup_addr_full" {
		t.Fatalf("past the per-address cap = %d %v", code, out)
	}
	// Five attempts an hour per address, accepted or not.
	e.ask(t, c, "2001:db8:1:2::4", person("kide"))
	if code, out := e.ask(t, c, "2001:db8:1:2::5", person("kidg")); code != 429 || out["code"] != "rate_limited" {
		t.Fatalf("sixth attempt = %d %v", code, out)
	}
	// Another /64 is another address.
	if code, _ := e.ask(t, c, "2001:db8:1:3::1", person("kidf")); code != 202 {
		t.Fatalf("other /64 = %d", code)
	}
	// The total cap: past MaxPending, a calm refusal.
	for i := len(e.requests(t, "pending")); i < signup.MaxPending; i++ {
		_, err := e.server.signup.store.Create(context.Background(), signup.New{Username: fmt.Sprintf("p%c%c", "abcdefghjkpqstuxyz"[i/18], "abcdefghjkpqstuxyz"[i%18]),
			DisplayName: "P", PasswordHash: "$argon2id$x", AddrKey: fmt.Sprint(i), Origin: signup.OriginHome})
		if err != nil {
			t.Fatal(err)
		}
	}
	if code, out := e.ask(t, c, "192.168.1.30", person("latecomer")); code != 503 || out["code"] != "signup_full" {
		t.Fatalf("past the total cap = %d %v", code, out)
	}
	// Administrators heard about it once, not once per request.
	n, _ := e.center.List(context.Background(), true, 100)
	alerts := 0
	for _, x := range n {
		if x.Kind == "account.request" {
			alerts++
		}
	}
	if alerts != 1 {
		t.Errorf("%d alerts for %d requests", alerts, 4)
	}
}

func TestSignupApproveLocal(t *testing.T) {
	e := newSignupEnv(t, false)
	e.settings(t, true, false)
	c := e.client(t)
	req := person("alice")
	req.Email = "alice@example.com"
	req.Note = "It's Alice, Dad's sister"
	if code, _ := e.ask(t, c, "192.168.1.20", req); code != 202 {
		t.Fatal(code)
	}
	if code, out := e.ask(t, e.client(t), "192.168.1.21", person("a1ice")); code != 400 || out["code"] != "name_unavailable" {
		t.Fatalf("look-alike of a pending request = %d %v", code, out)
	}
	// Waiting is no account: nothing signs in with it.
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": signupPW}, nil); code != 401 {
		t.Fatalf("pending request signed in: %d", code)
	}
	list := e.requests(t, "pending")
	if len(list) != 1 || list[0]["note"] != req.Note || list[0]["email"] != req.Email || list[0]["from"] != "192.168.1.0/24 (home network)" {
		t.Fatalf("list = %v", list)
	}
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), "argon2") || strings.Contains(string(raw), "192.168.1.20") || strings.Contains(string(raw), "password") {
		t.Fatalf("the list shows too much: %s", raw)
	}
	id := int(list[0]["id"].(float64))
	// Users can't see or decide requests.
	kid := e.client(t)
	kid.do("POST", "/api/v1/auth/login", map[string]string{"username": "kid", "password": "kidpassword1"}, nil)
	if code := kid.do("GET", "/api/v1/signup/requests", nil, nil); code != 403 {
		t.Fatalf("kid listed requests: %d", code)
	}
	if code := kid.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", id), map[string]any{}, nil); code != 403 {
		t.Fatalf("kid approved: %d", code)
	}
	// Local accounts have no groups or home folder to choose.
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", id), map[string]any{"groups": []string{"Domain Admins"}}, nil); code != 400 {
		t.Fatalf("groups for a local account = %d", code)
	}
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", id), map[string]any{"username": "kid"}, nil); code != 409 {
		t.Fatalf("approved under an existing name = %d", code)
	}
	var acc JobAccepted
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", id), map[string]any{}, &acc); code != 202 {
		t.Fatalf("approve = %d", code)
	}
	j := waitJob(t, e.admin, acc.Job.(map[string]any)["id"].(string))
	if j["state"] != "succeeded" {
		t.Fatalf("job = %v", j)
	}
	if code, out := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", id), map[string]any{}, nil), ""; code != 409 {
		t.Fatalf("second approval = %d %s", code, out)
	}
	got := e.requests(t, "approved")
	if len(got) != 1 || got[0]["provisioned"] != true || got[0]["accountSource"] != "local" {
		t.Fatalf("approved = %v", got)
	}
	// Signing in: the chosen password, then two-factor set-up first.
	var ch LoginChallenge
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": signupPW}, &ch); code != 202 || ch.Step != auth.NeedEnroll {
		t.Fatalf("first sign-in = %d %+v", code, ch)
	}
	e.mailer.mu.Lock()
	sent := append([]string{}, e.mailer.sent...)
	e.mailer.mu.Unlock()
	if len(sent) != 1 || sent[0] != "alice@example.com Your account is ready" {
		t.Errorf("mail = %v", sent)
	}
	// The audit log has the request, the approval and the steps.
	var entries []map[string]any
	e.admin.do("GET", "/api/v1/audit?action=signup.", nil, &entries)
	actions := map[string]bool{}
	for _, x := range entries {
		actions[x["action"].(string)] = true
	}
	for _, a := range []string{"signup.request", "signup.approve", "signup.step", "signup.settings"} {
		if !actions[a] {
			t.Errorf("no %s in the audit log (%v)", a, actions)
		}
	}
}

func TestSignupReject(t *testing.T) {
	e := newSignupEnv(t, false)
	e.settings(t, true, false)
	c := e.client(t)
	req := person("bob")
	req.Email = "bob@example.com"
	e.ask(t, c, "192.168.1.20", req)
	id := int(e.requests(t, "pending")[0]["id"].(float64))
	var acc JobAccepted
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/reject", id), map[string]string{"reason": "Who are you?"}, &acc); code != 202 {
		t.Fatalf("reject = %d", code)
	}
	if j := waitJob(t, e.admin, acc.Job.(map[string]any)["id"].(string)); j["state"] != "succeeded" {
		t.Fatalf("job = %v", j)
	}
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", id), map[string]any{}, nil); code != 409 {
		t.Fatalf("approve after reject = %d", code)
	}
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/reject", id), map[string]any{}, nil); code != 409 {
		t.Fatalf("reject twice = %d", code)
	}
	got := e.requests(t, "rejected")
	if len(got) != 1 || got[0]["rejectReason"] != "Who are you?" || got[0]["mailed"] != true {
		t.Fatalf("rejected = %v", got)
	}
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": signupPW}, nil); code != 401 {
		t.Fatalf("rejected request signed in: %d", code)
	}
	// The name is free again.
	if code, _ := e.ask(t, e.client(t), "192.168.1.21", person("bob")); code != 202 {
		t.Fatalf("asking again = %d", code)
	}
}

func TestSignupExpiry(t *testing.T) {
	e := newSignupEnv(t, false)
	e.settings(t, true, false)
	e.ask(t, e.client(t), "192.168.1.20", person("carl"))
	id := int(e.requests(t, "pending")[0]["id"].(float64))
	e.server.signup.store.Now = func() time.Time { return time.Now().Add(signup.RequestTTL + time.Hour) }
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", id), map[string]any{}, nil); code != 409 {
		t.Fatalf("approve after expiry = %d", code)
	}
	if got := e.requests(t, "expired"); len(got) != 1 {
		t.Fatalf("expired = %v", got)
	}
}

func TestSignupApproveDomain(t *testing.T) {
	e := newSignupEnv(t, true)
	e.settings(t, true, false)
	e.dc.add("alice", "Al1ce-Passw0rd!", "Family")
	c := e.client(t)
	// A domain account's name or a domain group's can't be asked for.
	for _, n := range []string{"alice", "family"} {
		r := person(n)
		r.Password = "Photos-Of-2026!"
		if code, out := e.ask(t, c, "192.168.1.20", r); code != 400 || out["code"] != "name_unavailable" {
			t.Fatalf("%s = %d %v", n, code, out)
		}
	}
	if code, _ := e.ask(t, c, "192.168.1.20", person("emma")); code != 202 {
		t.Fatal(code)
	}
	id := int(e.requests(t, "pending")[0]["id"].(float64))
	var view SignupSettingsView
	e.admin.do("GET", "/api/v1/signup/settings", nil, &view)
	if !view.Domain || view.NetBIOS != "HOME" || view.Homes != "" || view.DefaultQuotaBytes != 50<<30 || view.Pending != 1 {
		t.Fatalf("settings = %+v", view)
	}
	path := fmt.Sprintf("/api/v1/signup/requests/%d/approve", id)
	if code := e.admin.do("POST", path, map[string]any{"groups": []string{"Nope"}}, nil); code != 400 {
		t.Fatalf("unknown group = %d", code)
	}
	if code := e.admin.do("POST", path, map[string]any{"username": "alice"}, nil); code != 409 {
		t.Fatalf("a domain account's name = %d", code)
	}
	if code := e.admin.do("POST", path, map[string]any{"quotaBytes": 5}, nil); code != 400 {
		t.Fatalf("tiny quota = %d", code)
	}
	var acc JobAccepted
	q := uint64(20 << 30)
	if code := e.admin.do("POST", path, map[string]any{"groups": []string{"family"}, "quotaBytes": q}, &acc); code != 202 {
		t.Fatalf("approve = %d", code)
	}
	if j := waitJob(t, e.admin, acc.Job.(map[string]any)["id"].(string)); j["state"] != "succeeded" {
		t.Fatalf("job = %v", j)
	}
	got := e.requests(t, "approved")[0]
	if got["principal"] != `HOME\emma` || got["accountSource"] != "domain" || got["provisioned"] != true {
		t.Fatalf("approved = %v", got)
	}
	e.homes.mu.Lock()
	hq := e.homes.quotas["emma"]
	e.homes.mu.Unlock()
	if hq == nil || *hq != q {
		t.Errorf("home quota = %v", hq)
	}
	e.dc.mu.Lock()
	first := e.dc.passwords["emma"]
	groups := strings.Join(e.dc.accounts["emma"].Groups, ",")
	e.dc.mu.Unlock()
	if first == signupPW || len(first) != 32 || groups != "Domain Users,Family" {
		t.Fatalf("domain account: password %q groups %s", first, groups)
	}
	// A wrong password doesn't claim anything.
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "emma", "password": "Wrong-Passw0rd!"}, nil); code != 401 {
		t.Fatalf("wrong password = %d", code)
	}
	// The first sign-in with the chosen password sets it in the domain,
	// then two-factor set-up comes first.
	var ch LoginChallenge
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "emma", "password": signupPW}, &ch); code != 202 || ch.Step != auth.NeedEnroll {
		t.Fatalf("first sign-in = %d %+v", code, ch)
	}
	e.dc.mu.Lock()
	now := e.dc.passwords["emma"]
	e.dc.mu.Unlock()
	if now != signupPW {
		t.Fatal("the chosen password wasn't set in the domain")
	}
	// Until a second factor is confirmed the account stays off (no SMB or
	// Windows sign-in) and the claim lets only the chosen password in.
	e.dc.mu.Lock()
	on := e.dc.accounts["emma"].Enabled
	e.dc.mu.Unlock()
	if on || !e.server.signup.store.HasClaim(context.Background(), "emma") {
		t.Fatalf("before two-factor: enabled %t, claim %t", on, e.server.signup.store.HasClaim(context.Background(), "emma"))
	}
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "emma", "password": signupPW}, &ch); code != 202 || ch.Step != auth.NeedEnroll {
		t.Fatalf("second sign-in before two-factor = %d %+v", code, ch)
	}
	// Confirming the first factor turns the account on and ends the claim.
	kit := newTOTPKit(e.server)
	kit.enroll(t, `HOME\emma`)
	e.dc.mu.Lock()
	on = e.dc.accounts["emma"].Enabled
	e.dc.mu.Unlock()
	if !on || e.server.signup.store.HasClaim(context.Background(), "emma") {
		t.Fatalf("after two-factor: enabled %t, claim %t", on, e.server.signup.store.HasClaim(context.Background(), "emma"))
	}
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "emma", "password": signupPW}, &ch); code != 202 || ch.Step != auth.NeedCode {
		t.Fatalf("sign-in after two-factor = %d %+v", code, ch)
	}
	// Approved accounts keep their last factor, like administrators.
	u, _ := e.server.users.GetByName(context.Background(), `HOME\emma`)
	if !auth.MustKeepFactor(context.Background(), e.db, u) {
		t.Error("an approved account may remove its last factor")
	}
	// Retrying a finished request does nothing.
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/retry", id), map[string]any{}, nil); code != 409 {
		t.Fatalf("retry when done = %d", code)
	}
}

// The name is taken in the domain between the approval and the job:
// the job fails clearly, and a retry with another name goes on.
func TestSignupNameTakenMeanwhile(t *testing.T) {
	e := newSignupEnv(t, true)
	e.settings(t, true, false)
	e.ask(t, e.client(t), "192.168.1.20", person("noah"))
	id := int(e.requests(t, "pending")[0]["id"].(float64))
	d, _, _, err := e.server.signupApproval(context.Background(), int64(id), &signup.Request{Username: "noah"}, SignupApproveRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.server.signup.store.Approve(context.Background(), int64(id), d); err != nil {
		t.Fatal(err)
	}
	e.dc.add("noah", "N0ah-Passw0rd!")
	var acc JobAccepted
	// Running it again under the taken name is refused up front.
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/retry", id), map[string]any{}, nil); code != 409 {
		t.Fatalf("retry under a taken name = %d", code)
	}
	// A job that meets the taken name anyway fails without touching it.
	job, err := e.server.cfg.Jobs.Submit(context.Background(), JobKindSignupProvision, "t", signupJobParams{ID: int64(id)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	j := waitJob(t, e.admin, job.ID)
	if j["state"] != "failed" || !strings.Contains(fmt.Sprint(j["error"]), "account") {
		t.Fatalf("job = %v", j)
	}
	got := e.requests(t, "approved")[0]
	steps := got["steps"].([]any)
	if st := steps[0].(map[string]any); st["status"] != "failed" || !strings.Contains(st["detail"].(string), "another account") {
		t.Fatalf("steps = %v", steps)
	}
	e.dc.mu.Lock()
	pw := e.dc.passwords["noah"]
	e.dc.mu.Unlock()
	if pw != "N0ah-Passw0rd!" {
		t.Fatal("someone else's account was changed")
	}
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/retry", id), map[string]any{"username": "noah2"}, &acc); code != 202 {
		t.Fatalf("retry renamed = %d", code)
	}
	if j := waitJob(t, e.admin, acc.Job.(map[string]any)["id"].(string)); j["state"] != "succeeded" {
		t.Fatalf("renamed job = %v", j)
	}
	if got := e.requests(t, "approved")[0]; got["principal"] != `HOME\noah2` || got["provisioned"] != true {
		t.Fatalf("renamed = %v", got)
	}
}

// Privileged groups need the administrator to confirm; a rejection of a
// request from the internet e-mails nobody unless asked.
func TestSignupPrivilegedGroupsAndPublicReject(t *testing.T) {
	e := newSignupEnv(t, true)
	e.settings(t, true, true)
	e.ask(t, e.client(t), "192.168.1.20", person("ruth"))
	r := person("sven")
	r.Email = "sven@example.com"
	e.ask(t, e.client(t), outsideIP, r)
	var ruth, sven int
	for _, x := range e.requests(t, "pending") {
		switch x["username"] {
		case "ruth":
			ruth = int(x["id"].(float64))
		case "sven":
			sven = int(x["id"].(float64))
		}
	}
	var out map[string]any
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", ruth), map[string]any{"groups": []string{"Domain Admins"}}, &out); code != 400 || out["code"] != "confirm_required" {
		t.Fatalf("admin group without confirming = %d %v", code, out)
	}
	// Nested in Domain Admins, or powerful only by its SID (RID 516).
	for _, g := range []string{"Helpers", "Odd Name"} {
		if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", ruth), map[string]any{"groups": []string{g}}, &out); code != 400 || out["code"] != "confirm_required" {
			t.Fatalf("%s without confirming = %d %v", g, code, out)
		}
	}
	var acc JobAccepted
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", ruth), map[string]any{"groups": []string{"Domain Admins"}, "confirmPrivileged": true}, &acc); code != 202 {
		t.Fatalf("confirmed = %d", code)
	}
	waitJob(t, e.admin, acc.Job.(map[string]any)["id"].(string))
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/reject", sven), map[string]any{"reason": "no"}, &acc); code != 202 {
		t.Fatalf("reject = %d", code)
	}
	waitJob(t, e.admin, acc.Job.(map[string]any)["id"].(string))
	e.mailer.mu.Lock()
	sent := len(e.mailer.sent)
	e.mailer.mu.Unlock()
	if sent != 0 {
		t.Fatalf("%d e-mails to a public request's address", sent)
	}
}

// A claim is for the account the request made: an administrator's password
// wins over it, and a later account under the same name never gets the
// request's password.
func TestSignupClaimBoundToAccount(t *testing.T) {
	e := newSignupEnv(t, true)
	e.settings(t, true, false)
	approve := func(name string) {
		t.Helper()
		if code, out := e.ask(t, e.client(t), "192.168.1.20", person(name)); code != 202 {
			t.Fatalf("ask %s = %d %v", name, code, out)
		}
		var list []map[string]any
		e.admin.do("GET", "/api/v1/signup/requests?state=pending", nil, &list)
		var acc JobAccepted
		if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", int(list[0]["id"].(float64))), map[string]any{}, &acc); code != 202 {
			t.Fatalf("approve %s = %d", name, code)
		}
		if j := waitJob(t, e.admin, acc.Job.(map[string]any)["id"].(string)); j["state"] != "succeeded" {
			t.Fatalf("job = %v", j)
		}
	}
	// The account deleted and made again by someone else: no claim.
	approve("olivia")
	e.dc.add("olivia", "Some0ne-Else!") // a new directory object (other GUID)
	if code := e.client(t).do("POST", "/api/v1/auth/login", map[string]string{"username": "olivia", "password": signupPW}, nil); code != 401 {
		t.Fatalf("the request's password worked on another account: %d", code)
	}
	e.dc.mu.Lock()
	pw := e.dc.passwords["olivia"]
	e.dc.mu.Unlock()
	if pw != "Some0ne-Else!" || e.server.signup.store.HasClaim(context.Background(), "olivia") {
		t.Fatalf("password %q, claim kept %t", pw, e.server.signup.store.HasClaim(context.Background(), "olivia"))
	}
	// A password set outside HardlineOS (pwdLastSet moved) ends the claim.
	approve("quinn")
	e.dc.mu.Lock()
	e.dc.accounts["quinn"].PwdLastSet += 60
	e.dc.mu.Unlock()
	if code := e.client(t).do("POST", "/api/v1/auth/login", map[string]string{"username": "quinn", "password": signupPW}, nil); code != 401 {
		t.Fatalf("claim used after an outside reset: %d", code)
	}
	if e.server.signup.store.HasClaim(context.Background(), "quinn") {
		t.Fatal("claim kept after an outside reset")
	}
	// An administrator's reset drops the claim.
	approve("piaa")
	if !e.server.signup.store.HasClaim(context.Background(), "piaa") {
		t.Fatal("no claim")
	}
	if code := e.admin.do("POST", "/api/v1/domain/users/PIAA/password", map[string]any{"password": "An0ther-Passw0rd!"}, nil); code != 200 {
		t.Fatalf("admin reset = %d", code)
	}
	if e.server.signup.store.HasClaim(context.Background(), "piaa") {
		t.Fatal("claim kept after an administrator's reset")
	}
}

// An administrator's on/off in Domain › Users wins: the claim ends, and a
// first second factor afterwards turns nothing on. Two first sign-ins at
// once both get in and keep the claim.
func TestSignupAdminDecisionWins(t *testing.T) {
	e := newSignupEnv(t, true)
	e.settings(t, true, false)
	approve := func(name string) {
		t.Helper()
		e.ask(t, e.client(t), "192.168.1.20", person(name))
		var list []map[string]any
		e.admin.do("GET", "/api/v1/signup/requests?state=pending", nil, &list)
		var acc JobAccepted
		if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", int(list[0]["id"].(float64))), map[string]any{}, &acc); code != 202 {
			t.Fatalf("approve %s = %d", name, code)
		}
		if j := waitJob(t, e.admin, acc.Job.(map[string]any)["id"].(string)); j["state"] != "succeeded" {
			t.Fatalf("job = %v", j)
		}
	}
	approve("tara")
	// Two first sign-ins at once.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = e.client(t).do("POST", "/api/v1/auth/login", map[string]string{"username": "tara", "password": signupPW}, nil)
		}(i)
	}
	wg.Wait()
	if codes[0] != 202 || codes[1] != 202 || !e.server.signup.store.HasClaim(context.Background(), "tara") {
		t.Fatalf("concurrent first sign-ins = %v, claim %t", codes, e.server.signup.store.HasClaim(context.Background(), "tara"))
	}
	// The administrator keeps it off in Domain › Users.
	if code := e.admin.do("PUT", "/api/v1/domain/users/tara/enabled", map[string]bool{"enabled": false}, nil); code != 200 {
		t.Fatalf("admin off = %d", code)
	}
	if e.server.signup.store.HasClaim(context.Background(), "tara") {
		t.Fatal("claim kept after the administrator's choice")
	}
	u, _ := e.server.users.GetByName(context.Background(), `HOME\tara`)
	e.server.signupFactorConfirmed(context.Background(), u.ID)
	e.dc.mu.Lock()
	on := e.dc.accounts["tara"].Enabled
	e.dc.mu.Unlock()
	if on {
		t.Fatal("a first factor turned on an account the administrator kept off")
	}
	if code := e.client(t).do("POST", "/api/v1/auth/login", map[string]string{"username": "tara", "password": signupPW}, nil); code != 401 {
		t.Fatalf("sign-in of an account kept off = %d", code)
	}
}
