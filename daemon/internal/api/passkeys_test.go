package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/auth/webauthntest"
	"github.com/hardyos/hardyos/daemon/internal/publish"
)

var pkTestRP = auth.RP{ID: "home.example.net", Origin: "https://nas.home.example.net", Name: "HardlineOS (nas)"}

// newPasskeyEnv is the two-factor test server with passkeys working at
// every address (the relying party rules are tested on their own).
func newPasskeyEnv(t *testing.T) *mfaEnv {
	e := newMFAEnv(t)
	e.server.passkeyRPOverride = func(*http.Request) (auth.RP, string) { return pkTestRP, "" }
	return e
}

type pkAdded struct {
	Passkey       auth.Passkey `json:"passkey"`
	RecoveryCodes []string     `json:"recoveryCodes"`
}

// addPasskey registers a passkey for the signed-in c from ip.
func addPasskey(t *testing.T, c *client, ip, pw string, a *webauthntest.Authenticator, name string, passwordless bool) pkAdded {
	t.Helper()
	var po PasskeyOptions
	if code := doFrom(c, ip, "POST", "/api/v1/auth/passkeys/register", map[string]string{"password": pw}, &po); code != 200 {
		t.Fatalf("register options = %d", code)
	}
	ans, err := a.Create(po.Options, pkTestRP.Origin)
	if err != nil {
		t.Fatal(err)
	}
	var out pkAdded
	if code := doFrom(c, ip, "POST", "/api/v1/auth/passkeys/register/confirm", map[string]any{"name": name, "passwordless": passwordless, "credential": json.RawMessage(ans)}, &out); code != 201 {
		t.Fatalf("register confirm = %d", code)
	}
	return out
}

func TestPasskeySecondFactorOnTheDesktop(t *testing.T) {
	e := newPasskeyEnv(t)
	a := webauthntest.New()
	c := e.client(t)
	e.login(t, c, "", "kid", "kidpassword1")
	// A wrong password doesn't start a registration.
	var er ErrorResponse
	if code := c.do("POST", "/api/v1/auth/passkeys/register", map[string]string{"password": "nope"}, &er); code != 401 {
		t.Fatalf("register with a wrong password = %d", code)
	}
	other := e.client(t)
	e.login(t, other, "", "kid", "kidpassword1")
	added := addPasskey(t, c, "", "kidpassword1", a, "Phone", false)
	if added.Passkey.Name != "Phone" || len(added.RecoveryCodes) != auth.RecoveryCodeCount {
		t.Fatalf("first passkey: %+v", added)
	}
	// Two-factor sign-in is on now: other sessions ended, this one goes on.
	if code := other.do("GET", "/api/v1/auth/me", nil, nil); code != 401 {
		t.Fatalf("other session after the first passkey = %d", code)
	}
	var me auth.User
	if code := c.do("GET", "/api/v1/auth/me", nil, &me); code != 200 || !me.TwoFactor.Active || me.TwoFactor.Passkeys != 1 || me.TwoFactor.Enabled {
		t.Fatalf("me = %d %+v", code, me.TwoFactor)
	}
	// From outside, the second step offers the passkey.
	c2 := e.client(t)
	var ch LoginChallenge
	if code := doFrom(c2, outsideIP, "POST", "/api/v1/auth/login", map[string]string{"username": "kid", "password": "kidpassword1"}, &ch); code != 202 || ch.Step != auth.NeedCode {
		t.Fatalf("login = %d %+v", code, ch)
	}
	if strings.Join(ch.Factors, ",") != "passkey,recovery" || len(ch.Passkey) == 0 {
		t.Fatalf("challenge %+v", ch)
	}
	// A 6-digit code isn't a factor this account has.
	if code := doFrom(c2, outsideIP, "POST", "/api/v1/auth/login/2fa", map[string]string{"challenge": ch.Challenge, "code": "123456"}, &er); code != 401 || er.Code != "no_authenticator" {
		t.Fatalf("totp for a passkey account = %d %+v", code, er)
	}
	ans, _ := a.Get(ch.Passkey, pkTestRP.Origin)
	var u auth.User
	if code := doFrom(c2, outsideIP, "POST", "/api/v1/auth/login/passkey", map[string]any{"challenge": ch.Challenge, "credential": json.RawMessage(ans)}, &u); code != 200 || u.Username != "kid" {
		t.Fatalf("passkey = %d %+v", code, u)
	}
	// The session counts as two-factor from outside.
	if code := doFrom(c2, outsideIP, "GET", "/api/v1/auth/me", nil, nil); code != 200 {
		t.Fatalf("outside session = %d", code)
	}
	// The answer can't be used again (the challenge is done).
	c3 := e.client(t)
	if code := doFrom(c3, outsideIP, "POST", "/api/v1/auth/login/passkey", map[string]any{"challenge": ch.Challenge, "credential": json.RawMessage(ans)}, &er); code != 401 || er.Code != "challenge_expired" {
		t.Fatalf("replayed = %d %+v", code, er)
	}
	// Nor on a new challenge.
	doFrom(c3, outsideIP, "POST", "/api/v1/auth/login", map[string]string{"username": "kid", "password": "kidpassword1"}, &ch)
	if code := doFrom(c3, outsideIP, "POST", "/api/v1/auth/login/passkey", map[string]any{"challenge": ch.Challenge, "credential": json.RawMessage(ans)}, &er); code != 401 || er.Code != "passkey_refused" {
		t.Fatalf("old answer on a new challenge = %d %+v", code, er)
	}
	// A recovery code works too.
	doFrom(c3, outsideIP, "POST", "/api/v1/auth/login", map[string]string{"username": "kid", "password": "kidpassword1"}, &ch)
	if code := doFrom(c3, outsideIP, "POST", "/api/v1/auth/login/2fa", map[string]string{"challenge": ch.Challenge, "code": added.RecoveryCodes[0]}, nil); code != 200 {
		t.Fatalf("recovery code = %d", code)
	}
	// Rename, list, remove.
	var pk auth.Passkey
	if code := c2.do("PATCH", "/api/v1/auth/passkeys/"+itoa(int(added.Passkey.ID)), map[string]string{"name": "Old phone"}, &pk); code != 200 || pk.Name != "Old phone" {
		t.Fatalf("rename = %d %+v", code, pk)
	}
	// Making it passwordless needs the password.
	if code := c2.do("PATCH", "/api/v1/auth/passkeys/"+itoa(int(added.Passkey.ID)), map[string]any{"passwordless": true}, &er); code != 401 {
		t.Fatalf("passwordless without the password = %d", code)
	}
	var list PasskeyList
	if code := c2.do("GET", "/api/v1/auth/passkeys", nil, &list); code != 200 || !list.Available || len(list.Passkeys) != 1 || list.RPID != "home.example.net" {
		t.Fatalf("list = %d %+v", code, list)
	}
	if code := c2.do("POST", "/api/v1/auth/passkeys/"+itoa(int(added.Passkey.ID))+"/remove", map[string]string{"password": "kidpassword1"}, nil); code != 204 {
		t.Fatalf("remove = %d", code)
	}
	// The last factor gone: two-factor sign-in is off (kid isn't an admin).
	if code := c2.do("GET", "/api/v1/auth/me", nil, &me); code != 200 || me.TwoFactor.Active || me.TwoFactor.RecoveryCodesLeft != 0 {
		t.Fatalf("after removing = %d %+v", code, me.TwoFactor)
	}
	for _, want := range []string{"auth.passkey.add", "auth.passkey.use", "auth.passkey.update", "auth.passkey.remove"} {
		if len(auditActions(e.admin, want)) == 0 {
			t.Errorf("no %s in the audit log", want)
		}
	}
}

func TestPasskeyMeetsAdminForcedEnrollment(t *testing.T) {
	e := newPasskeyEnv(t)
	a := webauthntest.New()
	e.totp.advance(8 * 24 * time.Hour)
	c := e.client(t)
	var ch LoginChallenge
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "cade", "password": "supersecret1"}, &ch); code != 202 || ch.Step != auth.NeedEnroll {
		t.Fatalf("login past grace = %d %+v", code, ch)
	}
	if strings.Join(ch.Factors, ",") != "totp,passkey" {
		t.Fatalf("enroll factors %v", ch.Factors)
	}
	var po PasskeyOptions
	if code := c.do("POST", "/api/v1/auth/login/enroll/passkey", map[string]string{"challenge": ch.Challenge}, &po); code != 200 {
		t.Fatalf("enroll passkey = %d", code)
	}
	ans, _ := a.Create(po.Options, pkTestRP.Origin)
	var res EnrollResult
	if code := c.do("POST", "/api/v1/auth/login/enroll/passkey/confirm", map[string]any{"challenge": ch.Challenge, "name": "YubiKey", "credential": json.RawMessage(ans)}, &res); code != 200 ||
		len(res.RecoveryCodes) != auth.RecoveryCodeCount || !res.User.TwoFactor.Active || res.User.TwoFactor.MustEnroll {
		t.Fatalf("confirm = %d %+v", code, res)
	}
	if code := c.do("GET", "/api/v1/users", nil, nil); code != 200 {
		t.Fatalf("admin with only a passkey = %d", code)
	}
	// An administrator can't remove the only second factor.
	var list PasskeyList
	c.do("GET", "/api/v1/auth/passkeys", nil, &list)
	var er ErrorResponse
	if code := c.do("POST", "/api/v1/auth/passkeys/"+itoa(int(list.Passkeys[0].ID))+"/remove", map[string]string{"password": "supersecret1"}, &er); code != 403 || er.Code != "required" {
		t.Fatalf("remove last = %d %+v", code, er)
	}
	// Next sign-in: a passkey step.
	c2 := e.client(t)
	c2.do("POST", "/api/v1/auth/login", map[string]string{"username": "cade", "password": "supersecret1"}, &ch)
	if ch.Step != auth.NeedCode || len(ch.Passkey) == 0 {
		t.Fatalf("second sign-in %+v", ch)
	}
	ans, _ = a.Get(ch.Passkey, pkTestRP.Origin)
	if code := c2.do("POST", "/api/v1/auth/login/passkey", map[string]any{"challenge": ch.Challenge, "credential": json.RawMessage(ans)}, nil); code != 200 {
		t.Fatalf("passkey sign-in = %d", code)
	}

	// An open session that must enroll may add a passkey (enrollment-only
	// paths) and is then let in.
	e2 := newPasskeyEnv(t)
	c3 := e2.client(t)
	e2.login(t, c3, "", "cade", "supersecret1")
	e2.totp.advance(8 * 24 * time.Hour)
	if code := c3.do("GET", "/api/v1/users", nil, &er); code != 403 || er.Code != "mfa_enrollment_required" {
		t.Fatalf("past grace = %d", code)
	}
	addPasskey(t, c3, "", "supersecret1", webauthntest.New(), "Laptop", false)
	if code := c3.do("GET", "/api/v1/users", nil, nil); code != 200 {
		t.Fatalf("after adding a passkey = %d", code)
	}
}

func TestPasskeyPasswordlessSignIn(t *testing.T) {
	e := newPasskeyEnv(t)
	a := webauthntest.New()
	c := e.client(t)
	e.login(t, c, "", "kid", "kidpassword1")
	added := addPasskey(t, c, "", "kidpassword1", a, "Phone", true)
	if !added.Passkey.Passwordless {
		t.Fatalf("not passwordless: %+v", added.Passkey)
	}
	signIn := func(cl *client, ip string) (int, ErrorResponse) {
		var po PasskeyOptions
		if code := doFrom(cl, ip, "POST", "/api/v1/auth/passkey/options", nil, &po); code != 200 || po.Token == "" {
			t.Fatalf("options = %d", code)
		}
		ans, err := a.Get(po.Options, pkTestRP.Origin)
		if err != nil {
			t.Fatal(err)
		}
		var er ErrorResponse
		code := doFrom(cl, ip, "POST", "/api/v1/auth/passkey/login", map[string]any{"token": po.Token, "credential": json.RawMessage(ans)}, &er)
		return code, er
	}
	c2 := e.client(t)
	if code, er := signIn(c2, outsideIP); code != 200 {
		t.Fatalf("passwordless = %d %+v", code, er)
	}
	// Both factors: it works from outside.
	if code := doFrom(c2, outsideIP, "GET", "/api/v1/auth/me", nil, nil); code != 200 {
		t.Fatalf("outside session = %d", code)
	}
	// Without user verification it's refused.
	a.UV = false
	if code, er := signIn(e.client(t), outsideIP); code != 401 || er.Code != "passkey_refused" {
		t.Fatalf("no UV = %d %+v", code, er)
	}
	a.UV = true
	// A turned-off account can't.
	var users []auth.User
	e.admin.do("GET", "/api/v1/users", nil, &users)
	for _, u := range users {
		if u.Username == "kid" {
			e.admin.do("PATCH", "/api/v1/users/"+itoa(int(u.ID)), map[string]any{"disabled": true}, nil)
		}
	}
	if code, _ := signIn(e.client(t), ""); code != 401 {
		t.Fatalf("disabled account = %d", code)
	}
	// Garbage answers count against the address.
	cl := e.client(t)
	for range 6 {
		var po PasskeyOptions
		doFrom(cl, "", "POST", "/api/v1/auth/passkey/options", nil, &po)
		doFrom(cl, "", "POST", "/api/v1/auth/passkey/login", map[string]any{"token": po.Token, "credential": json.RawMessage(`{"id":"x"}`)}, nil)
	}
	if code := doFrom(cl, "", "POST", "/api/v1/auth/passkey/options", nil, nil); code != 429 {
		t.Fatalf("not rate limited = %d", code)
	}
}

func TestPasskeyAdminRemovesAndUnavailableElsewhere(t *testing.T) {
	e := newPasskeyEnv(t)
	c := e.client(t)
	e.login(t, c, "", "kid", "kidpassword1")
	added := addPasskey(t, c, "", "kidpassword1", webauthntest.New(), "Phone", false)
	// Somewhere passkeys don't work: the step says why, recovery codes work.
	e.server.passkeyRPOverride = func(*http.Request) (auth.RP, string) {
		return auth.RP{}, "passkeys work at https://nas.home.example.net"
	}
	c2 := e.client(t)
	var ch LoginChallenge
	doFrom(c2, outsideIP, "POST", "/api/v1/auth/login", map[string]string{"username": "kid", "password": "kidpassword1"}, &ch)
	if len(ch.Passkey) != 0 || !strings.Contains(ch.PasskeyNote, "nas.home.example.net") {
		t.Fatalf("challenge elsewhere %+v", ch)
	}
	var er ErrorResponse
	if code := doFrom(c2, outsideIP, "POST", "/api/v1/auth/login/passkey", map[string]any{"challenge": ch.Challenge, "credential": json.RawMessage(`{}`)}, &er); code != 409 || er.Code != "passkey_unavailable" {
		t.Fatalf("passkey elsewhere = %d %+v", code, er)
	}
	if code := doFrom(c2, outsideIP, "POST", "/api/v1/auth/login/2fa", map[string]string{"challenge": ch.Challenge, "code": added.RecoveryCodes[0]}, nil); code != 200 {
		t.Fatalf("recovery elsewhere = %d", code)
	}
	if code := c2.do("POST", "/api/v1/auth/passkey/options", nil, &er); code != 409 {
		t.Fatalf("passwordless elsewhere = %d", code)
	}
	e.server.passkeyRPOverride = func(*http.Request) (auth.RP, string) { return pkTestRP, "" }
	// An administrator removes kid's passkeys: typed confirmation.
	var users []auth.User
	e.admin.do("GET", "/api/v1/users", nil, &users)
	var kid int64
	for _, u := range users {
		if u.Username == "kid" {
			kid = u.ID
		}
	}
	var list []auth.Passkey
	if code := e.admin.do("GET", "/api/v1/users/"+itoa(int(kid))+"/passkeys", nil, &list); code != 200 || len(list) != 1 {
		t.Fatalf("admin list = %d %+v", code, list)
	}
	if code := e.admin.do("POST", "/api/v1/users/"+itoa(int(kid))+"/passkeys/remove", map[string]string{"confirm": "kidd"}, &er); code != 400 || er.Code != "confirm_required" {
		t.Fatalf("wrong confirm = %d", code)
	}
	// Not for other users.
	if code := c.do("GET", "/api/v1/users/"+itoa(int(kid))+"/passkeys", nil, nil); code != 403 {
		t.Fatalf("user lists = %d", code)
	}
	var u auth.User
	if code := e.admin.do("POST", "/api/v1/users/"+itoa(int(kid))+"/passkeys/remove", map[string]string{"confirm": "kid"}, &u); code != 200 || u.TwoFactor.Active {
		t.Fatalf("admin remove = %d %+v", code, u.TwoFactor)
	}
	// kid was signed out everywhere.
	if code := c.do("GET", "/api/v1/auth/me", nil, nil); code != 401 {
		t.Fatalf("kid's session = %d", code)
	}
	if got := auditActions(e.admin, "users.passkey.remove"); len(got) != 1 {
		t.Fatalf("audit %v", got)
	}
}

func TestPasskeyRelyingPartyRules(t *testing.T) {
	e := newMFAEnv(t)
	s := e.server
	ctx := t.Context()
	req := func(host string, tlsOn bool) *http.Request {
		r := httptest.NewRequest("GET", "https://"+host+"/", nil)
		r = r.WithContext(ctx)
		if !tlsOn {
			r.TLS = nil
		} else if r.TLS == nil {
			r.TLS = &tls.ConnectionState{}
		}
		return r
	}
	// No base domain: nowhere.
	if _, why := s.passkeyRP(req("nas.home.example.net", true)); why == "" {
		t.Fatal("passkeys without a base domain")
	}
	_ = s.cfg.DB.SetSetting(ctx, publish.SettingBaseDomain, "home.example.net")
	_ = s.cfg.DB.SetSetting(ctx, publish.SettingDesktopName, "nas")
	// The hostnames' certificate isn't active: not at home either.
	if _, why := s.passkeyRP(req("nas.home.example.net", true)); why == "" {
		t.Fatal("passkeys with the self-signed certificate")
	}
	s.hosts.mu.Lock()
	s.hosts.active, s.hosts.base, s.hosts.desktop = true, "home.example.net", "nas"
	s.hosts.mu.Unlock()
	for host, want := range map[string]string{
		"nas.home.example.net":      "https://nas.home.example.net",
		"NAS.home.example.net.":     "https://nas.home.example.net",
		"sso.home.example.net":      "https://sso.home.example.net",
		"nas.home.example.net:8443": "https://nas.home.example.net:8443",
	} {
		rp, why := s.passkeyRP(req(host, true))
		if why != "" || rp.ID != "home.example.net" || rp.Origin != want {
			t.Errorf("%s: %+v %q", host, rp, why)
		}
	}
	for _, host := range []string{"photos.home.example.net", "192.168.1.10", "nas", "home.example.net", "nas.other.example.net", "evilhome.example.net"} {
		if rp, why := s.passkeyRP(req(host, true)); why == "" {
			t.Errorf("%s accepted: %+v", host, rp)
		}
	}
	// Plain http: no.
	if _, why := s.passkeyRP(req("nas.home.example.net", false)); why == "" {
		t.Error("plain http accepted")
	}
	// Other members' desktops under the shared base: never here (each
	// member verifies its own origin, decision 551).
	if rp, why := s.passkeyRP(req("c1.home.example.net", true)); why == "" {
		t.Errorf("another member's desktop accepted: %+v", rp)
	}
	// A request relayed from another member, even naming this desktop:
	// no ceremony here.
	rr := req("nas.home.example.net", true)
	rr = rr.WithContext(context.WithValue(rr.Context(), relayedKey{}, &relayedRequest{}))
	if rp, why := s.passkeyRP(rr); why == "" {
		t.Errorf("a relayed request got a passkey ceremony: %+v", rp)
	}
}

var pkFormRE = regexp.MustCompile(`(?s)<form[^>]*id="passkey-form"[^>]*data-options="([^"]*)"[^>]*>(.*?)</form>`)

// passkeyForm is the passkey form on a provider page: its options and
// hidden fields.
func passkeyForm(t *testing.T, body string) ([]byte, map[string]string) {
	t.Helper()
	m := pkFormRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no passkey form in %.600s", body)
	}
	f := map[string]string{}
	for _, in := range ssoInputRE.FindAllStringSubmatch(m[2], -1) {
		f[in[1]] = html.UnescapeString(in[2])
	}
	return []byte(html.UnescapeString(m[1])), f
}

// The provider's pages at sso.<base> (through the gateway: always
// outside) with a passkey, and passwordless.
func TestProviderPasskeyPages(t *testing.T) {
	withProxyTimes(t, 0, time.Hour)
	e := newRemoteEnv(t)
	secret := e.setUp(t)
	sso := auth.RP{ID: "home.example.net", Origin: "https://sso.home.example.net"}
	a := webauthntest.New()
	// kid adds a passkey on the desktop (through the gateway, with a
	// code: kid has an authenticator).
	b := e.browser(t, secret)
	b.signIn(t, "kid", "kidpassword1")
	var po PasskeyOptions
	if code := b.postJSON(t, "https://nas.home.example.net/api/v1/auth/passkeys/register", map[string]string{"password": "kidpassword1"}, &po); code != 200 {
		t.Fatalf("register through the gateway = %d", code)
	}
	ans, _ := a.Create(po.Options, "https://nas.home.example.net")
	var added pkAdded
	if code := b.postJSON(t, "https://nas.home.example.net/api/v1/auth/passkeys/register/confirm", map[string]any{"name": "Phone", "passwordless": true, "credential": json.RawMessage(ans)}, &added); code != 201 || added.RecoveryCodes != nil {
		t.Fatalf("confirm through the gateway = %d %+v", code, added)
	}
	// Signing in to an app: the code page offers the passkey, with the
	// provider's own script allowed on that page only.
	b2 := e.browser(t, secret)
	_, body, _ := b2.nav(t, "GET", "https://board.home.example.net/", nil)
	// The login page only offers the button: loading it starts no ceremony
	// and runs no script.
	if !strings.Contains(body, `action="/login/passkey-start"`) || strings.Contains(body, `action="/login/passkey-signin"`) || strings.Contains(body, "<script") {
		t.Fatalf("login page: %.800s", body)
	}
	form := ssoForm(body)
	form.Set("username", "kid")
	form.Set("password", "kidpassword1")
	code, body := b2.ssoPost(t, "/login", form)
	if code != 200 || !strings.Contains(body, `action="/login/passkey"`) || !strings.Contains(body, `src="/assets/passkey.js"`) || strings.Contains(body, "<script>") {
		t.Fatalf("code page = %d %.800s", code, body)
	}
	opts, fields := passkeyForm(t, body)
	// An answer made on another origin (an app's host) is refused.
	bad, _ := a.Get(opts, "https://board.home.example.net")
	pf := ssoForm("")
	for k, v := range fields {
		pf.Set(k, v)
	}
	pf.Set("credential", string(bad))
	code, body = b2.ssoPost(t, "/login/passkey", pf)
	if code != 401 || !strings.Contains(body, "passkey wasn&#39;t accepted") {
		t.Fatalf("other origin = %d %.400s", code, body)
	}
	opts, fields = passkeyForm(t, body)
	good, _ := a.Get(opts, sso.Origin)
	pf = ssoForm("")
	for k, v := range fields {
		pf.Set(k, v)
	}
	pf.Set("credential", string(good))
	code, body = b2.ssoPost(t, "/login/passkey", pf)
	if code, body = b2.follow(t, code, body); code != 200 || !strings.HasPrefix(body, "host=board.home.example.net") {
		t.Fatalf("app with a passkey = %d %.300s", code, body)
	}
	// Passwordless from the login page in a new browser.
	b3 := e.browser(t, secret)
	_, body, _ = b3.nav(t, "GET", "https://board.home.example.net/", nil)
	start := pkStartForm(t, body)
	code, body = b3.ssoPost(t, "/login/passkey-start", start)
	if code != 200 || !strings.Contains(body, `data-autostart="1"`) {
		t.Fatalf("passkey start = %d %.600s", code, body)
	}
	opts, fields = passkeyForm(t, body)
	ans, _ = a.Get(opts, sso.Origin)
	pf = ssoForm("")
	for k, v := range fields {
		pf.Set(k, v)
	}
	pf.Set("credential", string(ans))
	code, body = b3.ssoPost(t, "/login/passkey-signin", pf)
	if code, body = b3.follow(t, code, body); code != 200 || !strings.HasPrefix(body, "host=board.home.example.net") {
		t.Fatalf("passwordless app sign-in = %d %.300s", code, body)
	}
	// The same answer again finds no ceremony.
	code, body = b3.ssoPost(t, "/login/passkey-signin", pf)
	if code == 200 && strings.Contains(body, "host=board") {
		t.Fatal("replayed passwordless answer accepted")
	}
	if got := auditActions(e.admin, "auth.passkey.use"); len(got) < 2 {
		t.Fatalf("audit %v", got)
	}
	// Starts are bounded per address: pressing the button over and over
	// is refused, not stored.
	b4 := e.browser(t, secret)
	_, body, _ = b4.nav(t, "GET", "https://board.home.example.net/", nil)
	start = pkStartForm(t, body)
	limited := false
	for range 40 {
		if code, _ = b4.ssoPost(t, "/login/passkey-start", start); code == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("passkey starts on the provider never limited")
	}
}

var pkStartRE = regexp.MustCompile(`(?s)<form method="post" action="/login/passkey-start"[^>]*>(.*?)</form>`)

// pkStartForm is the login page's passkey button form.
func pkStartForm(t *testing.T, body string) url.Values {
	t.Helper()
	m := pkStartRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no passkey button in %.600s", body)
	}
	return ssoForm(m[1])
}

// With Remote Access off (no base in its settings) passkeys keep working
// on the hostnames' base; turning Remote Access off or changing its base
// warns about accounts that would lose their only working factors
// (review M2).
func TestPasskeyBaseFallbackAndWarning(t *testing.T) {
	e := newMFAEnv(t)
	s := e.server
	ctx := t.Context()
	s.hosts.mu.Lock()
	s.hosts.active, s.hosts.base, s.hosts.desktop = true, "home.example.net", "nas"
	s.hosts.mu.Unlock()
	_ = s.cfg.DB.SetSetting(ctx, publish.SettingBaseDomain, "")
	r := httptest.NewRequest("GET", "https://nas.home.example.net/", nil).WithContext(ctx)
	if rp, why := s.passkeyRP(r); why != "" || rp.ID != "home.example.net" {
		t.Fatalf("hostnames' base not used: %+v %q", rp, why)
	}
	// kid has only a passkey for home.example.net.
	kid, _ := s.users.GetByName(ctx, "kid")
	c := e.client(t)
	e.login(t, c, "", "kid", "kidpassword1")
	s.passkeyRPOverride = func(*http.Request) (auth.RP, string) { return pkTestRP, "" }
	addPasskey(t, c, "", "kidpassword1", webauthntest.New(), "Phone", false)
	s.passkeyRPOverride = nil
	_ = s.cfg.DB.SetSetting(ctx, publish.SettingBaseDomain, "home.example.net")
	// Turning Remote Access off keeps the hostnames' base: no warning.
	w := httptest.NewRecorder()
	if !s.passkeysKeepWorking(w, r, publish.Settings{Enabled: false}, false) {
		t.Fatalf("warned although the hostnames keep the base: %s", w.Body)
	}
	// Without the hostnames, it would stop them.
	s.hosts.mu.Lock()
	s.hosts.active = false
	s.hosts.mu.Unlock()
	w = httptest.NewRecorder()
	if s.passkeysKeepWorking(w, r, publish.Settings{Enabled: false}, false) {
		t.Fatal("no warning when passkeys stop")
	}
	var er ErrorResponse
	_ = json.Unmarshal(w.Body.Bytes(), &er)
	if w.Code != 409 || er.Code != "passkeys_would_stop" || len(er.Details) != 1 || !strings.HasPrefix(er.Details[0], "kid (1 passkeys, 10 recovery codes left)") {
		t.Fatalf("warning = %d %+v", w.Code, er)
	}
	// Another base: the same; acknowledged: goes on.
	w = httptest.NewRecorder()
	if s.passkeysKeepWorking(w, r, publish.Settings{Enabled: true, BaseDomain: "other.example.org"}, false) || w.Code != 409 {
		t.Fatalf("base change = %d", w.Code)
	}
	if !s.passkeysKeepWorking(httptest.NewRecorder(), r, publish.Settings{Enabled: true, BaseDomain: "other.example.org"}, true) {
		t.Fatal("acknowledged change refused")
	}
	// The preview for the Remote Access page.
	var imp PasskeyImpact
	if code := e.admin.do("GET", "/api/v1/auth/passkeys/impact?base=", nil, &imp); code != 200 || imp.Current != "home.example.net" || imp.Next != "" ||
		len(imp.Accounts) != 1 || imp.Accounts[0].UserID != kid.ID {
		t.Fatalf("impact = %d %+v", code, imp)
	}
	if code := c.do("GET", "/api/v1/auth/passkeys/impact?base=", nil, nil); code != 403 {
		t.Fatalf("impact for a user = %d", code)
	}
}

// Last-factor checks at the API count only passkeys that work (M1), and a
// passwordless sign-in records the sign-in (L3).
func TestPasskeyAdminKeepsWorkingFactorAndLastLogin(t *testing.T) {
	e := newPasskeyEnv(t)
	c := e.client(t)
	e.login(t, c, "", "cade", "supersecret1")
	e.totp.enroll(t, "cade")
	c = e.client(t)
	e.login(t, c, "", "cade", "supersecret1")
	addPasskey(t, c, "", "supersecret1", webauthntest.New(), "Old", false)
	// The base moves: that passkey no longer works, so TOTP must stay.
	e.server.passkeyRPOverride = func(*http.Request) (auth.RP, string) {
		return auth.RP{ID: "new.example.org", Origin: "https://nas.new.example.org"}, ""
	}
	var er ErrorResponse
	if code := c.do("POST", "/api/v1/auth/2fa/disable", map[string]string{"password": "supersecret1", "code": e.totp.code(t, "cade")}, &er); code != 403 || er.Code != "required" {
		t.Fatalf("admin disable with an old-RP passkey = %d %+v", code, er)
	}
	// Passwordless sign-in updates last_login_at.
	e2 := newPasskeyEnv(t)
	a := webauthntest.New()
	k := e2.client(t)
	e2.login(t, k, "", "kid", "kidpassword1")
	addPasskey(t, k, "", "kidpassword1", a, "Phone", true)
	_, _ = e2.server.cfg.DB.ExecContext(t.Context(), `UPDATE users SET last_login_at = NULL WHERE username = 'kid'`)
	var po PasskeyOptions
	k2 := e2.client(t)
	k2.do("POST", "/api/v1/auth/passkey/options", nil, &po)
	ans, _ := a.Get(po.Options, pkTestRP.Origin)
	if code := k2.do("POST", "/api/v1/auth/passkey/login", map[string]any{"token": po.Token, "credential": json.RawMessage(ans)}, nil); code != 200 {
		t.Fatalf("passwordless = %d", code)
	}
	u, _ := e2.server.users.GetByName(t.Context(), "kid")
	if u.LastLoginAt == nil {
		t.Fatal("last_login_at not recorded")
	}
}

// Passwordless starts count per address with IPv6 grouped by /64 (M3).
func TestPasswordlessStartsPerSlash64(t *testing.T) {
	e := newPasskeyEnv(t)
	c := e.client(t)
	limited := false
	for i := range 40 {
		if code := doFrom(c, "2001:db8:5:6::"+itoa(i+1), "POST", "/api/v1/auth/passkey/options", nil, nil); code == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("rotating addresses inside one /64 never limited")
	}
	if code := doFrom(c, "2001:db8:5:7::1", "POST", "/api/v1/auth/passkey/options", nil, nil); code != 200 {
		t.Fatalf("another /64 = %d", code)
	}
}

// A passkey of the name's previous owner never signs in its new owner:
// a directory object other than the recorded one is refused with nothing
// re-anchored and no role or groups written (review H1).
func TestPasswordlessRefusesReplacedDomainAccount(t *testing.T) {
	e := newPasskeyEnv(t)
	ctx := t.Context()
	g := e.dc.add("bob", "bobpassword1", "Family")
	e.dc.mu.Lock()
	g.ObjectGUID = "11111111-1111-1111-1111-111111111111"
	e.dc.mu.Unlock()
	a := webauthntest.New()
	c := e.client(t)
	e.login(t, c, "", "bob", "bobpassword1")
	addPasskey(t, c, "", "bobpassword1", a, "Phone", true)
	signIn := func() (int, ErrorResponse) {
		var po PasskeyOptions
		cl := e.client(t)
		cl.do("POST", "/api/v1/auth/passkey/options", nil, &po)
		ans, _ := a.Get(po.Options, pkTestRP.Origin)
		var er ErrorResponse
		return cl.do("POST", "/api/v1/auth/passkey/login", map[string]any{"token": po.Token, "credential": json.RawMessage(ans)}, &er), er
	}
	if code, er := signIn(); code != 200 {
		t.Fatalf("bob's own passkey = %d %+v", code, er)
	}
	bob := func() *auth.User {
		var id int64
		_ = e.server.cfg.DB.QueryRowContext(ctx, `SELECT id FROM users WHERE source = 'domain' AND lower(username) LIKE '%bob'`).Scan(&id)
		u, err := e.server.users.Get(ctx, id)
		if err != nil {
			t.Fatalf("bob's row: %v", err)
		}
		return u
	}
	before := bob()
	// The name now belongs to another person, an administrator.
	e.dc.mu.Lock()
	g.ObjectGUID = "22222222-2222-2222-2222-222222222222"
	e.dc.mu.Unlock()
	e.dc.setGroups("bob", "Domain Users", "Domain Admins")
	if code, er := signIn(); code != 401 {
		t.Fatalf("old bob's passkey for the new bob = %d %+v", code, er)
	}
	after := bob()
	if after.Role != before.Role || after.Role == auth.RoleAdmin || strings.Join(after.Groups, ",") != strings.Join(before.Groups, ",") {
		t.Fatalf("role or groups written: %v %v → %v %v", before.Role, before.Groups, after.Role, after.Groups)
	}
	var guid string
	_ = e.server.cfg.DB.QueryRowContext(ctx, `SELECT guid FROM oidc_subjects WHERE user_id = ?`, after.ID).Scan(&guid)
	if guid != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("re-anchored to %q", guid)
	}
	// The predecessor's passkeys are gone.
	if n, _ := e.server.passkeys.Count(ctx, after.ID); n != 0 {
		t.Fatalf("%d passkeys of the predecessor kept", n)
	}
	found := false
	for _, a := range auditDetails(e.admin, "auth.login") {
		found = found || strings.Contains(a, "passkey without password") && strings.Contains(a, "belongs to another domain account")
	}
	if !found {
		t.Fatalf("refusal not audited as a replaced account: %v", auditDetails(e.admin, "auth.login"))
	}
}

// auditDetails lists the details of audit entries with action prefix.
func auditDetails(c *client, prefix string) []string {
	var list []struct {
		Detail string `json:"detail"`
	}
	c.do("GET", "/api/v1/audit?action="+prefix, nil, &list)
	var out []string
	for _, a := range list {
		out = append(out, a.Detail)
	}
	return out
}

// With Remote Access off, the hostnames decide the relying party: turning
// them off, forgetting their token or moving them to another base warns
// (review M2b); with a Remote Access base they decide nothing.
func TestPasskeyHostnamesChangesWarn(t *testing.T) {
	e := newMFAEnv(t)
	s := e.server
	ctx := t.Context()
	s.hosts.mu.Lock()
	s.hosts.active, s.hosts.base, s.hosts.desktop = true, "home.example.net", "nas"
	s.hosts.mu.Unlock()
	c := e.client(t)
	e.login(t, c, "", "kid", "kidpassword1")
	s.passkeyRPOverride = func(*http.Request) (auth.RP, string) { return pkTestRP, "" }
	addPasskey(t, c, "", "kidpassword1", webauthntest.New(), "Phone", false)
	s.passkeyRPOverride = nil
	_ = s.cfg.DB.SetSetting(ctx, publish.SettingBaseDomain, "")
	r := httptest.NewRequest("PUT", "https://nas.home.example.net/api/v1/hostnames/settings", nil).WithContext(ctx)
	for name, next := range map[string]string{
		"off":        s.passkeyBaseAfterHostnames(r, true, ""),
		"other base": s.passkeyBaseAfterHostnames(r, false, "other.example.org"),
	} {
		w := httptest.NewRecorder()
		if s.passkeysKeepWorkingTo(w, r, next, false) || w.Code != 409 {
			t.Errorf("%s: no warning (%d)", name, w.Code)
		}
		if !s.passkeysKeepWorkingTo(httptest.NewRecorder(), r, next, true) {
			t.Errorf("%s: acknowledged refused", name)
		}
	}
	// The same base: nothing to say.
	if !s.passkeysKeepWorkingTo(httptest.NewRecorder(), r, s.passkeyBaseAfterHostnames(r, false, "home.example.net"), false) {
		t.Error("warned for the same base")
	}
	// Remote Access has the base: the hostnames don't move passkeys.
	_ = s.cfg.DB.SetSetting(ctx, publish.SettingBaseDomain, "home.example.net")
	if !s.passkeysKeepWorkingTo(httptest.NewRecorder(), r, s.passkeyBaseAfterHostnames(r, true, ""), false) {
		t.Error("warned although Remote Access keeps the base")
	}
	if !ackQuery(httptest.NewRequest("PUT", "/x?acknowledgePasskeys=true", nil)) || ackQuery(httptest.NewRequest("PUT", "/x", nil)) {
		t.Error("ackQuery")
	}
	if ackNote(true) != " acknowledgePasskeys=yes" || ackNote(false) != "" {
		t.Error("ackNote")
	}
}

// A reserved desktop name turns the hostnames off, so with Remote Access
// off it warns like turning them off; bases compare normalised
// (follow-up 4).
func TestPasskeyReservedDesktopNameWarns(t *testing.T) {
	e := newMFAEnv(t)
	s := e.server
	ctx := t.Context()
	s.hosts.mu.Lock()
	s.hosts.active, s.hosts.base, s.hosts.desktop = true, "home.example.net", "nas"
	s.hosts.mu.Unlock()
	c := e.client(t)
	e.login(t, c, "", "kid", "kidpassword1")
	s.passkeyRPOverride = func(*http.Request) (auth.RP, string) { return pkTestRP, "" }
	addPasskey(t, c, "", "kidpassword1", webauthntest.New(), "Phone", false)
	s.passkeyRPOverride = nil
	_ = s.cfg.DB.SetSetting(ctx, publish.SettingBaseDomain, "")
	r := httptest.NewRequest("PUT", "https://nas.home.example.net/", nil).WithContext(ctx)
	if !s.passkeysKeepWorking(httptest.NewRecorder(), r, publish.Settings{Enabled: false, DesktopName: "nas"}, false) {
		t.Fatal("warned for an ordinary desktop name")
	}
	w := httptest.NewRecorder()
	if s.passkeysKeepWorking(w, r, publish.Settings{Enabled: false, DesktopName: "SSO "}, false) || w.Code != 409 {
		t.Fatalf("reserved desktop name: no warning (%d)", w.Code)
	}
	_ = s.cfg.DB.SetSetting(ctx, publish.SettingBaseDomain, " Home.Example.NET. ")
	if got := s.passkeyBaseAfterHostnames(r, true, ""); got != "home.example.net" {
		t.Fatalf("not normalised: %q", got)
	}
	_ = s.cfg.DB.SetSetting(ctx, publish.SettingBaseDomain, "")
	if got := s.passkeyBaseAfterHostnames(r, false, " Other.Example.ORG."); got != "other.example.org" {
		t.Fatalf("new base not normalised: %q", got)
	}
}

// A domain account whose anchor isn't recorded is told to sign in with
// its password once (follow-up 5).
func TestPasswordlessPasswordFirst(t *testing.T) {
	e := newPasskeyEnv(t)
	ctx := t.Context()
	g := e.dc.add("bob", "bobpassword1", "Family")
	e.dc.mu.Lock()
	g.ObjectGUID = "11111111-1111-1111-1111-111111111111"
	e.dc.mu.Unlock()
	a := webauthntest.New()
	c := e.client(t)
	e.login(t, c, "", "bob", "bobpassword1")
	addPasskey(t, c, "", "bobpassword1", a, "Phone", true)
	if _, err := e.server.cfg.DB.ExecContext(ctx, `DELETE FROM oidc_subjects WHERE user_id = (SELECT id FROM users WHERE source = 'domain' AND lower(username) LIKE '%bob')`); err != nil {
		t.Fatal(err)
	}
	var po PasskeyOptions
	cl := e.client(t)
	cl.do("POST", "/api/v1/auth/passkey/options", nil, &po)
	ans, _ := a.Get(po.Options, pkTestRP.Origin)
	var er ErrorResponse
	if code := cl.do("POST", "/api/v1/auth/passkey/login", map[string]any{"token": po.Token, "credential": json.RawMessage(ans)}, &er); code != 401 ||
		er.Code != "password_first" || !strings.Contains(er.Message, "password once") {
		t.Fatalf("no anchor = %d %+v", code, er)
	}
}

// The previous owner's app passwords stop at once when the name is given
// to someone else, even though the directory reports no password change
// (review of #54, 2).
func TestReanchorRevokesAppPasswordsAndWebDAV(t *testing.T) {
	e := newMFAEnv(t)
	e.dc.mu.Lock()
	e.dc.accounts["alice"].ObjectGUID = "11111111-1111-1111-1111-111111111111"
	e.dc.mu.Unlock()
	alice := e.client(t)
	e.login(t, alice, "", "alice", alicePW)
	var made AppPasswordCreated
	if code := alice.do("POST", "/api/v1/auth/app-passwords", map[string]any{"name": "Laptop", "scopes": []string{"files"}, "password": alicePW}, &made); code != 201 {
		t.Fatalf("create = %d", code)
	}
	dav := func(pw string) int {
		r, _ := http.NewRequest("PROPFIND", e.srv.URL+"/dav/", nil)
		r.SetBasicAuth("alice", pw)
		r.Header.Set("Depth", "0")
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if code := dav(made.Password); code != 207 {
		t.Fatalf("app password = %d", code)
	}
	// Another person gets the name (no password change reported) and signs
	// in with their own password.
	e.dc.mu.Lock()
	e.dc.accounts["alice"].ObjectGUID = "22222222-2222-2222-2222-222222222222"
	e.dc.passwords["alice"] = "N3w-Al1ce-Passw0rd!"
	e.dc.mu.Unlock()
	e.login(t, e.client(t), "", "alice", "N3w-Al1ce-Passw0rd!")
	if code := dav(made.Password); code != 401 {
		t.Fatalf("predecessor's app password after the re-anchor = %d", code)
	}
	var n int
	_ = e.server.cfg.DB.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM app_passwords`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d app passwords kept", n)
	}
}
