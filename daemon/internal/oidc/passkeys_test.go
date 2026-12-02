package oidc

import (
	"context"
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/auth/webauthntest"
)

var (
	pkStartRE   = regexp.MustCompile(`(?s)<form method="post" action="/oidc/login/passkey-start"[^>]*>(.*?)</form>`)
	pkFormRE    = regexp.MustCompile(`(?s)<form[^>]*id="passkey-form"[^>]*data-options="([^"]*)"[^>]*>(.*?)</form>`)
	pkTestRP    = auth.RP{ID: "home.example.net", Origin: "https://sso.home.example.net", Name: "HardyOS (nas)"}
	otherGUIDpk = "99999999-9999-9999-9999-999999999999"
)

// withPasskeys turns passkeys on for the provider at pkTestRP.
func withPasskeys(e *env) *auth.Passkeys {
	pk := &auth.Passkeys{DB: e.db}
	e.p.cfg.Passkeys = pk
	e.p.cfg.PasskeyRP = func(*http.Request) (auth.RP, string) { return pkTestRP, "" }
	return pk
}

// passwordless signs in to f's app with a passkey and no password; it
// returns the status and page of the answer.
func (b *browser) passwordless(t *testing.T, f *flow, a *webauthntest.Authenticator) (int, string) {
	t.Helper()
	page := body(b.authorize(f))
	m := pkStartRE.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no passkey button: %s", page)
	}
	resp := b.post("/login/passkey-start", formValues(m[1]))
	page = body(resp)
	pm := pkFormRE.FindStringSubmatch(page)
	if pm == nil {
		t.Fatalf("no passkey form after the button (%d): %s", resp.StatusCode, page)
	}
	ans, err := a.Get([]byte(html.UnescapeString(pm[1])), pkTestRP.Origin)
	if err != nil {
		t.Fatal(err)
	}
	form := formValues(pm[2])
	form.Set("credential", string(ans))
	resp = b.post("/login/passkey-signin", form)
	return resp.StatusCode, body(resp)
}

// A passkey of the name's previous owner never signs in the new owner on
// the provider's pages either: no re-anchoring, no role written (review
// H1).
func TestProviderPasswordlessRefusesReplacedAccount(t *testing.T) {
	e := newEnv(t)
	pk := withPasskeys(e)
	ctx := context.Background()
	e.domain.add("alice", "pw", aliceGUID)
	_, f := confidentialClient(e, ClientSpec{})
	e.browser().login(f, "alice", "pw") // records alice's anchor
	u, err := e.users.GetByName(ctx, "alice")
	if err != nil {
		var id int64
		_ = e.db.QueryRowContext(ctx, `SELECT id FROM users WHERE source = 'domain'`).Scan(&id)
		u, _ = e.users.Get(ctx, id)
	}
	a := webauthntest.New()
	opts, err := pk.BeginRegistration(ctx, u, pkTestRP, "r")
	if err != nil {
		t.Fatal(err)
	}
	ans, _ := a.Create(opts, pkTestRP.Origin)
	if _, err := pk.FinishRegistration(ctx, u, pkTestRP, "r", ans, "Phone", true); err != nil {
		t.Fatal(err)
	}
	// Her own passkey works.
	_, f2 := confidentialClient(e, ClientSpec{})
	if code, page := e.browser().passwordless(t, f2, a); code != 200 || !strings.Contains(page, "authorize/callback") {
		t.Fatalf("alice's passkey = %d %s", code, page)
	}
	// The name is given to someone else, an administrator.
	e.domain.add("alice", "pw2", otherGUIDpk, "Domain Admins")
	_, f3 := confidentialClient(e, ClientSpec{})
	code, page := e.browser().passwordless(t, f3, a)
	if code == 200 && strings.Contains(page, "authorize/callback") {
		t.Fatal("the old alice's passkey signed in the new alice")
	}
	var guid string
	_ = e.db.QueryRowContext(ctx, `SELECT guid FROM oidc_subjects WHERE user_id = ?`, u.ID).Scan(&guid)
	if guid != aliceGUID {
		t.Fatalf("re-anchored to %q", guid)
	}
	after, _ := e.users.Get(ctx, u.ID)
	if after.Role != u.Role || after.Role == auth.RoleAdmin {
		t.Fatalf("role written: %v → %v", u.Role, after.Role)
	}
	if n, _ := pk.Count(ctx, u.ID); n != 0 {
		t.Fatalf("%d passkeys of the predecessor kept", n)
	}
	if !e.sawAudit("oidc.signin failure passkey without password") {
		t.Fatalf("not audited: %v", e.audits)
	}
}
