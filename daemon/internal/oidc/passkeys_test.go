package oidc

import (
	"context"
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/auth/webauthntest"
)

var (
	pkStartRE   = regexp.MustCompile(`(?s)<form method="post" action="/oidc/login/passkey-start"[^>]*>(.*?)</form>`)
	pkFormRE    = regexp.MustCompile(`(?s)<form[^>]*id="passkey-form"[^>]*data-options="([^"]*)"[^>]*>(.*?)</form>`)
	pkTestRP    = auth.RP{ID: "home.example.net", Origin: "https://sso.home.example.net", Name: "HardlineOS (nas)"}
	otherGUIDpk = "99999999-9999-9999-9999-999999999999"
)

// withPasskeys turns passkeys on for the provider at pkTestRP.
func withPasskeys(e *env) *auth.Passkeys {
	pk := &auth.Passkeys{DB: e.db, Anchor: e.p}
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

// When a password sign-in finds the name given to another directory
// object, every second factor of the previous owner goes in the same
// transaction as the re-anchoring, and that is audited (follow-up 3).
func TestReanchorRemovesPredecessorsFactors(t *testing.T) {
	e := newEnv(t)
	pk := withPasskeys(e)
	ctx := context.Background()
	e.domain.add("alice", "pw", aliceGUID)
	_, f := confidentialClient(e, ClientSpec{})
	e.browser().login(f, "alice", "pw")
	var id int64
	_ = e.db.QueryRowContext(ctx, `SELECT id FROM users WHERE source = 'domain'`).Scan(&id)
	u, _ := e.users.Get(ctx, id)
	opts, _ := pk.BeginRegistration(ctx, u, pkTestRP, "r")
	ans, _ := webauthntest.New().Create(opts, pkTestRP.Origin)
	if _, err := pk.FinishRegistration(ctx, u, pkTestRP, "r", ans, "Phone", false); err != nil {
		t.Fatal(err)
	}
	now := "2026-12-01T00:00:00Z"
	for _, q := range []string{
		`INSERT INTO user_totp (user_id, secret, enabled_at, setup_code_hash, setup_code_expires, notice, notice_at, updated_at) VALUES (?, x'00', '` + now + `', 'h', '` + now + `', 'n', '` + now + `', '` + now + `')`,
		`INSERT INTO user_recovery_codes (user_id, code_hash, created_at) VALUES (?, 'c', '` + now + `')`,
		`INSERT INTO user_totp_failures (user_id, at, ip) VALUES (?, '` + now + `', '203.0.113.1')`,
	} {
		if _, err := e.db.ExecContext(ctx, q, id); err != nil {
			t.Fatal(err)
		}
	}
	// The name goes to another person, who signs in with their password.
	e.domain.add("alice", "pw2", otherGUIDpk)
	_, f2 := confidentialClient(e, ClientSpec{})
	e.browser().login(f2, "alice", "pw2")
	for table, want := range map[string]int{"user_webauthn": 0, "user_webauthn_handles": 0, "user_totp": 0, "user_recovery_codes": 0, "user_totp_failures": 0} {
		var n int
		_ = e.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table+` WHERE user_id = ?`, id).Scan(&n)
		if n != want {
			t.Errorf("%s: %d rows of the predecessor kept", table, n)
		}
	}
	var guid string
	_ = e.db.QueryRowContext(ctx, `SELECT guid FROM oidc_subjects WHERE user_id = ?`, id).Scan(&guid)
	if guid != otherGUIDpk {
		t.Fatalf("anchor %q", guid)
	}
	if !e.sawAudit("oidc.subject.change success the domain account was replaced") {
		t.Fatalf("not audited: %v", e.audits)
	}
	found := false
	for _, a := range e.audits {
		found = found || strings.Contains(a, "passkeys and second factors")
	}
	if !found {
		t.Fatal("audit doesn't say the second factors were removed")
	}
}

// A domain account with no recorded anchor signs in with its password
// once before passwordless works, and the page says so; nothing is
// anchored by the passkey (follow-up 1, 5).
func TestProviderPasswordlessNeedsPasswordFirst(t *testing.T) {
	e := newEnv(t)
	pk := withPasskeys(e)
	ctx := context.Background()
	e.domain.add("alice", "pw", aliceGUID)
	_, f := confidentialClient(e, ClientSpec{})
	e.browser().login(f, "alice", "pw")
	var id int64
	_ = e.db.QueryRowContext(ctx, `SELECT id FROM users WHERE source = 'domain'`).Scan(&id)
	u, _ := e.users.Get(ctx, id)
	a := webauthntest.New()
	opts, _ := pk.BeginRegistration(ctx, u, pkTestRP, "r")
	ans, _ := a.Create(opts, pkTestRP.Origin)
	if _, err := pk.FinishRegistration(ctx, u, pkTestRP, "r", ans, "Phone", true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(ctx, `DELETE FROM oidc_subjects WHERE user_id = ?`, id); err != nil {
		t.Fatal(err)
	}
	_, f2 := confidentialClient(e, ClientSpec{})
	code, page := e.browser().passwordless(t, f2, a)
	if code == 200 && strings.Contains(page, "authorize/callback") {
		t.Fatal("signed in without an anchor")
	}
	if !strings.Contains(page, "Sign in with your password once") {
		t.Fatalf("page doesn't say to use the password once: %s", page)
	}
	var n int
	_ = e.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oidc_subjects WHERE user_id = ?`, id).Scan(&n)
	if n != 0 {
		t.Fatal("the passkey anchored the account")
	}
}

// Passkeys made before the account's directory object was recorded are
// removed when it is first recorded, never adopted (review of #54, 1).
func TestFirstAnchorRemovesUnanchoredPasskeys(t *testing.T) {
	e := newEnv(t)
	pk := withPasskeys(e)
	ctx := context.Background()
	e.domain.add("alice", "pw", aliceGUID)
	_, f := confidentialClient(e, ClientSpec{})
	e.browser().login(f, "alice", "pw")
	var id int64
	_ = e.db.QueryRowContext(ctx, `SELECT id FROM users WHERE source = 'domain'`).Scan(&id)
	u, _ := e.users.Get(ctx, id)
	opts, _ := pk.BeginRegistration(ctx, u, pkTestRP, "r")
	ans, _ := webauthntest.New().Create(opts, pkTestRP.Origin)
	if _, err := pk.FinishRegistration(ctx, u, pkTestRP, "r", ans, "Phone", false); err != nil {
		t.Fatal(err)
	}
	// As before anchors were kept.
	if _, err := e.db.ExecContext(ctx, `UPDATE oidc_subjects SET guid = '' WHERE user_id = ?`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(ctx, `UPDATE user_webauthn SET anchor = '' WHERE user_id = ?`, id); err != nil {
		t.Fatal(err)
	}
	_, f2 := confidentialClient(e, ClientSpec{})
	e.browser().login(f2, "alice", "pw")
	var guid string
	_ = e.db.QueryRowContext(ctx, `SELECT guid FROM oidc_subjects WHERE user_id = ?`, id).Scan(&guid)
	if guid != aliceGUID {
		t.Fatalf("anchor %q", guid)
	}
	if n, _ := pk.Count(ctx, id); n != 0 {
		t.Fatalf("%d unanchored passkeys adopted", n)
	}
	if !e.sawAudit("auth.passkey.remove success 1 passkeys made before") {
		t.Fatalf("not audited: %v", e.audits)
	}
}

// Re-anchoring takes the account's factor lock, so an enrollment or
// registration of the old owner can't land between the purge and the end
// of their sessions (review of #54, 3).
func TestReanchorTakesFactorLock(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.domain.add("alice", "pw", aliceGUID)
	_, f := confidentialClient(e, ClientSpec{})
	e.browser().login(f, "alice", "pw")
	var id int64
	_ = e.db.QueryRowContext(ctx, `SELECT id FROM users WHERE source = 'domain'`).Scan(&id)
	u, _ := e.users.Get(ctx, id)
	unlock := auth.LockFactors(id)
	done := make(chan error, 1)
	go func() { done <- e.p.CheckAnchor(ctx, u, otherGUIDpk, true) }()
	select {
	case err := <-done:
		t.Fatalf("re-anchored while the factor lock was held: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("re-anchoring never finished")
	}
}
