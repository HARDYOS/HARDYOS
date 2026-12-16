package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The real domain.status path fails (Samba restarting) on a server that
// runs a DC: the approval answers 503 and never makes a local account.
func TestSignupApproveNeverFallsBackToLocal(t *testing.T) {
	e := newSignupEnv(t, true)
	e.settings(t, true, false)
	if code, out := e.ask(t, e.client(t), "192.168.1.20", person("lena")); code != 202 {
		t.Fatalf("ask = %d %v", code, out)
	}
	var list []map[string]any
	e.admin.do("GET", "/api/v1/signup/requests?state=pending", nil, &list)
	if e.server.signup.deps.DomainOn != nil {
		t.Fatal("this test needs the real Info path")
	}
	e.dc.mu.Lock()
	e.dc.statusErr = errors.New("samba is restarting")
	e.dc.mu.Unlock()
	time.Sleep(5 * time.Millisecond) // past DomainInfoTTL
	var out map[string]any
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", int(list[0]["id"].(float64))), map[string]any{}, &out); code != 503 || out["code"] != "domain_unavailable" {
		t.Fatalf("approval with the domain unreadable = %d %v", code, out)
	}
	if _, err := e.server.users.GetByName(context.Background(), "lena"); err == nil {
		t.Fatal("a local account was made on a server that runs a DC")
	}
	var view map[string]any
	e.admin.do("GET", "/api/v1/signup/settings", nil, &view)
	if view["domainError"] == nil || view["domainError"] == "" {
		t.Fatalf("settings don't say the domain couldn't be read: %v", view)
	}
	if pending := e.requests(t, "pending"); len(pending) != 1 {
		t.Fatalf("pending = %v", pending)
	}
	// Readable again: a domain account.
	e.dc.mu.Lock()
	e.dc.statusErr = nil
	e.dc.mu.Unlock()
	time.Sleep(5 * time.Millisecond)
	var acc JobAccepted
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", int(list[0]["id"].(float64))), map[string]any{}, &acc); code != 202 {
		t.Fatalf("approval = %d", code)
	}
	waitJob(t, e.admin, acc.Job.(map[string]any)["id"].(string))
	e.dc.mu.Lock()
	_, made := e.dc.accounts["lena"]
	e.dc.mu.Unlock()
	if !made {
		t.Fatal("no domain account")
	}
}

// A database that can't say whether a claim waits fails closed: an
// administrator's change isn't made (500 claim_end_failed), and a first
// second factor turns nothing on.
func TestSignupClaimDatabaseErrorsFailClosed(t *testing.T) {
	e := newSignupEnv(t, true)
	e.settings(t, true, false)
	ctx := context.Background()
	e.approveDomain(t, "mila")
	c := e.client(t)
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "mila", "password": signupPW}, nil); code != 202 {
		t.Fatalf("first sign-in = %d", code)
	}
	writes := 0
	e.dc.onWrite = func(string, string) { writes++ }
	if _, err := e.db.ExecContext(ctx, `ALTER TABLE signup_claims RENAME TO signup_claims_away`); err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if code := e.admin.do("PUT", "/api/v1/domain/users/mila/enabled", map[string]bool{"enabled": false}, &out); code != 500 || out["code"] != "claim_end_failed" {
		t.Fatalf("admin off with the claims unreadable = %d %v", code, out)
	}
	if writes != 0 {
		t.Fatalf("%d root writes", writes)
	}
	newTOTPKit(e.server).enroll(t, `HOME\mila`)
	e.dc.mu.Lock()
	on := e.dc.accounts["mila"].Enabled
	e.dc.mu.Unlock()
	if on || writes != 0 {
		t.Fatalf("turned on with the claims unreadable (writes %d)", writes)
	}
	failed := false
	for _, x := range e.auditActions(t, "signup.enable") {
		if x["outcome"] == "failure" {
			failed = true
		}
	}
	if !failed {
		t.Fatal("the refused turn-on isn't audited")
	}
	if _, err := e.db.ExecContext(ctx, `ALTER TABLE signup_claims_away RENAME TO signup_claims`); err != nil {
		t.Fatal(err)
	}
	if n := e.server.signup.claimLockCount(); n != 0 {
		t.Fatalf("%d claim locks", n)
	}
}

// When the root op fails after the claim was ended, the answer says so.
func TestSignupFailedChangeSaysClaimEnded(t *testing.T) {
	e := newSignupEnv(t, true)
	e.settings(t, true, false)
	e.approveDomain(t, "nell")
	e.dc.mu.Lock()
	delete(e.dc.accounts, "nell") // the root op will fail: no such user
	e.dc.mu.Unlock()
	var out map[string]any
	code := e.admin.do("PUT", "/api/v1/domain/users/nell/enabled", map[string]bool{"enabled": false}, &out)
	msg, _ := out["message"].(string)
	if code < 400 || !strings.Contains(msg, "waiting account request was ended") {
		t.Fatalf("failed change = %d %v", code, out)
	}
	if e.server.signup.store.HasClaim(context.Background(), "nell") {
		t.Fatal("claim kept")
	}
	// Without a claim the error is the plain one.
	code = e.admin.do("PUT", "/api/v1/domain/users/nell/enabled", map[string]bool{"enabled": false}, &out)
	if msg, _ := out["message"].(string); code < 400 || strings.Contains(msg, "account request") {
		t.Fatalf("second failed change = %d %v", code, out)
	}
}

// The first factor's turn-on doesn't depend on the request: a tab closed
// meanwhile (a cancelled context) still turns the account on, audits it
// and ends the claim.
func TestSignupFactorConfirmedOutlivesTheRequest(t *testing.T) {
	e := newSignupEnv(t, true)
	e.settings(t, true, false)
	e.approveDomain(t, "pia")
	if code := e.client(t).do("POST", "/api/v1/auth/login", map[string]string{"username": "pia", "password": signupPW}, nil); code != 202 {
		t.Fatalf("first sign-in = %d", code)
	}
	u, err := e.server.users.GetByName(context.Background(), `HOME\pia`)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.server.signupFactorConfirmed(ctx, u.ID)
	e.dc.mu.Lock()
	on := e.dc.accounts["pia"].Enabled
	e.dc.mu.Unlock()
	if !on || e.server.signup.store.HasClaim(context.Background(), "pia") {
		t.Fatalf("on %t, claim %t", on, e.server.signup.store.HasClaim(context.Background(), "pia"))
	}
	audited := false
	for _, x := range e.auditActions(t, "signup.enable") {
		if x["target"] == "pia" && x["outcome"] == "success" {
			audited = true
		}
	}
	if !audited {
		t.Fatal("turn-on not audited")
	}
}

// A claim never signs in an account that is on in the domain: the claim
// ends and Kerberos decides, so a later disable in the directory counts.
func TestSignupClaimNotForAnAccountThatIsOn(t *testing.T) {
	e := newSignupEnv(t, true)
	e.settings(t, true, false)
	e.approveDomain(t, "rosa")
	if code := e.client(t).do("POST", "/api/v1/auth/login", map[string]string{"username": "rosa", "password": signupPW}, nil); code != 202 {
		t.Fatalf("first sign-in = %d", code)
	}
	// Turned on outside HardlineOS (samba-tool), the claim still there.
	e.dc.mu.Lock()
	e.dc.accounts["rosa"].Enabled = true
	e.dc.mu.Unlock()
	if code := e.client(t).do("POST", "/api/v1/auth/login", map[string]string{"username": "rosa", "password": signupPW}, nil); code != 202 {
		t.Fatalf("sign-in through Kerberos = %d", code)
	}
	if e.server.signup.store.HasClaim(context.Background(), "rosa") {
		t.Fatal("the claim outlived the account being on")
	}
	// Turned off in the directory: no way in on the old claim.
	e.dc.mu.Lock()
	e.dc.accounts["rosa"].Enabled = false
	e.dc.mu.Unlock()
	if code := e.client(t).do("POST", "/api/v1/auth/login", map[string]string{"username": "rosa", "password": signupPW}, nil); code != 401 && code != 403 {
		t.Fatalf("sign-in of a disabled account = %d", code)
	}
}
