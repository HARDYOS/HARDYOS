package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/domain"
)

// approveDomain asks for and approves an account named name, waiting for
// its set-up.
func (e *signupEnv) approveDomain(t *testing.T, name string) {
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

func (e *signupEnv) auditActions(t *testing.T, prefix string) []map[string]any {
	t.Helper()
	var entries []map[string]any
	e.admin.do("GET", "/api/v1/audit?action="+prefix, nil, &entries)
	return entries
}

// An administrator's password, on/off or delete in Domain › Users ends the
// claim before the root op runs (so a first factor confirmed meanwhile
// finds nothing to turn on), and a claim that can't be ended stops the
// change with an error.
func TestSignupAdminChangeEndsClaimFirst(t *testing.T) {
	e := newSignupEnv(t, true)
	e.settings(t, true, false)
	ctx := context.Background()
	var mu sync.Mutex
	claimAtWrite := map[string]bool{}
	e.dc.onWrite = func(op, name string) {
		mu.Lock()
		defer mu.Unlock()
		claimAtWrite[op+" "+strings.ToLower(name)] = e.server.signup.store.HasClaim(ctx, name)
	}
	cases := []struct {
		name, op, method, path string
		body                   any
		want                   int
	}{
		{"ada", "enabled", "PUT", "/api/v1/domain/users/ada/enabled", map[string]bool{"enabled": false}, 200},
		{"bea", "password", "POST", "/api/v1/domain/users/bea/password", map[string]any{"password": "An0ther-Passw0rd!"}, 200},
		{"cleo", "delete", "DELETE", "/api/v1/domain/users/cleo", nil, 204},
	}
	for _, c := range cases {
		e.approveDomain(t, c.name)
		if !e.server.signup.store.HasClaim(ctx, c.name) {
			t.Fatalf("%s: no claim after approval", c.name)
		}
		if code := e.admin.do(c.method, c.path, c.body, nil); code != c.want {
			t.Fatalf("%s %s = %d", c.method, c.path, code)
		}
		mu.Lock()
		had, called := claimAtWrite[c.op+" "+c.name]
		mu.Unlock()
		if !called || had {
			t.Fatalf("%s: root op called %t, claim still there when it ran %t", c.name, called, had)
		}
		if e.server.signup.store.HasClaim(ctx, c.name) {
			t.Fatalf("%s: claim kept", c.name)
		}
	}
	if n := e.server.signup.claimLockCount(); n != 0 {
		t.Fatalf("%d claim locks left behind", n)
	}
	var ended int
	for _, x := range e.auditActions(t, "signup.claim.end") {
		if strings.Contains(x["detail"].(string), "ended before the change") {
			ended++
		}
	}
	if ended != len(cases) {
		t.Fatalf("%d audited claim ends before the change, want %d", ended, len(cases))
	}

	// The claim can't be ended: nothing is changed and the answer says so.
	e.approveDomain(t, "dora")
	if _, err := e.db.ExecContext(ctx, `CREATE TRIGGER keep_claims BEFORE DELETE ON signup_claims BEGIN SELECT RAISE(FAIL, 'stuck'); END`); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	clear(claimAtWrite)
	mu.Unlock()
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"PUT", "/api/v1/domain/users/dora/enabled", map[string]bool{"enabled": true}},
		{"POST", "/api/v1/domain/users/dora/password", map[string]any{"password": "An0ther-Passw0rd!"}},
		{"DELETE", "/api/v1/domain/users/dora", nil},
	} {
		var out map[string]any
		if code := e.admin.do(c.method, c.path, c.body, &out); code != 500 || out["code"] != "claim_end_failed" {
			t.Fatalf("%s %s with a stuck claim = %d %v", c.method, c.path, code, out)
		}
	}
	mu.Lock()
	n := len(claimAtWrite)
	mu.Unlock()
	e.dc.mu.Lock()
	acc := e.dc.accounts["dora"]
	e.dc.mu.Unlock()
	if n != 0 || acc == nil || acc.Enabled {
		t.Fatalf("root ops run %d, account %+v", n, acc)
	}
	if n := e.server.signup.claimLockCount(); n != 0 {
		t.Fatalf("%d claim locks left behind", n)
	}
}

// The first factor's turn-on is audited, and accounts without a claim
// never take a claim lock.
func TestSignupFactorTurnOnAudited(t *testing.T) {
	e := newSignupEnv(t, true)
	e.settings(t, true, false)
	e.approveDomain(t, "emil")
	c := e.client(t)
	var ch LoginChallenge
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "emil", "password": signupPW}, &ch); code != 202 {
		t.Fatalf("first sign-in = %d %+v", code, ch)
	}
	newTOTPKit(e.server).enroll(t, `HOME\emil`)
	e.dc.mu.Lock()
	on := e.dc.accounts["emil"].Enabled
	e.dc.mu.Unlock()
	if !on {
		t.Fatal("not turned on")
	}
	var found bool
	for _, x := range e.auditActions(t, "signup.enable") {
		if x["target"] == "emil" && x["outcome"] == "success" && strings.Contains(x["detail"].(string), "turned on") {
			found = true
		}
	}
	if !found {
		t.Fatal("the first factor's turn-on isn't in the audit log")
	}
	// Someone without a claim: no lock entry, nothing done.
	e.dc.add("frank", "Fr4nk-Passw0rd!")
	e.client(t).do("POST", "/api/v1/auth/login", map[string]string{"username": "frank", "password": "Fr4nk-Passw0rd!"}, nil)
	u, err := e.server.users.GetByName(context.Background(), `HOME\frank`)
	if err != nil {
		t.Fatal(err)
	}
	e.server.signupFactorConfirmed(context.Background(), u.ID)
	if n := e.server.signup.claimLockCount(); n != 0 {
		t.Fatalf("%d claim locks", n)
	}
}

// Without the domain's information the recorded HardyOS Admins group
// can't be recognised: the approval fails closed.
func TestSignupApproveNeedsDomainInfo(t *testing.T) {
	e := newSignupEnv(t, true)
	e.settings(t, true, false)
	if code, out := e.ask(t, e.client(t), "192.168.1.20", person("gina")); code != 202 {
		t.Fatalf("ask = %d %v", code, out)
	}
	var list []map[string]any
	e.admin.do("GET", "/api/v1/signup/requests?state=pending", nil, &list)
	e.server.signup.deps.DomainOn = func(context.Context) (string, bool) { return "HOME", true }
	e.dc.mu.Lock()
	e.dc.statusErr = errors.New("samba is restarting")
	e.dc.mu.Unlock()
	time.Sleep(5 * time.Millisecond) // past DomainInfoTTL
	var out map[string]any
	if code := e.admin.do("POST", fmt.Sprintf("/api/v1/signup/requests/%d/approve", int(list[0]["id"].(float64))), map[string]any{"groups": []string{"HardyOS Admins"}}, &out); code != 503 || out["code"] != "domain_unavailable" {
		t.Fatalf("approval without the domain's information = %d %v", code, out)
	}
}

func TestPrivilegedGroupsNesting(t *testing.T) {
	// A long chain (each group a member of the one before) and a cycle.
	const n = 3000
	groups := []domain.Group{{Name: "Domain Admins", SID: "S-1-5-21-1-2-3-512", Members: []string{"HOME\\g0"}}}
	for i := range n {
		groups = append(groups, domain.Group{Name: fmt.Sprintf("g%d", i), SID: fmt.Sprintf("S-1-5-21-1-2-3-%d", 2000+i), Members: []string{fmt.Sprintf("g%d", i+1), "alice"}})
	}
	groups[len(groups)-1].Members = append(groups[len(groups)-1].Members, "Domain Admins") // cycle back
	groups = append(groups,
		domain.Group{Name: "Family", SID: "S-1-5-21-1-2-3-1104", Members: []string{"bob"}},
		domain.Group{Name: "Admins Here", SID: "S-1-5-21-1-2-3-1500", Members: []string{"Kids"}},
		domain.Group{Name: "Kids", SID: "S-1-5-21-1-2-3-1501"},
	)
	start := time.Now()
	p := privilegedGroups(groups, "S-1-5-21-1-2-3-1500")
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("nesting took %v", d)
	}
	for _, want := range []string{"domain admins", "g0", fmt.Sprintf("g%d", n-1), "admins here", "kids"} {
		if !p[want] {
			t.Errorf("%s not privileged", want)
		}
	}
	if p["family"] || p["alice"] || p["bob"] {
		t.Errorf("unprivileged flagged: %v %v %v", p["family"], p["alice"], p["bob"])
	}
}
