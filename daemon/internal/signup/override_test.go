package signup

import (
	"context"
	"strings"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/auth"
)

// An administrator's change in Domain › Users while a set-up job runs
// (between making the account and recording its claim) wins: the job
// records no claim afterwards, under the same per-account lock.
func TestAdminOverrideBeatsProvisioning(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	dir := &fakeDir{accounts: map[string]*DomainAccount{}, pw: map[string]string{}, groups: map[string][]string{}}
	r, _ := s.Create(ctx, newReq("nora", "a"))
	if _, err := s.Approve(ctx, r.ID, Decision{Username: "nora", Source: SourceDomain, Principal: `HOME\nora`, By: "cade"}); err != nil {
		t.Fatal(err)
	}
	var overridden bool
	dir.onSetEnabled = func(u string) {
		if overridden {
			return
		}
		overridden = true
		// The administrator's Keep off, as endSignupClaimFirst does it.
		if ended, err := s.AdminOverride(ctx, u); err != nil || !ended {
			t.Errorf("override = %t %v", ended, err)
		}
	}
	locks := 0
	p := &Provisioner{Store: s, Users: &auth.Users{DB: s.DB}, Domain: dir, RandomPassword: func() string { return "Rand0m-Very-Long-Password!" },
		ClaimLock: func(string) func() { locks++; return func() {} }}
	if _, err := p.Run(ctx, r.ID); err != nil {
		t.Logf("run: %v", err)
	}
	if !overridden || locks != 1 {
		t.Fatalf("turned off %t, claim locks taken %d", overridden, locks)
	}
	if s.HasClaim(ctx, "nora") {
		t.Fatal("a claim was recorded after the administrator's change")
	}
	if has, err := s.HasClaimErr(ctx, "nora"); err != nil || has {
		t.Fatalf("HasClaimErr = %t %v", has, err)
	}
	// Idempotent; an unreadable table is an error, never "no claim".
	if ended, err := s.EndClaim(ctx, "nora"); err != nil || ended {
		t.Fatalf("EndClaim = %t %v", ended, err)
	}
	if _, err := s.DB.ExecContext(ctx, `ALTER TABLE signup_claims RENAME TO signup_claims_gone`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.HasClaimErr(ctx, "nora"); err == nil {
		t.Fatal("HasClaimErr without the table")
	}
	if _, err := s.EndClaim(ctx, "nora"); err == nil {
		t.Fatal("EndClaim without the table")
	}
	if _, err := s.AdminOverride(ctx, "nora"); err == nil {
		t.Fatal("AdminOverride without the table")
	}
}

// An administrator's change right after the account is made (before the
// request records it): the hash is cleared anyway, so the job neither
// turns the account off over the administrator's choice nor records a
// claim.
func TestAdminOverrideRightAfterCreate(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	dir := &fakeDir{accounts: map[string]*DomainAccount{}, pw: map[string]string{}, groups: map[string][]string{}}
	r, _ := s.Create(ctx, newReq("olga", "a"))
	if _, err := s.Approve(ctx, r.ID, Decision{Username: "olga", Source: SourceDomain, Principal: `HOME\olga`, By: "cade"}); err != nil {
		t.Fatal(err)
	}
	dir.onCreate = func(u string) {
		if ended, err := s.AdminOverride(ctx, u); err != nil || !ended {
			t.Errorf("override = %t %v", ended, err)
		}
	}
	p := &Provisioner{Store: s, Users: &auth.Users{DB: s.DB}, Domain: dir, RandomPassword: func() string { return "Rand0m-Very-Long-Password!" },
		ClaimLock: func(string) func() { return func() {} }}
	_, _ = p.Run(ctx, r.ID)
	if s.HasClaim(ctx, "olga") || dir.setEnabled != 0 {
		t.Fatalf("claim %t, turned on/off %d times after the administrator's change", s.HasClaim(ctx, "olga"), dir.setEnabled)
	}
	// The account step says so, not "off until two-factor sign-in".
	req, err := s.Get(ctx, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	var acct *Step
	for i := range req.Steps {
		if req.Steps[i].Name == StepAccount {
			acct = &req.Steps[i]
		}
	}
	if acct == nil || acct.Status != StepOK || !strings.Contains(acct.Detail, "an administrator changed it in Domain › Users") || strings.Contains(acct.Detail, "off until") {
		t.Fatalf("account step: %+v", acct)
	}
}
