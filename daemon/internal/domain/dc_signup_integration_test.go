package domain

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/signup"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

// signupDirectory is signup.Directory over the real directory helper,
// the same calls hardyd makes through domain.users, domain.user.create
// and domain.group.update.
type signupDirectory struct{ m *Manager }

func (d signupDirectory) Lookup(ctx context.Context, name string) (*signup.DomainAccount, error) {
	g, err := d.m.UserGroups(ctx, name)
	if err != nil {
		return nil, err
	}
	if !g.Exists {
		return &signup.DomainAccount{}, nil
	}
	return &signup.DomainAccount{Exists: true, GUID: strings.ToLower(g.ObjectGUID), Enabled: g.Enabled, PwdLastSet: g.PwdLastSet}, nil
}

func (d signupDirectory) SetEnabled(ctx context.Context, name, guid string, on bool) error {
	_, err := d.m.SetUserEnabledGUID(ctx, name, on, guid)
	return err
}

func (d signupDirectory) Create(ctx context.Context, name, display, pw string) (string, error) {
	given, sur, _ := strings.Cut(display, " ")
	u, err := d.m.CreateUser(ctx, NewUser{Username: name, GivenName: given, Surname: sur, Password: pw})
	if err != nil {
		return "", err
	}
	return u.ObjectGUID, nil
}

func (d signupDirectory) AddToGroups(ctx context.Context, name string, groups []string) error {
	for _, g := range groups {
		if _, err := d.m.UpdateGroup(ctx, GroupUpdate{Name: g, Add: []string{name}}); err != nil {
			return err
		}
	}
	return nil
}

// signupIntegration (part of TestDCIntegration) approves an account
// request on a real DC: the account is made with a random password in the
// chosen group, the password asked for doesn't work until the first
// sign-in's claim sets it (the root op an administrator's reset uses), and
// a second run makes nothing new.
func signupIntegration(t *testing.T, m *Manager, c *Config) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "signup.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := &signup.Store{DB: db}
	const pw = "Family-Photos-2026"
	hash, _ := auth.HashPassword(pw)
	r, err := st.Create(ctx, signup.New{Username: "emma.s", DisplayName: "Emma Hardy", PasswordHash: hash, AddrKey: "x", Origin: signup.OriginHome})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Approve(ctx, r.ID, signup.Decision{Username: "emma.s", Source: signup.SourceDomain, Principal: c.NetBIOS + `\emma.s`, Groups: []string{"Family"}}); err != nil {
		t.Fatal(err)
	}
	p := &signup.Provisioner{Store: st, Users: &auth.Users{DB: db}, Domain: signupDirectory{m}}
	res, err := p.Run(ctx, r.ID)
	if err != nil {
		t.Fatalf("provisioning = %+v %v", res, err)
	}
	// Made off (until two-factor sign-in), in its group, recorded by GUID.
	g, err := m.UserGroups(ctx, "emma.s")
	if err != nil || !g.Exists || g.Enabled || !slices.Contains(g.Groups, "Family") || !strings.EqualFold(g.ObjectGUID, res.Request.AccountRef()) {
		t.Fatalf("emma.s = %+v %v (ref %s)", g, err, res.Request.AccountRef())
	}
	info := auth.DomainInfo{Realm: c.Realm, NetBIOS: c.NetBIOS, DNS: c.Domain, LocalKDC: c.IP()}
	k := auth.KerberosChecker{}
	if err := k.CheckPassword(ctx, info, "emma.s", pw); !errors.Is(err, auth.ErrBadCredentials) && !errors.Is(err, auth.ErrAccountRevoked) {
		t.Fatalf("the asked-for password worked before the first sign-in: %v", err)
	}
	claim, ok := st.MatchClaim(ctx, "emma.s", pw)
	if !ok || claim.PwdLastSet != g.PwdLastSet {
		t.Fatalf("claim = %+v %t (pwdLastSet %d)", claim, ok, g.PwdLastSet)
	}
	// What hardyd does: the first sign-in sets the password, the first
	// second factor turns the account on.
	// Bound to the object: another GUID is refused and changes nothing.
	if _, err := m.ResetPassword(ctx, PasswordReset{Username: claim.Account, Password: pw, ObjectGUID: "00000000-0000-0000-0000-000000000001"}); err == nil {
		t.Fatal("password set on a name held by another object")
	}
	if _, err := m.ResetPassword(ctx, PasswordReset{Username: claim.Account, Password: pw, ObjectGUID: claim.GUID}); err != nil {
		t.Fatal(err)
	}
	// Setting the password (Samba's setpassword turns accounts on) leaves
	// it off: only the first second factor turns it on.
	if g2, err := m.UserGroups(ctx, claim.Account); err != nil || g2.Enabled {
		t.Fatalf("after the first password: %+v %v", g2, err)
	}
	if err := k.CheckPassword(ctx, info, "emma.s", pw); err == nil {
		t.Fatal("the account works in the domain before two-factor sign-in")
	}
	// Turning on is bound the same way: another GUID is refused and the
	// account stays off (the helper's write is filtered by the DN and the
	// objectGUID, in one transaction with the check).
	if _, err := m.SetUserEnabledGUID(ctx, claim.Account, true, "00000000-0000-0000-0000-000000000001"); err == nil {
		t.Fatal("turned on a name held by another object")
	}
	if g2, err := m.UserGroups(ctx, claim.Account); err != nil || g2.Enabled {
		t.Fatalf("after a refused turn-on: %+v %v", g2, err)
	}
	if _, err := m.SetUserEnabledGUID(ctx, claim.Account, true, claim.GUID); err != nil {
		t.Fatal(err)
	}
	if err := k.CheckPassword(ctx, info, "emma.s", pw); err != nil {
		t.Fatalf("sign-in after the claim: %v", err)
	}
	if _, err := p.Run(ctx, r.ID); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if err := m.DeleteUser(ctx, "emma.s"); err != nil {
		t.Fatal(err)
	}
}
