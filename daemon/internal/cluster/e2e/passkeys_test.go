package e2e_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/auth/webauthntest"
	"github.com/hardyos/hardyos/daemon/internal/cluster"
	"github.com/hardyos/hardyos/daemon/internal/cluster/clustertest"
	"github.com/hardyos/hardyos/daemon/internal/cluster/member"
	"github.com/hardyos/hardyos/daemon/internal/cluster/state"
	"github.com/hardyos/hardyos/daemon/internal/passkeysync"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

// Passkeys shared across a real three-server cluster (decisions
// 550-559): Raft, the signed log and mutual TLS on an in-memory network,
// each server with its own database, accounts and hardyd-side passkey
// code, a software authenticator in the browser's place. A passkey added
// on nas signs in on c1 and c2; removed on c1 it's refused on nas and c2
// at once (a ceremony c2 had already offered too); c2 cut off from the
// others refuses shared passkeys and points to the other ways in.

const pkBase = "home.example.net"

type pkAnchors struct {
	mu sync.Mutex
	m  map[int64]string
}

func (a *pkAnchors) RecordedAnchor(_ context.Context, uid int64) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.m[uid], nil
}

func (a *pkAnchors) CheckAnchor(context.Context, *auth.User, string, bool) error { return nil }

type pkServer struct {
	id    cluster.NodeID
	lan   netip.Addr
	svc   *member.Service
	live  *member.Live
	db    *store.DB
	p     *auth.Passkeys
	sync  *passkeysync.Service
	alice *auth.User
}

func (s *pkServer) rp() auth.RP {
	return auth.RP{ID: pkBase, Origin: "https://" + string(s.id) + "." + pkBase, Name: "HardlineOS (" + string(s.id) + ")"}
}

func newPKServer(t *testing.T, ctx context.Context, net *clustertest.Net, id, lan string, fillers int) *pkServer {
	t.Helper()
	s := &pkServer{id: cluster.NodeID(id), lan: netip.MustParseAddr(lan)}
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "hardyd.db"))
	if err != nil {
		t.Fatal(err)
	}
	s.db = db
	s.svc = &member.Service{DB: db, Version: "1.0.0", Dir: t.TempDir(), Log: quiet,
		Net:      net.Host(s.lan),
		Addrs:    func(netip.Prefix) cluster.Addresses { return cluster.Addresses{LAN: s.lan} },
		Hostname: func() string { return id },
		Raft:     fastRaft, Paths: fastPaths}
	s.live = s.svc.Live()
	anchors := &pkAnchors{m: map[int64]string{}}
	s.p = &auth.Passkeys{DB: db, Anchor: anchors}
	s.sync = &passkeysync.Service{M: s.live, Passkeys: s.p, Log: quiet,
		Base: func(context.Context) (string, string) { return pkBase, id }}
	s.p.Cluster = s.sync
	s.svc.Leaving = append(s.svc.Leaving, s.sync)
	users := &auth.Users{DB: db}
	for i := 0; i < fillers; i++ { // local ids differ between servers
		if _, err := users.Create(ctx, auth.NewUser{Username: fmt.Sprintf("filler%d", i), Password: "fillerpassword1", Role: auth.RoleUser}); err != nil {
			t.Fatal(err)
		}
	}
	u, err := users.Create(ctx, auth.NewUser{Username: "alice", Password: "alicepassword1", Role: auth.RoleUser})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE users SET source = 'domain' WHERE id = ?`, u.ID); err != nil {
		t.Fatal(err)
	}
	u.Source = auth.SourceDomain
	anchors.m[u.ID] = "0f8fad5b-d9cb-469f-a165-70867728950e"
	s.alice = u
	if err := s.svc.Init(ctx); err != nil {
		t.Fatal(err)
	}
	go s.svc.Run(ctx)
	go s.sync.Run(ctx)
	t.Cleanup(func() {
		if c := s.svc.Core(); c != nil {
			c.Stop()
		}
		db.Close()
	})
	return s
}

func eventually(t *testing.T, what string, d time.Duration, f func() error) {
	t.Helper()
	deadline := time.Now().Add(d)
	var err error
	for time.Now().Before(deadline) {
		if err = f(); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s: %v", what, err)
}

var pkOutside = auth.Origin{IP: "203.0.113.9", Outside: true}

func pkSignIn(s *pkServer, a *webauthntest.Authenticator, key string) error {
	ctx := context.Background()
	opts, err := s.p.BeginLogin(ctx, s.alice, s.rp(), key)
	if err != nil {
		return err
	}
	ans, err := a.Get(opts, s.rp().Origin)
	if err != nil {
		return err
	}
	_, err = s.p.FinishLogin(ctx, s.alice, s.rp(), key, ans, pkOutside)
	return err
}

func TestClusterPasskeys(t *testing.T) {
	if testing.Short() {
		t.Skip("a real three-server cluster")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	net := clustertest.NewNet()
	nas := newPKServer(t, ctx, net, "nas", "192.168.1.105", 0)
	c1 := newPKServer(t, ctx, net, "c1", "192.168.1.21", 1)
	c2 := newPKServer(t, ctx, net, "c2", "192.168.1.22", 2)
	all := []*pkServer{nas, c1, c2}

	if _, err := nas.svc.Create(tctx(t, 30*time.Second), member.CreateParams{Name: "home", Role: cluster.RoleStorage, Actor: admin}); err != nil {
		t.Fatalf("create: %v", err)
	}
	for _, c := range []*pkServer{c1, c2} {
		off, err := nas.svc.Core().OpenJoinCode(tctx(t, 30*time.Second), cluster.RoleCompute, "admin")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.svc.Join(tctx(t, 60*time.Second), nas.lan.String(), off.Code, cluster.RoleCompute); err != nil {
			t.Fatalf("%s joins: %v", c.id, err)
		}
	}
	if _, err := nas.live.Propose(tctx(t, 20*time.Second), cluster.CmdTimings, testTimings, admin); err != nil {
		t.Fatal(err)
	}
	eventually(t, "every member active and quorate", 60*time.Second, func() error {
		s := nas.live.State().Snapshot()
		for _, id := range []cluster.NodeID{"nas", "c1", "c2"} {
			if n := s.Nodes[id]; n == nil || n.State != cluster.NodeActive {
				return fmt.Errorf("%s: %+v", id, n)
			}
		}
		for _, s := range all {
			if !s.sync.Fresh() {
				return fmt.Errorf("%s has no quorum lease yet", s.id)
			}
		}
		return nil
	})

	// Sharing on: every server's own base is the shared one, so each
	// takes part with its desktop name.
	if _, err := nas.live.Propose(tctx(t, 20*time.Second), cluster.CmdPasskeyBase, state.PasskeyBaseBody{Base: pkBase}, admin); err != nil {
		t.Fatal(err)
	}
	eventually(t, "every server takes part", 30*time.Second, func() error {
		for _, s := range all {
			if st := s.sync.Status(ctx); !st.Taking {
				return fmt.Errorf("%s: %+v", s.id, st)
			}
		}
		return nil
	})

	// Added on nas.
	phone := webauthntest.New()
	opts, err := nas.p.BeginRegistration(ctx, nas.alice, nas.rp(), "reg")
	if err != nil {
		t.Fatal(err)
	}
	ans, err := phone.Create(opts, nas.rp().Origin)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := nas.p.FinishRegistration(ctx, nas.alice, nas.rp(), "reg", ans, "Phone", false)
	if err != nil {
		t.Fatal(err)
	}
	if pk.Scope != auth.ScopeCluster {
		t.Fatalf("not shared: %+v", pk)
	}
	// Signed in on c1 and c2.
	for _, s := range []*pkServer{c1, c2} {
		eventually(t, "a copy on "+string(s.id), 20*time.Second, func() error {
			l, err := s.p.List(ctx, s.alice.ID)
			if err != nil || len(l) != 1 || l[0].Scope != auth.ScopeCluster {
				return fmt.Errorf("%+v %v", l, err)
			}
			return nil
		})
		if err := pkSignIn(s, phone, "first"); err != nil {
			t.Fatalf("sign-in on %s: %v", s.id, err)
		}
	}

	// c2 offers it (a ceremony in progress), then c1 removes it.
	opts2, err := c2.p.BeginLogin(ctx, c2.alice, c2.rp(), "pending")
	if err != nil {
		t.Fatal(err)
	}
	l, _ := c1.p.List(ctx, c1.alice.ID)
	if err := c1.p.RemoveKeepingFactor(ctx, c1.alice, l[0].ID, pkBase); err != nil {
		t.Fatalf("remove on c1: %v", err)
	}
	// Refused on nas and c2 at once: no waiting for copies to catch up.
	if err := pkSignIn(nas, phone, "after"); err == nil {
		t.Fatal("a passkey removed on c1 still signs in on nas")
	}
	ans2, _ := phone.Get(opts2, c2.rp().Origin)
	if _, err := c2.p.FinishLogin(ctx, c2.alice, c2.rp(), "pending", ans2, pkOutside); !errors.Is(err, auth.ErrPasskeyRejected) {
		t.Fatalf("a removed passkey on c2: %v", err)
	}

	// A new one, then c2 is cut off from the others.
	key := webauthntest.New()
	opts, _ = c1.p.BeginRegistration(ctx, c1.alice, c1.rp(), "reg2")
	ans, _ = key.Create(opts, c1.rp().Origin)
	if _, err := c1.p.FinishRegistration(ctx, c1.alice, c1.rp(), "reg2", ans, "Key", false); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the new passkey on c2", 20*time.Second, func() error { return pkSignIn(c2, key, "ok") })
	opts3, err := c2.p.BeginLogin(ctx, c2.alice, c2.rp(), "cut")
	if err != nil {
		t.Fatal(err)
	}
	net.Isolate(c2.lan, nas.lan, c1.lan)
	// Begun before the cut: refused at the use (the cluster can't accept
	// it), with the fallback in the message.
	ans3, _ := key.Get(opts3, c2.rp().Origin)
	if _, err := c2.p.FinishLogin(ctx, c2.alice, c2.rp(), "cut", ans3, pkOutside); !errors.Is(err, auth.ErrPasskeyStale) {
		t.Fatalf("finished on a cut-off member: %v", err)
	}
	// Once its quorum lease lapses it doesn't offer shared passkeys at all.
	eventually(t, "c2 refuses shared passkeys", 30*time.Second, func() error {
		if err := pkSignIn(c2, key, "later"); !errors.Is(err, auth.ErrPasskeyStale) {
			return fmt.Errorf("sign-in on a cut-off member: %v", err)
		}
		return nil
	})
	// The others keep working.
	if err := pkSignIn(nas, key, "still"); err != nil {
		t.Fatalf("nas while c2 is cut off: %v", err)
	}
	net.Rejoin(c2.lan, nas.lan, c1.lan)
	eventually(t, "c2 back", 60*time.Second, func() error { return pkSignIn(c2, key, "back") })
}
