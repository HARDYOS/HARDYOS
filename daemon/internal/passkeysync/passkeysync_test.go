package passkeysync

import (
	"context"
	"encoding/json"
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
	"github.com/hardyos/hardyos/daemon/internal/cluster/state"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

// A cluster without Raft: one log, applied by the leader's state machine
// when proposed (what Raft's commit does) and by every member's own
// machine when it catches up. A member can lag behind (its copies
// stale) or be cut off (no quorum).

const base = "home.example.net"

type fakeLog struct {
	mu      sync.Mutex
	entries [][]byte
	leader  *state.FSM
	down    map[cluster.NodeID]bool
	members []*fakeMember
	cid     cluster.ClusterID
}

type fakeMember struct {
	l      *fakeLog
	id     cluster.NodeID
	ident  *cluster.Identity
	fsm    *state.FSM
	seq    uint64
	lag    bool
	appMu  sync.Mutex
	upto   int
	events chan cluster.Event
}

func (m *fakeMember) node(role cluster.Role, lan string) cluster.Node {
	return cluster.Node{ID: m.id, Name: string(m.id), Role: role, PublicKey: m.ident.PublicKey, Pin: m.ident.Pin,
		Addresses: cluster.Addresses{LAN: netip.MustParseAddr(lan)}}
}

func (m *fakeMember) catchUp() {
	m.appMu.Lock()
	defer m.appMu.Unlock()
	m.l.mu.Lock()
	entries := m.l.entries
	m.l.mu.Unlock()
	for m.upto < len(entries) {
		m.upto++
		m.fsm.Apply(uint64(m.upto), entries[m.upto-1])
	}
}

func (m *fakeMember) Self() (cluster.Node, error) {
	n, ok := m.fsm.Node(m.id)
	if !ok {
		return cluster.Node{}, cluster.ErrNotMember
	}
	return *n, nil
}
func (m *fakeMember) State() cluster.State { return m.fsm }
func (m *fakeMember) Leader() (cluster.NodeID, bool) {
	if m.cut() {
		return "", false
	}
	return "nas", true
}
func (m *fakeMember) Quorate() (bool, time.Time) { return !m.cut(), time.Now().Add(time.Second) }
func (m *fakeMember) cut() bool {
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	return m.l.down[m.id]
}
func (m *fakeMember) Subscribe(ctx context.Context) <-chan cluster.Event { return m.events }
func (m *fakeMember) WaitApplied(ctx context.Context, idx uint64) error {
	m.catchUp() // Raft hands the member every committed entry
	return nil
}

func (m *fakeMember) Propose(ctx context.Context, t cluster.CommandType, body any, actor cluster.Actor) (uint64, error) {
	if m.cut() {
		return 0, cluster.ErrNoQuorum
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	m.l.mu.Lock()
	m.seq++
	sc, err := cluster.SignCommand(m.ident, cluster.Command{Type: t, Cluster: m.l.cid, Proposer: m.id, Seq: m.seq, Actor: actor,
		Time: time.Now().UTC().Truncate(time.Millisecond), Body: raw})
	if err != nil {
		m.l.mu.Unlock()
		return 0, err
	}
	if err := m.l.leader.Admit(sc); err != nil {
		m.l.mu.Unlock()
		return 0, &cluster.ErrRefused{Reason: err.Error()}
	}
	entry, _ := json.Marshal(sc)
	m.l.entries = append(m.l.entries, entry)
	idx := uint64(len(m.l.entries))
	res := m.l.leader.Apply(idx, entry)
	members := m.l.members
	m.l.mu.Unlock()
	for _, o := range members {
		if !o.lag {
			o.catchUp()
		}
	}
	if res.Err != nil {
		return idx, &cluster.ErrRefused{Reason: res.Err.Error()}
	}
	return idx, nil
}

// server is one HardlineOS server: its own database, accounts and passkeys.
type server struct {
	m      *fakeMember
	db     *store.DB
	p      *auth.Passkeys
	svc    *Service
	desk   string
	own    string // its own passkey base
	anchor *anchors
	gone   []int64
}

type anchors struct {
	mu sync.Mutex
	m  map[int64]string
}

func (a *anchors) RecordedAnchor(_ context.Context, uid int64) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.m[uid], nil
}
func (a *anchors) CheckAnchor(context.Context, *auth.User, string, bool) error { return nil }
func (a *anchors) set(uid int64, v string) {
	a.mu.Lock()
	a.m[uid] = v
	a.mu.Unlock()
}

func (s *server) rp() auth.RP {
	return auth.RP{ID: s.own, Origin: "https://" + s.desk + "." + s.own, Name: "HardlineOS (" + s.desk + ")"}
}

type world struct {
	t   *testing.T
	l   *fakeLog
	srv map[string]*server
}

const (
	aliceGUID = "0f8fad5b-d9cb-469f-a165-70867728950e"
	otherGUID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
)

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, l: &fakeLog{leader: state.New(), down: map[cluster.NodeID]bool{}, cid: cluster.NewClusterID()}, srv: map[string]*server{}}
	ctx := context.Background()
	lans := map[string]string{"nas": "192.168.1.10", "c1": "192.168.1.21", "c2": "192.168.1.22"}
	for i, id := range []string{"nas", "c1", "c2"} {
		ident, err := cluster.NewIdentity(id)
		if err != nil {
			t.Fatal(err)
		}
		m := &fakeMember{l: w.l, id: cluster.NodeID(id), ident: ident, fsm: state.New(), events: make(chan cluster.Event)}
		w.l.members = append(w.l.members, m)
		db, err := store.Open(ctx, filepath.Join(t.TempDir(), "hardyd.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		s := &server{m: m, db: db, desk: id, own: base, anchor: &anchors{m: map[int64]string{}}}
		s.p = &auth.Passkeys{DB: db, Anchor: s.anchor}
		s.svc = &Service{M: m, Passkeys: s.p, Base: func(context.Context) (string, string) { return s.own, s.desk },
			Gone: func(_ context.Context, uid int64) { s.gone = append(s.gone, uid) }}
		s.p.Cluster = s.svc
		users := &auth.Users{DB: db}
		// Local ids differ between servers: a few accounts first.
		for j := 0; j < i; j++ {
			if _, err := users.Create(ctx, auth.NewUser{Username: fmt.Sprintf("filler%d", j), Password: "fillerpassword1", Role: auth.RoleUser}); err != nil {
				t.Fatal(err)
			}
		}
		w.srv[id] = s
	}
	nas, c1, c2 := w.srv["nas"].m, w.srv["c1"].m, w.srv["c2"].m
	w.must(nas, cluster.CmdClusterCreate, state.CreateBody{Cluster: w.l.cid, Name: "home", Node: nas.node(cluster.RoleStorage, lans["nas"])})
	for _, m := range []*fakeMember{c1, c2} {
		w.must(nas, cluster.CmdMemberAdd, state.MemberAddBody{Node: m.node(cluster.RoleCompute, lans[string(m.id)])})
		w.must(m, cluster.CmdMemberReady, state.MemberReadyBody{})
	}
	return w
}

func (w *world) must(m *fakeMember, t cluster.CommandType, body any) {
	w.t.Helper()
	if _, err := m.Propose(context.Background(), t, body, cluster.Actor{Kind: "system", Name: "test"}); err != nil {
		w.t.Fatalf("%s: %v", t, err)
	}
}

// share turns sharing on and lets every server take part.
func (w *world) share() {
	w.t.Helper()
	w.must(w.srv["nas"].m, cluster.CmdPasskeyBase, state.PasskeyBaseBody{Base: base})
	w.tick()
}

func (w *world) tick() {
	for _, id := range []string{"nas", "c1", "c2"} {
		w.srv[id].svc.Tick(context.Background())
	}
	for _, id := range []string{"nas", "c1", "c2"} {
		w.srv[id].svc.syncKey = "" // apply now, not in 10 s
		_ = w.srv[id].svc.Sync(context.Background())
	}
}

// user makes the account on server s: a domain account with anchor (""
// none recorded), or a local one.
func (w *world) user(s *server, name string, domain bool, anchor string, admin bool) *auth.User {
	w.t.Helper()
	ctx := context.Background()
	role := auth.RoleUser
	if admin {
		role = auth.RoleAdmin
	}
	u, err := (&auth.Users{DB: s.db}).Create(ctx, auth.NewUser{Username: name, Password: "longpassword1", Role: role})
	if err != nil {
		w.t.Fatal(err)
	}
	if domain {
		if _, err := s.db.ExecContext(ctx, `UPDATE users SET source = 'domain' WHERE id = ?`, u.ID); err != nil {
			w.t.Fatal(err)
		}
		u.Source = auth.SourceDomain
		if anchor != "" {
			s.anchor.set(u.ID, anchor)
		}
	}
	return u
}

func (w *world) register(s *server, u *auth.User, a *webauthntest.Authenticator, passwordless bool) *auth.Passkey {
	w.t.Helper()
	ctx := context.Background()
	opts, err := s.p.BeginRegistration(ctx, u, s.rp(), "reg")
	if err != nil {
		w.t.Fatal(err)
	}
	ans, err := a.Create(opts, s.rp().Origin)
	if err != nil {
		w.t.Fatal(err)
	}
	pk, err := s.p.FinishRegistration(ctx, u, s.rp(), "reg", ans, "Phone", passwordless)
	if err != nil {
		w.t.Fatal(err)
	}
	return pk
}

var outside = auth.Origin{IP: "203.0.113.9", Outside: true}

// signIn uses a passkey of u as the second factor on s.
func (w *world) signIn(s *server, u *auth.User, a *webauthntest.Authenticator) (*auth.Passkey, error) {
	ctx := context.Background()
	opts, err := s.p.BeginLogin(ctx, u, s.rp(), "login")
	if err != nil {
		return nil, err
	}
	ans, err := a.Get(opts, s.rp().Origin)
	if err != nil {
		return nil, err
	}
	return s.p.FinishLogin(ctx, u, s.rp(), "login", ans, outside)
}

// passwordless signs in on s with a passkey alone.
func (w *world) passwordless(s *server, a *webauthntest.Authenticator) (int64, error) {
	ctx := context.Background()
	opts, err := s.p.BeginDiscoverable(s.rp(), "disc", "203.0.113.9")
	if err != nil {
		return 0, err
	}
	ans, err := a.Get(opts, s.rp().Origin)
	if err != nil {
		return 0, err
	}
	uid, _, err := s.p.FinishDiscoverable(ctx, s.rp(), "disc", ans, outside)
	return uid, err
}

func list(t *testing.T, s *server, u *auth.User) []auth.Passkey {
	t.Helper()
	l, err := s.p.List(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// Added on nas, signed in on c1 (second factor) and c2 (passwordless,
// turned on from c1): one passkey, one RP, every member; mapped by the
// directory anchor to each server's own row whatever its local id.
func TestAddOnOneSignInOnAnother(t *testing.T) {
	w := newWorld(t)
	w.share()
	nas, c1, c2 := w.srv["nas"], w.srv["c1"], w.srv["c2"]
	aliceN := w.user(nas, "alice", true, aliceGUID, false)
	aliceC1 := w.user(c1, "alice", true, aliceGUID, false)
	aliceC2 := w.user(c2, "alice", true, aliceGUID, false)
	if aliceN.ID == aliceC1.ID || aliceC1.ID == aliceC2.ID {
		t.Fatal("the test wants different local ids")
	}
	phone := webauthntest.New()
	pk := w.register(nas, aliceN, phone, false)
	if pk.Scope != auth.ScopeCluster {
		t.Fatalf("a domain account's passkey under the shared base isn't shared: %+v", pk)
	}
	w.tick()
	l := list(t, c1, aliceC1)
	if len(l) != 1 || l[0].Scope != auth.ScopeCluster || l[0].Name != "Phone" {
		t.Fatalf("c1's copy: %+v", l)
	}
	if _, err := w.signIn(c1, aliceC1, phone); err != nil {
		t.Fatalf("second factor on c1: %v", err)
	}
	// Turned passwordless on c1 (an update is a cluster change too) and
	// used without the password on c2.
	if _, err := c1.p.Update(context.Background(), aliceC1.ID, l[0].ID, nil, ptr(true)); err != nil {
		t.Fatal(err)
	}
	w.tick()
	uid, err := w.passwordless(c2, phone)
	if err != nil || uid != aliceC2.ID {
		t.Fatalf("passwordless on c2: %d %v", uid, err)
	}
	// The counter the cluster saw is the highest of all members.
	snap := nas.m.fsm.Snapshot()
	for _, p := range snap.Passkeys.Creds {
		if p.SignCount != 2 || p.LastUsedVia != "c2" {
			t.Fatalf("state after two uses: %+v", p)
		}
	}
	// Renamed on c2: every copy says so.
	if _, err := c2.p.Update(context.Background(), aliceC2.ID, list(t, c2, aliceC2)[0].ID, ptr("Pixel"), nil); err != nil {
		t.Fatal(err)
	}
	w.tick()
	if l := list(t, nas, aliceN); l[0].Name != "Pixel" || !l[0].Passwordless {
		t.Fatalf("nas's copy: %+v", l[0])
	}
}

func ptr[T any](v T) *T { return &v }

// Local accounts keep passkeys of their own, even with the same name on
// every server; a domain account row with no recorded anchor, or with
// another one (the name given to someone else), gets no copy.
func TestMappingByAnchorOnly(t *testing.T) {
	w := newWorld(t)
	w.share()
	nas, c1, c2 := w.srv["nas"], w.srv["c1"], w.srv["c2"]
	bobN := w.user(nas, "bob", false, "", false)
	bobC1 := w.user(c1, "bob", false, "", false)
	key := webauthntest.New()
	pk := w.register(nas, bobN, key, false)
	if pk.Scope != auth.ScopeServer {
		t.Fatalf("a local account's passkey was shared: %+v", pk)
	}
	if l := list(t, nas, bobN); l[0].ScopeReason != auth.ScopeLocalAccount {
		t.Fatalf("reason %q", l[0].ScopeReason)
	}
	w.tick()
	if l := list(t, c1, bobC1); len(l) != 0 {
		t.Fatalf("local bob on c1 got nas's passkey: %+v", l)
	}
	if _, err := w.signIn(c1, bobC1, key); !errors.Is(err, auth.ErrNoPasskey) {
		t.Fatalf("local passkey on another server: %v", err)
	}

	aliceN := w.user(nas, "alice", true, aliceGUID, false)
	aliceC1 := w.user(c1, "alice", true, otherGUID, false) // someone else now has the name there
	aliceC2 := w.user(c2, "alice", true, "", false)        // never signed in with a password there
	phone := webauthntest.New()
	w.register(nas, aliceN, phone, true)
	w.tick()
	if l := list(t, c1, aliceC1); len(l) != 0 {
		t.Fatalf("another directory object got alice's passkey on c1: %+v", l)
	}
	if l := list(t, c2, aliceC2); len(l) != 0 {
		t.Fatalf("no recorded anchor, yet a copy on c2: %+v", l)
	}
	if _, err := w.passwordless(c1, phone); err == nil {
		t.Fatal("passwordless on a row of another directory object")
	}
	// Once alice signs in with her password on c2 (her anchor recorded),
	// her passkey works there.
	c2.anchor.set(aliceC2.ID, aliceGUID)
	w.tick()
	if _, err := w.signIn(c2, aliceC2, phone); err != nil {
		t.Fatalf("after the anchor is recorded: %v", err)
	}
}

// Removed on c1: refused on nas and on c2 at once, even on a c2 whose
// copies are behind; a member cut off from the cluster refuses shared
// passkeys (the fallback is the authenticator app, recovery codes, the
// password) but keeps its own.
func TestRemovalAndStaleMembers(t *testing.T) {
	w := newWorld(t)
	w.share()
	nas, c1, c2 := w.srv["nas"], w.srv["c1"], w.srv["c2"]
	aliceN := w.user(nas, "alice", true, aliceGUID, false)
	aliceC1 := w.user(c1, "alice", true, aliceGUID, false)
	aliceC2 := w.user(c2, "alice", true, aliceGUID, false)
	phone, key := webauthntest.New(), webauthntest.New()
	w.register(nas, aliceN, phone, true)
	w.register(nas, aliceN, key, false)
	w.tick()
	// c2 stops hearing the log (its copies stay as they are).
	c2.m.lag = true
	opts, err := c2.p.BeginLogin(context.Background(), aliceC2, c2.rp(), "early")
	if err != nil {
		t.Fatal(err)
	}
	var phoneRow auth.Passkey
	for _, p := range list(t, c1, aliceC1) {
		if p.Passwordless {
			phoneRow = p
		}
	}
	if err := c1.p.RemoveKeepingFactor(context.Background(), aliceC1, phoneRow.ID, base); err != nil {
		t.Fatal(err)
	}
	if l := list(t, c1, aliceC1); len(l) != 1 {
		t.Fatalf("c1 after the removal: %+v", l)
	}
	// The removing server leaves its sessions to the request (the browser
	// that removed it stays signed in); the others end alice's.
	_ = nas.svc.Sync(context.Background())
	if len(c1.gone) != 0 || len(nas.gone) != 1 || nas.gone[0] != aliceN.ID {
		t.Fatalf("sessions ended: c1 %v, nas %v", c1.gone, nas.gone)
	}
	// nas: gone at once (its copies follow the log).
	if _, err := w.passwordless(nas, phone); err == nil {
		t.Fatal("a removed passkey signed in on nas")
	}
	// c2, behind: its copy still offers it, but the use is refused by the
	// cluster.
	ans, _ := phone.Get(opts, c2.rp().Origin)
	if _, err := c2.p.FinishLogin(context.Background(), aliceC2, c2.rp(), "early", ans, outside); !errors.Is(err, auth.ErrPasskeyRejected) {
		t.Fatalf("a removed passkey on a lagging member: %v", err)
	}
	c2.m.lag = false

	// nas cut off: no shared passkey works there, and the person is told
	// to use another way.
	w.l.mu.Lock()
	w.l.down["nas"] = true
	w.l.mu.Unlock()
	if _, err := w.signIn(nas, aliceN, key); !errors.Is(err, auth.ErrPasskeyStale) {
		t.Fatalf("second factor on a cut-off member: %v", err)
	}
	// A ceremony begun before the cut: refused at the use.
	w.l.mu.Lock()
	w.l.down["nas"] = false
	w.l.mu.Unlock()
	opts, err = nas.p.BeginLogin(context.Background(), aliceN, nas.rp(), "late")
	if err != nil {
		t.Fatal(err)
	}
	w.l.mu.Lock()
	w.l.down["nas"] = true
	w.l.mu.Unlock()
	ans, _ = key.Get(opts, nas.rp().Origin)
	if _, err := nas.p.FinishLogin(context.Background(), aliceN, nas.rp(), "late", ans, outside); !errors.Is(err, auth.ErrPasskeyStale) {
		t.Fatalf("finished on a cut-off member: %v", err)
	}
	// Changes need the cluster too.
	if err := nas.p.Remove(context.Background(), aliceN.ID, list(t, nas, aliceN)[0].ID); !errors.Is(err, auth.ErrPasskeyClusterDown) {
		t.Fatalf("removal without the cluster: %v", err)
	}
	// The member's own (local account) passkeys keep working.
	bob := w.user(nas, "bob", false, "", false)
	bobKey := webauthntest.New()
	w.l.mu.Lock()
	w.l.down["nas"] = false
	w.l.mu.Unlock()
	w.register(nas, bob, bobKey, false)
	w.l.mu.Lock()
	w.l.down["nas"] = true
	w.l.mu.Unlock()
	if _, err := w.signIn(nas, bob, bobKey); err != nil {
		t.Fatalf("a local account's passkey on a cut-off member: %v", err)
	}
}

// The same credential used on two members with a counter that doesn't
// go above what the cluster saw (a copied authenticator) is caught
// whichever member each use went to, and turned off everywhere.
func TestCloneAcrossMembers(t *testing.T) {
	w := newWorld(t)
	w.share()
	nas, c1 := w.srv["nas"], w.srv["c1"]
	aliceN := w.user(nas, "alice", true, aliceGUID, false)
	aliceC1 := w.user(c1, "alice", true, aliceGUID, false)
	phone := webauthntest.New()
	w.register(nas, aliceN, phone, false)
	w.tick()
	cred := *phone.Creds()[0] // a copy, counter as it is now
	if _, err := w.signIn(nas, aliceN, phone); err != nil {
		t.Fatal(err)
	}
	// The copy answers on c1 with the same next counter.
	opts, err := c1.p.BeginLogin(context.Background(), aliceC1, c1.rp(), "clone")
	if err != nil {
		t.Fatal(err)
	}
	ans, err := webauthntest.New().Assert(&cred, webauthntest.ChallengeOf(opts), base, c1.rp().Origin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c1.p.FinishLogin(context.Background(), aliceC1, c1.rp(), "clone", ans, outside); !errors.Is(err, auth.ErrPasskeyCloned) {
		t.Fatalf("a copy on another member: %v", err)
	}
	// Off on every member, the genuine one too.
	w.tick()
	if _, err := w.signIn(nas, aliceN, phone); err == nil {
		t.Fatal("a clone-warned passkey still works on nas")
	}
	if l := list(t, nas, aliceN); l[0].CloneWarningAt == nil {
		t.Fatalf("nas's copy isn't marked: %+v", l[0])
	}
}

// A server's existing passkeys of domain accounts become shared once it
// takes part; local accounts', and those made for another base, stay
// its own.
func TestMigrationOnSharing(t *testing.T) {
	w := newWorld(t)
	nas, c1 := w.srv["nas"], w.srv["c1"]
	aliceN := w.user(nas, "alice", true, aliceGUID, false)
	aliceC1 := w.user(c1, "alice", true, aliceGUID, false)
	bob := w.user(nas, "bob", false, "", false)
	phone, bobKey, old := webauthntest.New(), webauthntest.New(), webauthntest.New()
	// Before sharing: per server, as today.
	w.register(nas, aliceN, phone, false)
	w.register(nas, bob, bobKey, false)
	nas.own = "old.example.net"
	w.register(nas, aliceN, old, false)
	nas.own = base
	if l := list(t, nas, aliceN); l[0].Scope != auth.ScopeServer || l[0].ScopeReason != auth.ScopeNotShared {
		t.Fatalf("before sharing: %+v", l)
	}
	w.share()
	w.tick()
	got := map[string]string{}
	for _, p := range list(t, nas, aliceN) {
		got[p.RPID] = p.Scope + "/" + p.ScopeReason
	}
	if got[base] != "cluster/" || got["old.example.net"] != "server/old_base" {
		t.Fatalf("after sharing: %v", got)
	}
	if l := list(t, nas, bob); l[0].Scope != auth.ScopeServer {
		t.Fatalf("bob's: %+v", l)
	}
	// The migrated passkey works on c1, with nas's handle for alice.
	if _, err := w.signIn(c1, aliceC1, phone); err != nil {
		t.Fatalf("a migrated passkey on c1: %v", err)
	}
	// A server whose own base isn't the shared one doesn't take part: its
	// copies stay, dormant (decision 560).
	c1.own = "elsewhere.example.net"
	w.tick()
	if l := list(t, c1, aliceC1); len(l) != 1 || l[0].ScopeReason != auth.ScopeDormant {
		t.Fatalf("a member under another base: %+v", l)
	}
	if st := c1.svc.Status(context.Background()); st.Taking || st.Base != base {
		t.Fatalf("status %+v", st)
	}
}

// Leaving: the copies made for the server's own base become its own and
// keep working there without the cluster.
func TestLeaveKeepsCopies(t *testing.T) {
	w := newWorld(t)
	w.share()
	nas, c1 := w.srv["nas"], w.srv["c1"]
	aliceN := w.user(nas, "alice", true, aliceGUID, false)
	aliceC1 := w.user(c1, "alice", true, aliceGUID, false)
	phone := webauthntest.New()
	w.register(nas, aliceN, phone, true)
	w.tick()
	ctx := context.Background()
	c1.svc.PrepareLeave(ctx)
	w.must(c1.m, cluster.CmdMemberRemove, state.MemberRemoveBody{Node: "c1"})
	c1.svc.Left(ctx, true)
	c1.p.Cluster = nil // its new core isn't in a cluster
	l := list(t, c1, aliceC1)
	if len(l) != 1 || l[0].Scope != auth.ScopeServer {
		t.Fatalf("after leaving: %+v", l)
	}
	if uid, err := w.passwordless(c1, phone); err != nil || uid != aliceC1.ID {
		t.Fatalf("passwordless after leaving: %v", err)
	}
}

// Re-anchoring (the name given to another directory object) purges the
// predecessor's shared passkeys from every member, or fails closed.
func TestPurgeAnchor(t *testing.T) {
	w := newWorld(t)
	w.share()
	nas, c1 := w.srv["nas"], w.srv["c1"]
	aliceN := w.user(nas, "alice", true, aliceGUID, false)
	w.user(c1, "alice", true, aliceGUID, false)
	phone := webauthntest.New()
	w.register(nas, aliceN, phone, false)
	w.tick()
	w.l.mu.Lock()
	w.l.down["c1"] = true
	w.l.mu.Unlock()
	if err := c1.p.PurgeAnchor(context.Background(), aliceGUID); err == nil {
		t.Fatal("a purge without the cluster said yes")
	}
	w.l.mu.Lock()
	w.l.down["c1"] = false
	w.l.mu.Unlock()
	if err := c1.p.PurgeAnchor(context.Background(), aliceGUID); err != nil {
		t.Fatal(err)
	}
	w.tick()
	if l := list(t, nas, aliceN); len(l) != 0 {
		t.Fatalf("the predecessor's passkeys are still on nas: %+v", l)
	}
	if len(nas.gone) == 0 {
		t.Fatal("nas didn't end the sessions of the account that lost its passkey")
	}
}

// An administrator with nothing but shared passkeys keeps one, checked in
// the entry itself; churn is limited per account.
func TestAdminKeepsOneAndChurn(t *testing.T) {
	w := newWorld(t)
	w.share()
	nas := w.srv["nas"]
	admin := w.user(nas, "cade", true, aliceGUID, true)
	phone := webauthntest.New()
	w.register(nas, admin, phone, false)
	l := list(t, nas, admin)
	if err := nas.p.RemoveKeepingFactor(context.Background(), admin, l[0].ID, base); !errors.Is(err, auth.ErrLastFactor) {
		t.Fatalf("the admin's last passkey: %v", err)
	}
	var err error
	for i := 0; i < ChangesPerAnchor+1 && err == nil; i++ {
		_, err = nas.p.Update(context.Background(), admin.ID, l[0].ID, ptr(fmt.Sprintf("Phone %d", i)), nil)
	}
	if !errors.Is(err, auth.ErrPasskeyChurn) {
		t.Fatalf("churn: %v", err)
	}
}

// hardyctl reset-2fa without the cluster: the copies go here at once,
// never come back, and leave the cluster when hardyd reaches it.
func TestOfflineResetPurgesLater(t *testing.T) {
	w := newWorld(t)
	w.share()
	nas, c1 := w.srv["nas"], w.srv["c1"]
	aliceN := w.user(nas, "alice", true, aliceGUID, false)
	aliceC1 := w.user(c1, "alice", true, aliceGUID, false)
	w.register(nas, aliceN, webauthntest.New(), false)
	w.tick()
	if err := (&auth.MFA{DB: c1.db}).Reset(context.Background(), aliceC1.ID, false); err != nil {
		t.Fatal(err)
	}
	c1.svc.syncKey = ""
	if l := list(t, c1, aliceC1); len(l) != 0 {
		t.Fatalf("a reset account got its copies back: %+v", l)
	}
	w.tick() // c1 purges from the cluster
	if l := list(t, nas, aliceN); len(l) != 0 {
		t.Fatalf("the reset didn't reach nas: %+v", l)
	}
	if p, _ := c1.p.PendingPurges(context.Background()); len(p) != 0 {
		t.Fatalf("pending: %v", p)
	}
}

// needsFactor fails unless u still needs a second factor on s at home:
// losing track of the cluster never turns two-factor sign-in off
// (decision 560).
func needsFactor(t *testing.T, s *server, u *auth.User, what string) {
	t.Helper()
	need, err := (&auth.MFA{DB: s.db}).Requirement(context.Background(), u, false)
	if err != nil || need != auth.NeedCode {
		t.Fatalf("%s: requirement %v %v (want a second factor)", what, need, err)
	}
}

func dormant(t *testing.T, s *server, u *auth.User, n int, what string) {
	t.Helper()
	l := list(t, s, u)
	got := 0
	for _, p := range l {
		if p.ScopeReason == auth.ScopeDormant {
			got++
		}
	}
	if got != n || len(l) < n {
		t.Fatalf("%s: %d dormant copies, want %d: %+v", what, got, n, l)
	}
}

// aliceEverywhere shares a passkey of alice (her only second factor) on
// every server.
func aliceEverywhere(w *world) (map[string]*auth.User, *webauthntest.Authenticator) {
	users := map[string]*auth.User{}
	for _, id := range []string{"nas", "c1", "c2"} {
		users[id] = w.user(w.srv[id], "alice", true, aliceGUID, false)
	}
	phone := webauthntest.New()
	w.register(w.srv["nas"], users["nas"], phone, true)
	w.tick()
	for _, id := range []string{"nas", "c1", "c2"} {
		needsFactor(w.t, w.srv[id], users[id], "shared")
	}
	return users, phone
}

// The base changed or turned off (an administrator's confirmed change):
// the copies stay, dormant, and still count; they don't sign in.
func TestDormantAfterBaseChange(t *testing.T) {
	for _, next := range []string{"", "new.example.net"} {
		w := newWorld(t)
		w.share()
		users, phone := aliceEverywhere(w)
		w.must(w.srv["c1"].m, cluster.CmdPasskeyBase, state.PasskeyBaseBody{Base: next, From: base, Confirm: base})
		w.tick()
		for _, id := range []string{"nas", "c1", "c2"} {
			dormant(t, w.srv[id], users[id], 1, id+" after base "+next)
			needsFactor(t, w.srv[id], users[id], id+" after base "+next)
		}
		if _, err := w.signIn(w.srv["nas"], users["nas"], phone); !errors.Is(err, auth.ErrPasskeyStale) {
			t.Fatalf("a dormant copy at sign-in: %v", err)
		}
		if _, err := w.passwordless(w.srv["c2"], phone); err == nil {
			t.Fatal("a dormant copy signed in without the password")
		}
	}
}

// This server's own base or desktop label changed: dormant until it
// takes part again, then working again.
func TestDormantWhileNotTakingPart(t *testing.T) {
	w := newWorld(t)
	w.share()
	users, phone := aliceEverywhere(w)
	c1 := w.srv["c1"]
	c1.desk = "c1-new"
	c1.svc.syncKey = ""
	if err := c1.svc.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	dormant(t, c1, users["c1"], 1, "label changed")
	needsFactor(t, c1, users["c1"], "label changed")
	w.tick() // takes part under its new label
	dormant(t, c1, users["c1"], 0, "registered again")
	if _, err := w.signIn(c1, users["c1"], phone); err != nil {
		t.Fatalf("after taking part again: %v", err)
	}
	c2 := w.srv["c2"]
	c2.own = "elsewhere.example.net"
	w.tick()
	dormant(t, c2, users["c2"], 1, "own base changed")
	needsFactor(t, c2, users["c2"], "own base changed")
}

// Removed from the cluster without leaving (member.remove from another
// server), a reset, or a restart before the log is replayed: the state is
// unknown, which isn't empty.
func TestDormantWhenStateUnknown(t *testing.T) {
	w := newWorld(t)
	w.share()
	users, _ := aliceEverywhere(w)
	c2 := w.srv["c2"]
	w.must(w.srv["nas"].m, cluster.CmdMemberRemove, state.MemberRemoveBody{Node: "c2"})
	c2.svc.syncKey = ""
	if err := c2.svc.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	dormant(t, c2, users["c2"], 1, "removed from the cluster")
	needsFactor(t, c2, users["c2"], "removed from the cluster")
	// An administrator can still take them away here (purged from the
	// cluster once it can be).
	if _, err := c2.p.RemoveAll(context.Background(), users["c2"].ID); err != nil {
		t.Fatalf("removing all with the cluster out of sight: %v", err)
	}
	if p, _ := c2.p.PendingPurges(context.Background()); len(p) != 1 {
		t.Fatalf("pending purges: %v", p)
	}

	// c1 restarts: a fresh state machine, nothing replayed yet.
	c1 := w.srv["c1"]
	c1.m.fsm, c1.m.upto = state.New(), 0
	c1.m.lag = true
	c1.svc.syncKey = ""
	if err := c1.svc.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	dormant(t, c1, users["c1"], 1, "before replay")
	needsFactor(t, c1, users["c1"], "before replay")
	c1.m.lag = false
	c1.m.catchUp()
	w.tick()
	dormant(t, c1, users["c1"], 0, "after replay")
}

// An anchor recorded for two rows maps to neither: dormant, not deleted.
func TestDormantWhenAnchorAmbiguous(t *testing.T) {
	w := newWorld(t)
	w.share()
	users, _ := aliceEverywhere(w)
	nas := w.srv["nas"]
	dup := w.user(nas, "alice2", true, aliceGUID, false)
	_ = dup
	w.tick()
	dormant(t, nas, users["nas"], 1, "ambiguous anchor")
	needsFactor(t, nas, users["nas"], "ambiguous anchor")
}

// A dormant copy removed here goes from the cluster once this server can
// tell it, and never comes back here.
func TestDormantRemovedHere(t *testing.T) {
	w := newWorld(t)
	w.share()
	users, phone := aliceEverywhere(w)
	c1 := w.srv["c1"]
	c1.own = "elsewhere.example.net"
	w.tick()
	l := list(t, c1, users["c1"])
	if _, err := c1.p.Update(context.Background(), users["c1"].ID, l[0].ID, ptr("x"), nil); !errors.Is(err, auth.ErrPasskeyClusterDown) {
		t.Fatalf("renaming a dormant copy: %v", err)
	}
	if err := c1.p.RemoveKeepingFactor(context.Background(), users["c1"], l[0].ID, base); err != nil {
		t.Fatal(err)
	}
	c1.own = base
	w.tick()
	w.tick()
	for _, id := range []string{"nas", "c1", "c2"} {
		if l := list(t, w.srv[id], users[id]); len(l) != 0 {
			t.Fatalf("%s still has it: %+v", id, l)
		}
	}
	if _, err := w.passwordless(w.srv["nas"], phone); err == nil {
		t.Fatal("removed, yet it signs in")
	}
	if r, _ := c1.p.PendingRemovals(context.Background()); len(r) != 0 {
		t.Fatalf("pending removals: %v", r)
	}
}

// Leaving keeps every copy as a factor (those for another base stop
// signing in), and a server that rejoins doesn't share them again on its
// own; nothing an administrator removed comes back (decision 560).
func TestLeaveAndRejoinDoesNotRevive(t *testing.T) {
	w := newWorld(t)
	w.share()
	users, phone := aliceEverywhere(w)
	ctx := context.Background()
	c1 := w.srv["c1"]
	// c1 is under another base when it leaves: its copies are kept as
	// old-base passkeys (still a factor).
	c1.own = "elsewhere.example.net"
	c1.svc.PrepareLeave(ctx)
	w.must(c1.m, cluster.CmdMemberRemove, state.MemberRemoveBody{Node: "c1"})
	c1.svc.Left(ctx, true)
	needsFactor(t, c1, users["c1"], "left under another base")
	// Meanwhile the stolen phone's passkey is removed on nas.
	l := list(t, w.srv["nas"], users["nas"])
	if err := w.srv["nas"].p.Remove(ctx, users["nas"].ID, l[0].ID); err != nil {
		t.Fatal(err)
	}
	// c1 comes back under the shared base (its state machine as the
	// cluster's): its detached passkey isn't shared again.
	c1.own = base
	w.must(w.srv["nas"].m, cluster.CmdMemberAdd, state.MemberAddBody{Node: c1.m.node(cluster.RoleCompute, "192.168.1.21")})
	w.must(c1.m, cluster.CmdMemberReady, state.MemberReadyBody{})
	w.tick()
	w.tick()
	if ps := w.srv["nas"].m.fsm.Snapshot().Passkeys; len(ps.Creds) != 0 {
		t.Fatalf("a removed passkey came back: %+v", ps.Creds)
	}
	if _, err := w.passwordless(w.srv["c2"], phone); err == nil {
		t.Fatal("the removed passkey signs in on c2")
	}
	// Even proposed by hand, the tombstone refuses it.
	cands, err := c1.p.MigrationCandidates(ctx, base, nil)
	if err != nil || len(cands) != 0 {
		t.Fatalf("detached passkeys offered for sharing: %v %v", cands, err)
	}
}

// A shared passkey with the credential id of someone else's passkey here
// isn't copied; the own one isn't turned off (decision 561).
func TestCredentialIDClash(t *testing.T) {
	w := newWorld(t)
	nas, c1 := w.srv["nas"], w.srv["c1"]
	bob := w.user(c1, "bob", false, "", false)
	key := webauthntest.New()
	w.register(c1, bob, key, false)
	cred := *key.Creds()[0]
	w.share()
	aliceN := w.user(nas, "alice", true, aliceGUID, false)
	w.user(c1, "alice", true, aliceGUID, false)
	// nas shares a passkey of alice that claims bob's credential id.
	pk := list(t, c1, bob)[0]
	_ = pk
	var pub []byte
	if err := c1.db.QueryRow(`SELECT public_key FROM user_webauthn WHERE user_id = ?`, bob.ID).Scan(&pub); err != nil {
		t.Fatal(err)
	}
	w.must(nas.m, cluster.CmdPasskeyAdd, state.PasskeyAddBody{Cred: cluster.SyncedPasskey{ID: cred.ID, Anchor: aliceGUID,
		Handle: make([]byte, 32), PublicKey: pub, Flags: 0x05, RPID: base, Name: "Squat"}})
	w.tick()
	if l := list(t, c1, bob); len(l) != 1 || l[0].CloneWarningAt != nil || l[0].Scope != auth.ScopeServer {
		t.Fatalf("bob's own passkey: %+v", l)
	}
	if _, err := w.signIn(c1, bob, key); err != nil {
		t.Fatalf("bob's own passkey after the clash: %v", err)
	}
	_ = aliceN
}

// Purges have a budget of their own: sign-ins using up the general one
// don't turn a reset into rate_limited; the per-account limiter prunes
// accounts outside its window instead of forgetting all (decision 562).
func TestLimiterBuckets(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	s := &Service{Now: func() time.Time { return now }}
	for s.allow("") {
	}
	if !s.allowPurge() {
		t.Fatal("a purge starved by sign-ins")
	}
	s.limits = map[string][]time.Time{}
	for i := 0; i < maxLimited; i++ {
		s.limits[fmt.Sprintf("old-%d", i)] = []time.Time{now.Add(-time.Hour)}
	}
	s.limits["busy"] = []time.Time{now}
	now = now.Add(time.Minute) // the general bucket refills a little
	if !s.allow(aliceGUID) {
		t.Fatal("a new account refused although the old entries are outside the window")
	}
	if len(s.limits) != 2 || len(s.limits["busy"]) != 1 {
		t.Fatalf("pruned to %d entries", len(s.limits))
	}
}

// A dormant copy removed here, then a restart from a snapshot older than
// the passkey: the pending removal isn't dropped for want of the passkey in
// that state (only the cluster saying it left counts), so after replay the
// copy doesn't come back and the removal reaches the cluster (review M-A).
func TestPendingRemovalSurvivesOldSnapshot(t *testing.T) {
	w := newWorld(t)
	w.share()
	ctx := context.Background()
	users := map[string]*auth.User{}
	for _, id := range []string{"nas", "c1", "c2"} {
		users[id] = w.user(w.srv[id], "alice", true, aliceGUID, false)
	}
	w.l.mu.Lock()
	beforeAdd := len(w.l.entries)
	w.l.mu.Unlock()
	phone := webauthntest.New()
	w.register(w.srv["nas"], users["nas"], phone, true)
	w.tick()
	c1 := w.srv["c1"]
	c1.own = "elsewhere.example.net"
	w.tick()
	dormant(t, c1, users["c1"], 1, "not taking part")
	l := list(t, c1, users["c1"])
	if err := c1.p.RemoveKeepingFactor(ctx, users["c1"], l[0].ID, base); err != nil {
		t.Fatal(err)
	}
	// Restart: the state restored from a snapshot taken before the add.
	w.l.mu.Lock()
	entries := append([][]byte(nil), w.l.entries[:beforeAdd]...)
	w.l.mu.Unlock()
	old := state.New()
	for i, e := range entries {
		old.Apply(uint64(i+1), e)
	}
	c1.m.appMu.Lock()
	c1.m.fsm, c1.m.upto, c1.m.lag = old, beforeAdd, true
	c1.m.appMu.Unlock()
	c1.own = base
	c1.svc.Tick(ctx)
	if r, _ := c1.p.PendingRemovals(ctx); len(r) != 1 {
		t.Fatalf("the pending removal was dropped on an old snapshot: %v", r)
	}
	// Replayed: the copy stays out of c1 and the removal goes out.
	c1.m.lag = false
	c1.m.catchUp()
	w.tick()
	w.tick()
	for _, id := range []string{"nas", "c1", "c2"} {
		if l := list(t, w.srv[id], users[id]); len(l) != 0 {
			t.Fatalf("%s still has the removed passkey: %+v", id, l)
		}
	}
	if _, err := w.passwordless(c1, phone); err == nil {
		t.Fatal("the removed passkey signs in on c1")
	}
	if r, _ := c1.p.PendingRemovals(ctx); len(r) != 0 {
		t.Fatalf("pending removals after the cluster took it: %v", r)
	}
}

// A server removed from the cluster can still give a reused domain name to
// its new owner: the predecessor's dormant copies are purged later, not a
// reason to refuse (review M-B).
func TestPurgeAnchorOutOfCluster(t *testing.T) {
	w := newWorld(t)
	w.share()
	users, _ := aliceEverywhere(w)
	c2 := w.srv["c2"]
	w.must(w.srv["nas"].m, cluster.CmdMemberRemove, state.MemberRemoveBody{Node: "c2"})
	c2.svc.syncKey = ""
	_ = c2.svc.Sync(context.Background())
	dormant(t, c2, users["c2"], 1, "removed from the cluster")
	if err := c2.p.PurgeAnchor(context.Background(), aliceGUID); err != nil {
		t.Fatalf("re-anchoring blocked on a server out of the cluster: %v", err)
	}
}

// Leaving keeps a copy that was still dormant dormant: it counts, it
// doesn't start signing in (review Low 2).
func TestLeaveKeepsDormantDormant(t *testing.T) {
	w := newWorld(t)
	w.share()
	users, _ := aliceEverywhere(w)
	ctx := context.Background()
	c1 := w.srv["c1"]
	w.user(c1, "alice2", true, aliceGUID, false) // the anchor maps to no row
	w.tick()
	dormant(t, c1, users["c1"], 1, "ambiguous anchor")
	c1.svc.PrepareLeave(ctx)
	w.must(c1.m, cluster.CmdMemberRemove, state.MemberRemoveBody{Node: "c1"})
	c1.svc.Left(ctx, true)
	c1.p.Cluster = nil
	if n, _, err := c1.p.Usable(ctx, users["c1"].ID, base); err != nil || n != 0 {
		t.Fatalf("a dormant copy works after leaving: %d %v", n, err)
	}
	needsFactor(t, c1, users["c1"], "after leaving")
}

// As above, but alice's anchor was purged once before she enrolled the
// passkey (a reset, a re-anchoring): that purge says nothing about a
// passkey made after it, so the pending removal stays (third review).
func TestPendingRemovalSurvivesOldSnapshotAfterPurge(t *testing.T) {
	w := newWorld(t)
	w.share()
	ctx := context.Background()
	users := map[string]*auth.User{}
	for _, id := range []string{"nas", "c1", "c2"} {
		users[id] = w.user(w.srv[id], "alice", true, aliceGUID, false)
	}
	w.must(w.srv["nas"].m, cluster.CmdPasskeyPurge, state.PasskeyPurgeBody{Anchor: aliceGUID})
	w.l.mu.Lock()
	beforeAdd := len(w.l.entries)
	w.l.mu.Unlock()
	time.Sleep(5 * time.Millisecond) // the passkey is made after the purge
	phone := webauthntest.New()
	w.register(w.srv["nas"], users["nas"], phone, true)
	w.tick()
	c1 := w.srv["c1"]
	c1.own = "elsewhere.example.net"
	w.tick()
	dormant(t, c1, users["c1"], 1, "not taking part")
	l := list(t, c1, users["c1"])
	if err := c1.p.RemoveKeepingFactor(ctx, users["c1"], l[0].ID, base); err != nil {
		t.Fatal(err)
	}
	w.l.mu.Lock()
	entries := append([][]byte(nil), w.l.entries[:beforeAdd]...)
	w.l.mu.Unlock()
	old := state.New()
	for i, e := range entries {
		old.Apply(uint64(i+1), e)
	}
	c1.m.appMu.Lock()
	c1.m.fsm, c1.m.upto, c1.m.lag = old, beforeAdd, true
	c1.m.appMu.Unlock()
	c1.own = base
	c1.svc.Tick(ctx)
	if r, _ := c1.p.PendingRemovals(ctx); len(r) != 1 {
		t.Fatalf("an earlier purge counted as evidence: %v", r)
	}
	c1.m.lag = false
	c1.m.catchUp()
	w.tick()
	w.tick()
	for _, id := range []string{"nas", "c1", "c2"} {
		if l := list(t, w.srv[id], users[id]); len(l) != 0 {
			t.Fatalf("%s still has the removed passkey: %+v", id, l)
		}
	}
	if _, err := w.passwordless(c1, phone); err == nil {
		t.Fatal("the removed passkey signs in on c1")
	}
}

// A pending removal holds back only that account's copy of a credential
// id: another account's colliding id is still copied (third review).
func TestPendingRemovalMatchesAnchor(t *testing.T) {
	w := newWorld(t)
	w.share()
	users, _ := aliceEverywhere(w)
	c1 := w.srv["c1"]
	var cid []byte
	if err := c1.db.QueryRow(`SELECT credential_id FROM user_webauthn WHERE user_id = ?`, users["c1"].ID).Scan(&cid); err != nil {
		t.Fatal(err)
	}
	if _, err := c1.db.Exec(`INSERT INTO passkey_sync_removed (credential_id, anchor, created_at) VALUES (?, ?, ?)`, cid, otherGUID, store.Now()); err != nil {
		t.Fatal(err)
	}
	c1.svc.syncKey = ""
	if err := c1.svc.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l := list(t, c1, users["c1"]); len(l) != 1 || l[0].ScopeReason == auth.ScopeDormant {
		t.Fatalf("another account's pending removal held alice's copy back: %+v", l)
	}
}

func (w *world) logLen() int {
	w.l.mu.Lock()
	defer w.l.mu.Unlock()
	return len(w.l.entries)
}

// A passkey of this server's own whose credential id was removed from the
// cluster for another account is never proposed: the applier would skip
// it, and each commit would wake the server to propose it again (fourth
// review).
func TestNoMigrateLoopOnRemovedID(t *testing.T) {
	w := newWorld(t)
	w.share()
	ctx := context.Background()
	users, _ := aliceEverywhere(w)
	c1 := w.srv["c1"]
	var cid, pub []byte
	var created string
	if err := c1.db.QueryRow(`SELECT credential_id, public_key, created_at FROM user_webauthn WHERE user_id = ?`, users["c1"].ID).Scan(&cid, &pub, &created); err != nil {
		t.Fatal(err)
	}
	l := list(t, w.srv["nas"], users["nas"])
	if err := w.srv["nas"].p.Remove(ctx, users["nas"].ID, l[0].ID); err != nil {
		t.Fatal(err)
	}
	w.tick()
	// bob (another directory object) has a passkey of c1's own with that id.
	bob := w.user(c1, "bob", true, otherGUID, false)
	if _, err := c1.db.Exec(`INSERT INTO user_webauthn (user_id, credential_id, public_key, sign_count, transports, attestation_format, flags, rp_id, name, created_at, anchor)
		VALUES (?, ?, ?, 0, '[]', 'none', 5, ?, 'Key', ?, ?)`, bob.ID, cid, pub, base, created, otherGUID); err != nil {
		t.Fatal(err)
	}
	w.tick()
	before := w.logLen()
	for i := 0; i < 3; i++ {
		w.tick()
	}
	if n := w.logLen() - before; n != 0 {
		t.Fatalf("idle ticks committed %d entries", n)
	}
}

// An old pending removal of a credential id for another account doesn't
// swallow this account's removal of it (fourth review).
func TestPendingRemovalPerAnchor(t *testing.T) {
	w := newWorld(t)
	w.share()
	ctx := context.Background()
	users, phone := aliceEverywhere(w)
	c1 := w.srv["c1"]
	var cid []byte
	if err := c1.db.QueryRow(`SELECT credential_id FROM user_webauthn WHERE user_id = ?`, users["c1"].ID).Scan(&cid); err != nil {
		t.Fatal(err)
	}
	if _, err := c1.db.Exec(`INSERT INTO passkey_sync_removed (credential_id, anchor, done, created_at) VALUES (?, ?, 1, ?)`, cid, otherGUID, store.Now()); err != nil {
		t.Fatal(err)
	}
	c1.own = "elsewhere.example.net"
	w.tick()
	l := list(t, c1, users["c1"])
	if err := c1.p.RemoveKeepingFactor(ctx, users["c1"], l[0].ID, base); err != nil {
		t.Fatal(err)
	}
	if r, _ := c1.p.PendingRemovals(ctx); len(r) != 1 || r[0].Anchor != aliceGUID {
		t.Fatalf("alice's removal was swallowed: %+v", r)
	}
	c1.own = base
	w.tick()
	w.tick()
	for _, id := range []string{"nas", "c1", "c2"} {
		if l := list(t, w.srv[id], users[id]); len(l) != 0 {
			t.Fatalf("%s still has the removed passkey: %+v", id, l)
		}
	}
	if _, err := w.passwordless(c1, phone); err == nil {
		t.Fatal("the removed passkey signs in on c1")
	}
}

// A dormant copy removed here keeps its passkey's creation time, and a
// later purge of the anchor (well after the passkey was made) finishes the
// pending removal; a purge right after it doesn't, given clock skew
// (fourth review).
func TestPendingRemovalUsesCreatedTime(t *testing.T) {
	w := newWorld(t)
	w.share()
	ctx := context.Background()
	users, _ := aliceEverywhere(w)
	c1 := w.srv["c1"]
	c1.own = "elsewhere.example.net"
	w.tick()
	var copyCreated string
	if err := c1.db.QueryRow(`SELECT created_at FROM user_webauthn WHERE user_id = ?`, users["c1"].ID).Scan(&copyCreated); err != nil {
		t.Fatal(err)
	}
	l := list(t, c1, users["c1"])
	if err := c1.p.RemoveKeepingFactor(ctx, users["c1"], l[0].ID, base); err != nil {
		t.Fatal(err)
	}
	r, _ := c1.p.PendingRemovals(ctx)
	if len(r) != 1 || r[0].Created.IsZero() || !r[0].Created.Equal(store.ParseTime(copyCreated)) {
		t.Fatalf("the passkey's creation time wasn't kept: %+v (copy %s)", r, copyCreated)
	}
	w.must(w.srv["nas"].m, cluster.CmdPasskeyPurge, state.PasskeyPurgeBody{Anchor: aliceGUID})
	c1.svc.Tick(ctx)
	if r, _ := c1.p.PendingRemovals(ctx); len(r) != 1 {
		t.Fatalf("a purge within the clock-skew margin counted: %+v", r)
	}
	if _, err := c1.db.Exec(`UPDATE passkey_sync_removed SET passkey_created = ?`, store.FormatTime(time.Now().Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	c1.svc.Tick(ctx)
	if r, _ := c1.p.PendingRemovals(ctx); len(r) != 0 {
		t.Fatalf("a purge after the passkey was made didn't finish the removal: %+v", r)
	}
}

// ownRow puts a passkey of c1's own for u (anchor recorded) straight into
// its database: what MigrationCandidates offers.
func ownRow(t *testing.T, s *server, u *auth.User, anchor string, id, pub []byte) {
	t.Helper()
	if _, err := s.db.Exec(`INSERT INTO user_webauthn (user_id, credential_id, public_key, sign_count, transports, attestation_format, flags, rp_id, name, created_at, anchor)
		VALUES (?, ?, ?, 0, '[]', 'none', 5, ?, 'Key', ?, ?)`, u.ID, id, pub, base, store.Now(), anchor); err != nil {
		t.Fatal(err)
	}
}

func credBytes(prefix byte, i int) []byte {
	b := make([]byte, 32)
	b[0], b[1], b[2] = prefix, byte(i>>8), byte(i)
	return b
}

// A pub key the applier accepts, from a real registration.
func validPub(t *testing.T, w *world) []byte {
	t.Helper()
	nas := w.srv["nas"]
	carol := w.user(nas, "carol", false, "", false)
	w.register(nas, carol, webauthntest.New(), false)
	var pub []byte
	if err := nas.db.QueryRow(`SELECT public_key FROM user_webauthn WHERE user_id = ?`, carol.ID).Scan(&pub); err != nil {
		t.Fatal(err)
	}
	return pub
}

// At the cluster's cap, a server's own passkeys aren't proposed at all:
// idle ticks commit nothing (filter review).
func TestNoMigrateLoopAtCap(t *testing.T) {
	w := newWorld(t)
	w.share()
	pub := validPub(t, w)
	nas := w.srv["nas"].m
	for i := 0; i < state.MaxSharedPasskeys; i++ {
		anchor := fmt.Sprintf("%08x-0000-4000-8000-000000000000", i/state.MaxPasskeysPerAnchor+1)
		w.must(nas, cluster.CmdPasskeyAdd, state.PasskeyAddBody{Cred: cluster.SyncedPasskey{ID: credBytes(0xC0, i), Anchor: anchor,
			Handle: make([]byte, 32), PublicKey: pub, Flags: 0x05, RPID: base, Name: "Filler"}})
	}
	c1 := w.srv["c1"]
	alice := w.user(c1, "alice", true, aliceGUID, false)
	ownRow(t, c1, alice, aliceGUID, credBytes(0xA0, 1), pub)
	w.tick()
	before := w.logLen()
	for i := 0; i < 3; i++ {
		w.tick()
	}
	if n := w.logLen() - before; n != 0 {
		t.Fatalf("idle ticks at the cap committed %d entries", n)
	}
}

// Passkeys the applier would refuse (an unreadable key) are never
// proposed, and valid ones behind them are still shared (filter review).
func TestMigrateSkipsInvalidAndSharesTheRest(t *testing.T) {
	w := newWorld(t)
	w.share()
	pub := validPub(t, w)
	c1 := w.srv["c1"]
	alice := w.user(c1, "alice", true, aliceGUID, false)
	bob := w.user(c1, "bob", true, otherGUID, false)
	for i := 0; i < state.MaxPasskeyBatch+5; i++ {
		ownRow(t, c1, alice, aliceGUID, credBytes(0xB0, i), []byte{1, 2, 3})
	}
	ownRow(t, c1, bob, otherGUID, credBytes(0xD0, 1), pub)
	w.tick()
	w.tick()
	ps := w.srv["nas"].m.fsm.Snapshot().Passkeys
	if ps.Creds[state.CredKey(credBytes(0xD0, 1))] == nil {
		t.Fatal("a valid passkey behind rejected ones wasn't shared")
	}
	before := w.logLen()
	for i := 0; i < 3; i++ {
		w.tick()
	}
	if n := w.logLen() - before; n != 0 {
		t.Fatalf("idle ticks with unreadable keys committed %d entries", n)
	}
}

// A mismatch between the filter and the applier can't loop: what the
// cluster didn't take isn't proposed again for a while.
func TestMigrationRefusedBackstop(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	s := &Service{Now: func() time.Time { return now }}
	s.refuseMigration("k")
	if !s.migrationRefused("k") || s.migrationRefused("other") {
		t.Fatal("backstop")
	}
	now = now.Add(migrationRetry)
	if s.migrationRefused("k") {
		t.Fatal("never retried")
	}
}

// Review of #58, Low: when the backstop is full of live entries, the oldest
// makes room and the new refusal is recorded.
func TestMigrationRefusedBackstopFull(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	s := &Service{Now: func() time.Time { return now }}
	for i := 0; i < maxLimited; i++ {
		s.refuseMigration(fmt.Sprintf("k%d", i))
		if i == 0 {
			now = now.Add(time.Second) // k0 is the oldest
		}
	}
	now = now.Add(time.Second)
	s.refuseMigration("new")
	if !s.migrationRefused("new") {
		t.Fatal("a new refusal was dropped when the backstop was full")
	}
	if s.migrationRefused("k0") || !s.migrationRefused("k1") || len(s.migRefused) != maxLimited {
		t.Fatalf("eviction: k0 %v, k1 %v, %d entries", s.migrationRefused("k0"), s.migrationRefused("k1"), len(s.migRefused))
	}
}

// Review of #58, Low: a passkey counts as taken only when the state holds
// it (anchor and public key), not when a colliding credential id another
// server shared first is there.
func TestTookComparesAnchorAndKey(t *testing.T) {
	p := cluster.SyncedPasskey{ID: []byte{1, 2, 3}, Anchor: aliceGUID, PublicKey: []byte{9, 9}}
	ps := &cluster.PasskeyState{Creds: map[string]*cluster.SyncedPasskey{}}
	if took(nil, p) || took(ps, p) {
		t.Fatal("taken without being in the state")
	}
	other := p
	other.Anchor = otherGUID
	ps.Creds[state.CredKey(p.ID)] = &other
	if took(ps, p) {
		t.Fatal("a colliding id of another account counted as taken")
	}
	otherKey := p
	otherKey.PublicKey = []byte{8, 8}
	ps.Creds[state.CredKey(p.ID)] = &otherKey
	if took(ps, p) {
		t.Fatal("a colliding id with another key counted as taken")
	}
	same := p
	ps.Creds[state.CredKey(p.ID)] = &same
	if !took(ps, p) {
		t.Fatal("the passkey itself not counted")
	}
}
