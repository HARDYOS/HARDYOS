package convert

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/apps"
	"github.com/hardyos/hardyos/daemon/internal/cluster"
	"github.com/hardyos/hardyos/daemon/internal/cluster/state"
	"github.com/hardyos/hardyos/daemon/internal/cluster/storagesvc"
	"github.com/hardyos/hardyos/daemon/internal/jobs"
	"github.com/hardyos/hardyos/daemon/internal/notify"
	"github.com/hardyos/hardyos/daemon/internal/shares"
)

var appJelly = cluster.WorkloadRef{Kind: cluster.KindApp, ID: "jellyfin"}

// localShareRig is a cluster app jellyfin on c1 using the storage
// server's shared folder media, used in the cluster.
func localShareRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.priv.parked, r.priv.running = true, false
	r.priv.appShares = []apps.HAShare{{ID: "media", Write: true}}
	r.priv.freeBytes = 100 << 30
	r.stor.shareCluster = true
	r.c.Peers = &appPeers{shares: map[string][]apps.HAShare{}, open: map[cluster.NodeID]bool{}}
	set := shares.Settings{Name: "Media", Apps: []shares.AppGrant{{App: "jellyfin", UID: 30001, Level: shares.LevelWrite}}, Services: shares.DefaultServices()}
	r.stor.sharesInfo = &storagesvc.HASharesInfo{Shares: []storagesvc.HAShareName{{ID: "media", Name: "Media", Pool: "nas", Settings: &set, UsedBytes: 1 << 30, Mounted: true}}}
	if err := r.stor.SetShareCluster(context.Background(), storagesvc.ShareRequest{Pool: "nas", ID: "media", In: true}); err != nil {
		t.Fatal(err)
	}
	if err := r.w.Propose("c1", cluster.CmdWorkloadAdd, state.WorkloadAdd{SpecHash: "sha256:" + strings.Repeat("a", 64), Workload: appJelly, Name: "Jellyfin",
		Owner: "c1", Requested: cluster.RequestRunning, HA: cluster.HAPolicy{Enabled: true}, Storage: cluster.WorkloadStorage{Pool: "nas", Mode: cluster.StorageNFS}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2000 && r.w.Snapshot().Placements[appJelly].State != cluster.PlacementRunning; i++ {
		time.Sleep(time.Millisecond)
	}
	r.mu.Lock()
	r.events = nil
	r.mu.Unlock()
	return r
}

func inOrder(t *testing.T, ev []string, steps ...string) {
	t.Helper()
	last := -1
	for _, s := range steps {
		i := slices.Index(ev[last+1:], s)
		if i < 0 {
			t.Fatalf("%q missing or out of order: %v", s, ev)
		}
		last += i + 1
	}
}

// "Make local again" of an app with a shared folder (decisions 530-534):
// the folder is copied while it is used, then taken out of the cluster and
// held on the storage server for its final increment, adopted here held;
// the cluster forgets the app; the storage server's copy is parked (held
// by this conversion, refused if written since its final snapshot); only
// then is this server's copy let go of; the app's compose file is
// rewritten back, it starts, and the storage copies get their grace
// period once it ran here.
func TestToLocalWithSharedFolders(t *testing.T) {
	r := localShareRig(t)
	j, err := r.c.StartToLocal(context.Background(), ToLocalParams{Workload: appJelly, Actor: cluster.Actor{Kind: "local", Name: "alice"}}, "Jellyfin", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.wait(j); got.State != jobs.Succeeded {
		t.Fatalf("make local: %s", got.Error)
	}
	recs, _ := r.c.List(context.Background(), 10)
	conv := recs[0].ID
	sc := shareConv(conv, 0)
	inOrder(t, r.logged(),
		"storage share snapshot "+snapName(sc, "pre", 1),
		"share out of cluster media",
		"storage hold share media",
		"storage share snapshot "+snapName(sc, "final", 1),
		"adopt share media",
		"park storage",
		"park storage share media",
		"share here media",
		"adopt local",
		"start app",
		"keep storage for a while",
		"keep storage for a while")
	if slices.Contains(r.logged(), "storage release share media") || slices.Contains(r.logged(), "share in cluster media") {
		t.Fatalf("the storage server's copy was let go of: %v", r.logged())
	}
	snap := r.w.Snapshot()
	if snap.Placements[appJelly] != nil || snap.ClusterShares["media"] != nil {
		t.Fatal("still in the cluster")
	}
	if got := r.priv.incoming["share:media/"]; len(got) != 3 {
		t.Fatalf("the shared folder's snapshots that came back: %v", got)
	}
	if a := r.priv.lastAdopt; a == nil || a.Shares["media"] != cluster.RemoteMountRoot+"/nas/shares/media" {
		t.Fatalf("the compose file isn't rewritten from the storage server's folder: %+v", a)
	}
	p := r.stor.shareParks[0]
	if p.Conv != sc || p.Since != snapName(sc, "final", 1) || p.Pool != "nas" {
		t.Fatalf("parked %+v", p)
	}
	rec, _ := r.c.Get(context.Background(), conv)
	if s := rec.Options.Shares[0]; s.ClusterName == "" || !s.Released || s.Pool != "tank" {
		t.Fatalf("the record %+v", s)
	}
}

// appPeers answers a cluster app's shared folders for its server.
type appPeers struct {
	shares map[string][]apps.HAShare
	// open are the members with an unfinished conversion of the asked
	// workload.
	open map[cluster.NodeID]bool
	// openFrom: the first openFrom questions are answered "not open";
	// onOpen runs on each question after those.
	openFrom, openCalls int
	onOpen              func()
}

func (a *appPeers) Call(_ context.Context, node cluster.NodeID, method, path string, _, out any) error {
	if strings.Contains(path, PathOpen) {
		a.openCalls++
		open := a.open[node] && a.openCalls > a.openFrom
		if open && a.onOpen != nil {
			a.onOpen()
		}
		b, _ := json.Marshal(OpenInfo{Open: open, Phase: "share-hold"})
		return json.Unmarshal(b, out)
	}
	_, id, _ := strings.Cut(path, "?id=")
	l, ok := a.shares[id]
	if !ok {
		return errors.New("no answer")
	}
	b, _ := json.Marshal(map[string]any{"shares": l})
	return json.Unmarshal(b, out)
}

func (a *appPeers) Do(context.Context, cluster.NodeID, *http.Request) (*http.Response, error) {
	return nil, errors.New("not here")
}

// Each shared folder that can't come back is refused with its reason
// (decision 532): another cluster app uses it, another app has it on the
// storage server, a task there backs it up, this server has one of that
// name, its permissions name a domain this server isn't in, no room; and
// a cluster app whose server doesn't answer is never guessed about.
func TestToLocalRefusesSharedFolders(t *testing.T) {
	r := localShareRig(t)
	ctx := context.Background()
	st := &r.stor.sharesInfo.Shares[0]
	st.Settings.Apps = append(st.Settings.Apps, shares.AppGrant{App: "plex", UID: 30002, Level: shares.LevelRead})
	st.Settings.Access = []shares.Rule{{Kind: shares.KindGroup, Name: `HOME\Family`, Level: shares.LevelRead}}
	st.Tasks = []string{`backup task "Nightly"`}
	r.stor.sharesInfo.Joined, r.stor.sharesInfo.Realm = true, "HOME.LAN"
	r.priv.shareList = []shares.Share{{ID: "films", Name: "media", Pool: "tank"}}
	r.priv.freeBytes = 1 << 20
	if err := r.w.Propose("c2", cluster.CmdWorkloadAdd, state.WorkloadAdd{SpecHash: "sha256:" + strings.Repeat("b", 64), Workload: cluster.WorkloadRef{Kind: cluster.KindApp, ID: "photos"},
		Name: "Photos", Owner: "c2", Requested: cluster.RequestStopped, Storage: cluster.WorkloadStorage{Pool: "nas", Mode: cluster.StorageNFS}}); err != nil {
		t.Fatal(err)
	}
	_, err := r.c.StartToLocal(ctx, ToLocalParams{Workload: appJelly}, "Jellyfin", nil)
	var ref *Refused
	if !errors.As(err, &ref) {
		t.Fatalf("not refused: %v", err)
	}
	all := strings.Join(ref.Problems, "\n")
	for _, want := range []string{"can't tell which shared folders the cluster app Photos uses", "also given to plex", `backup task "Nightly"`,
		"called media already", "isn't a member of that domain", "the shared folders need"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	if !strings.Contains(err.Error(), "can't be made local again") {
		t.Fatalf("message %q", err)
	}
	// Photos answers that it uses media too.
	r.c.Peers = &appPeers{shares: map[string][]apps.HAShare{"photos": {{ID: "media"}}}}
	rd, err := r.c.LocalCheck(ctx, appJelly, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rd.Problems, "\n"), "also used by the cluster app Photos") || len(rd.Shares) != 1 || rd.Shares[0].Name != "Media" {
		t.Fatalf("readiness %+v", rd)
	}
	if slices.ContainsFunc(r.logged(), func(e string) bool { return strings.Contains(e, "hold") || strings.Contains(e, "snapshot") }) {
		t.Fatalf("a refused conversion changed something: %v", r.logged())
	}
}

// A "make local" that fails before the cluster forgot the app puts its
// shared folders back as they were (decision 534): the storage server
// lets go of them and they are used in the cluster again, then the app is
// requested as it was; Abandon then drops what arrived here and the
// conversion's snapshots there.
func TestToLocalSharesGiveUpAndAbandon(t *testing.T) {
	r := localShareRig(t)
	r.priv.shareAdoptFail = true
	ctx := context.Background()
	j, err := r.c.StartToLocal(ctx, ToLocalParams{Workload: appJelly}, "Jellyfin", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.wait(j); got.State != jobs.Failed || !strings.Contains(got.Error, "setting up Media on this server") {
		t.Fatalf("make local: %s %s", got.State, got.Error)
	}
	inOrder(t, r.logged(), "storage hold share media", "storage release share media", "share in cluster media")
	snap := r.w.Snapshot()
	if snap.ClusterShares["media"] == nil || snap.Placements[appJelly] == nil || snap.Placements[appJelly].Requested != cluster.RequestRunning {
		t.Fatal("not back as it was")
	}
	recs, _ := r.c.List(ctx, 10)
	rec := recs[0]
	if s := rec.Options.Shares[0]; s.StorageHeld || s.TookOut || s.Adopted {
		t.Fatalf("the record %+v", s)
	}
	j, err = r.c.StartAbandon(ctx, AbandonParams{Conv: rec.ID}, "Jellyfin", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.wait(j); got.State != jobs.Succeeded {
		t.Fatalf("abandon: %s", got.Error)
	}
	ev := r.logged()
	for _, want := range []string{"abort share media", "storage drop snapshot " + snapName(shareConv(rec.ID, 0), "final", 1)} {
		if !slices.Contains(ev, want) {
			t.Fatalf("%q missing: %v", want, ev)
		}
	}
}

// Two servers making the same app local at once (review M1, decision
// 538): the second is refused while the first's conversion is open; and
// when two did collide, whichever gives up last puts a folder nobody holds
// back in the cluster, whoever took it out, so its app never runs without
// it, while one the other still holds is left to it.
func TestConcurrentMakeLocal(t *testing.T) {
	r := localShareRig(t)
	ctx := context.Background()
	r.c.Peers.(*appPeers).open["c2"] = true
	if _, err := r.c.StartToLocal(ctx, ToLocalParams{Workload: appJelly}, "Jellyfin", nil); err == nil || !strings.Contains(err.Error(), "c2 has an unfinished conversion") {
		t.Fatalf("started while c2 converts it: %v", err)
	}
	// A (another server) took media out and holds it; B's record says it
	// asked for a hold too but never took it out.
	if err := r.stor.SetShareCluster(ctx, storagesvc.ShareRequest{Pool: "nas", ID: "media", In: false}); err != nil {
		t.Fatal(err)
	}
	if err := r.stor.HAShareHold(ctx, storagesvc.HARequest{Workload: cluster.WorkloadRef{Kind: "share", ID: "media"}, Conv: "aconv00001s0"}); err != nil {
		t.Fatal(err)
	}
	b := &Record{ID: "bconv00001", Direction: DirLocal, Kind: cluster.KindApp, Workload: "jellyfin", Name: "Jellyfin", LocalPool: "tank",
		Options: Options{Attempt: 1, Shares: []ShareMove{{ID: "media", Name: "Media", Pool: "tank", SourcePool: "nas", Conv: "bconv00001s0", StorageHeld: true}}}}
	if err := r.c.giveUpShares(b, cluster.Actor{}); err != nil {
		t.Fatal(err)
	}
	if r.w.Snapshot().ClusterShares["media"] != nil || r.stor.holders["media"] != "aconv00001s0" {
		t.Fatal("B touched a folder A holds")
	}
	// A gives up having lost track of taking it out: it goes back in anyway.
	a := &Record{ID: "aconv00001", Direction: DirLocal, Kind: cluster.KindApp, Workload: "jellyfin", Name: "Jellyfin", LocalPool: "tank",
		Options: Options{Attempt: 1, Shares: []ShareMove{{ID: "media", Name: "Media", Pool: "tank", SourcePool: "nas", Conv: "aconv00001s0", StorageHeld: true}}}}
	if err := r.c.giveUpShares(a, cluster.Actor{}); err != nil {
		t.Fatal(err)
	}
	if r.w.Snapshot().ClusterShares["media"] == nil {
		t.Fatal("a folder nobody holds was left out of the cluster")
	}

	// Started at once: the loser passes the first look, and its job finds
	// c2's conversion open while c2 (the winner) has just stopped the app.
	// It gives nothing back (no sweep, no request: the app stays stopped,
	// the folder as the winner has it), is closed, and the winner goes on.
	peers := r.c.Peers.(*appPeers)
	peers.openCalls, peers.openFrom = 0, 1
	peers.onOpen = func() {
		pl := r.w.Snapshot().Placements[appJelly]
		if pl.Requested != cluster.RequestStopped {
			_ = r.w.Propose("c2", cluster.CmdRequested, state.RequestedSet{Workload: appJelly, Generation: pl.Generation, Requested: cluster.RequestStopped})
		}
	}
	r.mu.Lock()
	r.events = nil
	r.mu.Unlock()
	j, err := r.c.StartToLocal(ctx, ToLocalParams{Workload: appJelly}, "Jellyfin", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.wait(j); got.State != jobs.Failed || !strings.Contains(got.Error, "c2 has an unfinished conversion") {
		t.Fatalf("the loser: %s %s", got.State, got.Error)
	}
	for _, e := range r.logged() {
		if strings.Contains(e, "cluster media") || strings.Contains(e, "hold share") || strings.Contains(e, "release share") || strings.Contains(e, "snapshot") {
			t.Fatalf("the loser changed something: %v", r.logged())
		}
	}
	if pl := r.w.Snapshot().Placements[appJelly]; pl == nil || pl.Requested != cluster.RequestStopped || r.w.Snapshot().ClusterShares["media"] == nil {
		t.Fatal("the loser undid the winner's steps")
	}
	recs, _ := r.c.List(ctx, 10)
	if recs[0].State != StateAbandoned {
		t.Fatalf("the loser's record stays open: %+v", recs[0])
	}
	// The winner (here, now that c2 has nothing open) completes.
	peers.open["c2"], peers.onOpen = false, nil
	j, err = r.c.StartToLocal(ctx, ToLocalParams{Workload: appJelly}, "Jellyfin", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.wait(j); got.State != jobs.Succeeded {
		t.Fatalf("the winner: %s", got.Error)
	}
}

type alerts struct {
	mu sync.Mutex
	l  []notify.Event
}

func (a *alerts) Notify(_ context.Context, e notify.Event) {
	a.mu.Lock()
	a.l = append(a.l, e)
	a.mu.Unlock()
}

// A hold is let go of when the app left the cluster some other way (this
// conversion never removed it), and refused only when this conversion
// removed it; a refused release alerts with the manual step (decision 539).
func TestGiveUpReleaseAfterTheAppLeft(t *testing.T) {
	r := localShareRig(t)
	ctx := context.Background()
	al := &alerts{}
	r.c.Notify = al
	if err := r.stor.SetShareCluster(ctx, storagesvc.ShareRequest{Pool: "nas", ID: "media", In: false}); err != nil {
		t.Fatal(err)
	}
	if err := r.stor.HAShareHold(ctx, storagesvc.HARequest{Workload: cluster.WorkloadRef{Kind: "share", ID: "media"}, Conv: "gone000001s0"}); err != nil {
		t.Fatal(err)
	}
	pl := r.w.Snapshot().Placements[appJelly]
	if err := r.w.Propose("c1", cluster.CmdRequested, state.RequestedSet{Workload: appJelly, Generation: pl.Generation, Requested: cluster.RequestStopped}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2000 && r.w.Snapshot().Placements[appJelly].State != cluster.PlacementStopped; i++ {
		time.Sleep(time.Millisecond)
	}
	pl = r.w.Snapshot().Placements[appJelly]
	if err := r.w.Propose("c1", cluster.CmdWorkloadRemove, state.WorkloadRemove{Workload: appJelly, Generation: pl.Generation}); err != nil {
		t.Fatal(err)
	}
	rec := &Record{ID: "gone000001", Direction: DirLocal, Kind: cluster.KindApp, Workload: "jellyfin", Name: "Jellyfin", LocalPool: "tank",
		Options: Options{Attempt: 1, Removed: true, Shares: []ShareMove{{ID: "media", Name: "Media", Pool: "tank", SourcePool: "nas", Conv: "gone000001s0", StorageHeld: true}}}}
	if err := r.c.giveUpShares(rec, cluster.Actor{}); err == nil {
		t.Fatal("let go of after this conversion removed the app")
	}
	al.mu.Lock()
	n := len(al.l)
	body := ""
	if n > 0 {
		body = al.l[n-1].Body
	}
	al.mu.Unlock()
	if !strings.Contains(body, "zfs inherit org.hardyos:ha-hold") {
		t.Fatalf("the alert doesn't name the manual step: %q", body)
	}
	rec.Options.Removed = false
	if err := r.c.giveUpShares(rec, cluster.Actor{}); err != nil {
		t.Fatalf("not let go of though this conversion never removed the app: %v", err)
	}
	if r.w.Snapshot().ClusterShares["media"] == nil {
		t.Fatal("not back in the cluster")
	}
}

// A crash after the folder was held again (decision 539): the resume
// copies and parks with the new final snapshot, never the old one.
func TestResumeAfterCrashPastTheRehold(t *testing.T) {
	r := localShareRig(t)
	ctx := context.Background()
	if err := r.stor.SetShareCluster(ctx, storagesvc.ShareRequest{Pool: "nas", ID: "media", In: false}); err != nil {
		t.Fatal(err)
	}
	rec := &Record{ID: "crash00001", Direction: DirLocal, Kind: cluster.KindApp, Workload: "jellyfin", Name: "Jellyfin", LocalPool: "tank", Phase: PhaseLPark,
		Options: Options{Attempt: 1, Removed: true, Shares: []ShareMove{{ID: "media", Name: "Media", Pool: "tank", SourcePool: "nas", Conv: "crash00001s0",
			Path: cluster.RemoteMountRoot + "/nas/shares/media", StorageHeld: true, Adopted: true}}}}
	r.stor.snapFail = 1 // "hardyd stops" right after the hold
	if err := r.c.parkSharesOnStorage(ctx, rec, cluster.Actor{}); err == nil {
		t.Fatal("the crash didn't stop it")
	}
	if s := rec.Options.Shares[0]; s.Redo != 1 || !s.StorageHeld || s.Adopted {
		t.Fatalf("after the crash %+v", s)
	}
	if err := r.c.parkSharesOnStorage(ctx, rec, cluster.Actor{}); err != nil {
		t.Fatal(err)
	}
	final := snapName("crash00001s0", "final", 1001)
	if p := r.stor.shareParks[0]; p.Since != final {
		t.Fatalf("parked since %q", p.Since)
	}
	if got := r.priv.incoming["share:media/"]; len(got) == 0 || got[len(got)-1] != final {
		t.Fatalf("copied %v", got)
	}
}

// Resume after the cluster forgot the app, when the storage server's hold
// was ended by hand meanwhile (decision 539): this server's held copy goes
// aside, the folder is held again, a new final snapshot copied and adopted
// held, and only then parked (with that snapshot).
func TestResumeRetakesALostHold(t *testing.T) {
	r := localShareRig(t)
	ctx := context.Background()
	if err := r.stor.SetShareCluster(ctx, storagesvc.ShareRequest{Pool: "nas", ID: "media", In: false}); err != nil {
		t.Fatal(err)
	}
	rec := &Record{ID: "lost000001", Direction: DirLocal, Kind: cluster.KindApp, Workload: "jellyfin", Name: "Jellyfin", LocalPool: "tank", Phase: PhaseLPark,
		Options: Options{Attempt: 1, Removed: true, Shares: []ShareMove{{ID: "media", Name: "Media", Pool: "tank", SourcePool: "nas", Conv: "lost000001s0",
			Path: cluster.RemoteMountRoot + "/nas/shares/media", StorageHeld: true, Adopted: true}}}}
	if err := r.c.parkSharesOnStorage(ctx, rec, cluster.Actor{}); err != nil {
		t.Fatal(err)
	}
	final := snapName("lost000001s0", "final", 1001)
	inOrder(t, r.logged(), "aside share media", "storage hold share media", "storage share snapshot "+final, "adopt share media", "park storage share media")
	if p := r.stor.shareParks[0]; p.Since != final {
		t.Fatalf("parked since %q", p.Since)
	}
	if s := rec.Options.Shares[0]; s.Redo != 1 || !s.Adopted || s.ClusterName == "" {
		t.Fatalf("the record %+v", s)
	}
}

// Giving up: this server's adopted (held) copy goes aside before the
// storage server lets go of its own, which then goes back in the cluster
// (never two copies anyone can write); a hold that can't be let go of
// keeps the folder out of the cluster and the app stopped.
func TestGiveUpSharesOrder(t *testing.T) {
	r := localShareRig(t)
	ctx := context.Background()
	if err := r.stor.SetShareCluster(ctx, storagesvc.ShareRequest{Pool: "nas", ID: "media", In: false}); err != nil {
		t.Fatal(err)
	}
	if err := r.stor.HAShareHold(ctx, storagesvc.HARequest{Workload: cluster.WorkloadRef{Kind: "share", ID: "media"}, Conv: "local0001s0"}); err != nil {
		t.Fatal(err)
	}
	rec := &Record{ID: "local0001", Direction: DirLocal, Kind: cluster.KindApp, Workload: "jellyfin", Name: "Jellyfin", LocalPool: "tank",
		Options: Options{Attempt: 1, Shares: []ShareMove{{ID: "media", Name: "Media", Pool: "tank", SourcePool: "nas", Conv: "local0001s0",
			Adopted: true, StorageHeld: true, TookOut: true}}}}
	if err := r.c.giveUpShares(rec, cluster.Actor{}); err != nil {
		t.Fatal(err)
	}
	inOrder(t, r.logged(), "aside share media", "storage release share media", "share in cluster media")
	a := r.priv.parkCalls[len(r.priv.parkCalls)-1]
	if a.Conv != "local0001s0" || a.KeepUntil == 0 {
		t.Fatalf("this server's copy put aside with %+v", a)
	}
	// Released only once every storage copy is parked.
	rec.Options.Shares[0] = ShareMove{ID: "media", Name: "Media", Pool: "tank", SourcePool: "nas", Conv: "local0001s0", Adopted: true}
	if err := r.c.releaseSharesHere(ctx, rec); err == nil || rec.Options.Shares[0].Released {
		t.Fatalf("let go of here before the storage server's copy was parked: %v", err)
	}
}
