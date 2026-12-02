package storagesvc

import (
	"net/http"
	"slices"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/cluster"
	"github.com/hardyos/hardyos/daemon/internal/cluster/hacopy"
	"github.com/hardyos/hardyos/daemon/internal/shares"
)

// The storage server's side of a shared folder that moves with an app
// (decisions 500-502): letting go of one adopted held needs an
// administrator's signed request and names a shared folder; one is
// adopted only with its settings; one still used in the cluster is never
// put aside; and none is put back from another server.
func TestHAShareRules(t *testing.T) {
	s, ids := storageWithKeys(t)
	m := &fakeMembership{self: "nas", s: s}
	pv := &fakePriv{}
	svc := &Service{M: m, Priv: pv, Audit: (&auditLog{}).record, Network: netStatus("10.77.0.10", "enp2s0")}
	mux := newFakeMux()
	svc.RegisterPeer(mux)
	mux.caller = *s.Nodes["c1"]
	alice := cluster.Principal{Kind: "local", Name: "alice", Admin: true}
	c1 := &signer{id: ids["c1"], node: "c1"}
	media := cluster.WorkloadRef{Kind: hacopy.KindShare, ID: "media"}

	rel := HARequest{Workload: media, Conv: "abcdefgh12s0"}
	if w := post(t, mux, "storage/ha/share/release", rel, nil, cluster.Principal{}); w.Code != http.StatusForbidden {
		t.Fatalf("released without an administrator: %d %s", w.Code, w.Body)
	}
	if w := post(t, mux, "storage/ha/share/release", HARequest{Workload: web, Conv: "abcdefgh12"}, c1, alice); w.Code != http.StatusForbidden {
		t.Fatalf("a VM let go of as a shared folder: %d", w.Code)
	}
	if slices.Contains(pv.ops(), "shares.ha.hold") {
		t.Fatal("a refused request reached root")
	}
	if w := post(t, mux, "storage/ha/share/release", rel, c1, alice); w.Code != http.StatusOK {
		t.Fatalf("release: %d %s", w.Code, w.Body)
	}
	var got shares.HAHoldArgs
	for _, c := range pv.calls {
		if c.op == "shares.ha.hold" {
			got = c.args.(shares.HAHoldArgs)
		}
	}
	if got.ID != "media" || got.Conv != "abcdefgh12s0" || !got.Release || !got.Adopted {
		t.Fatalf("root was asked %+v", got)
	}
	if w := post(t, mux, "storage/ha/adopt", HARequest{Workload: media, Pool: "tank", Conv: "abcdefgh12s0"}, c1, alice); w.Code != http.StatusForbidden {
		t.Fatalf("adopted without its settings: %d %s", w.Code, w.Body)
	}
	s.ClusterShares = map[string]*cluster.ClusterShare{"media": {ID: "media", Pool: "tank", Dataset: "tank/shares/media"}}
	if w := post(t, mux, "storage/ha/park", HARequest{Workload: media, Pool: "tank", Confirm: "media", Conv: "abcdefgh12s0x1", Expect: "abcdefgh12s0"}, c1, alice); w.Code != http.StatusForbidden {
		t.Fatalf("parked while used in the cluster: %d %s", w.Code, w.Body)
	}
	if w := post(t, mux, "storage/ha/unpark", HARequest{Workload: media, Pool: "tank", Name: "share-media-1"}, c1, alice); w.Code != http.StatusForbidden {
		t.Fatalf("put back from another server: %d %s", w.Code, w.Body)
	}
}

// "Make local again" of an app with shared folders (decisions 530-533):
// the storage server holds one of its shared folders only for an
// administrator's signed request, only a shared folder, and only once it
// is out of the cluster; its conversion's snapshots are only a shared
// folder's; it sends a shared folder without a placement; and a park
// carries RefuseChanged to root.
func TestHAShareMakeLocalRules(t *testing.T) {
	s, ids := storageWithKeys(t)
	m := &fakeMembership{self: "nas", s: s}
	pv := &fakePriv{}
	svc := &Service{M: m, Priv: pv, Audit: (&auditLog{}).record, Network: netStatus("10.77.0.10", "enp2s0")}
	mux := newFakeMux()
	svc.RegisterPeer(mux)
	mux.caller = *s.Nodes["c1"]
	alice := cluster.Principal{Kind: "local", Name: "alice", Admin: true}
	c1 := &signer{id: ids["c1"], node: "c1"}
	media := cluster.WorkloadRef{Kind: hacopy.KindShare, ID: "media"}
	hold := HARequest{Workload: media, Pool: "tank", Conv: "abcdefgh12s0"}
	if w := post(t, mux, "storage/ha/share/hold", hold, nil, cluster.Principal{}); w.Code != http.StatusForbidden {
		t.Fatalf("held without an administrator: %d %s", w.Code, w.Body)
	}
	if w := post(t, mux, "storage/ha/share/hold", HARequest{Workload: web, Conv: "abcdefgh12s0"}, c1, alice); w.Code != http.StatusForbidden {
		t.Fatalf("a VM held as a shared folder: %d", w.Code)
	}
	s.ClusterShares = map[string]*cluster.ClusterShare{"media": {ID: "media", Pool: "tank", Dataset: "tank/shares/media"}}
	if w := post(t, mux, "storage/ha/share/hold", hold, c1, alice); w.Code != http.StatusForbidden {
		t.Fatalf("held while used in the cluster: %d %s", w.Code, w.Body)
	}
	if slices.Contains(pv.ops(), "shares.ha.hold") {
		t.Fatal("a refused hold reached root")
	}
	s.ClusterShares = nil
	if w := post(t, mux, "storage/ha/share/hold", hold, c1, alice); w.Code != http.StatusOK {
		t.Fatalf("hold: %d %s", w.Code, w.Body)
	}
	unhold := hold
	unhold.Release, unhold.App = true, "jellyfin"
	// Not let go of once the asking conversion removed the app from the
	// cluster (decision 539); one whose app left some other way may.
	removed := unhold
	removed.Removed = true
	if w := post(t, mux, "storage/ha/share/hold", removed, c1, alice); w.Code != http.StatusForbidden {
		t.Fatalf("released after the conversion removed its app: %d %s", w.Code, w.Body)
	}
	if w := post(t, mux, "storage/ha/share/hold", unhold, c1, alice); w.Code != http.StatusOK {
		t.Fatalf("release for an app that left the cluster some other way: %d %s", w.Code, w.Body)
	}
	jelly := cluster.WorkloadRef{Kind: cluster.KindApp, ID: "jellyfin"}
	if s.Placements == nil {
		s.Placements = map[cluster.WorkloadRef]*cluster.Placement{}
	}
	s.Placements[jelly] = &cluster.Placement{Workload: jelly, Name: "Jellyfin"}
	if w := post(t, mux, "storage/ha/share/hold", removed, c1, alice); w.Code != http.StatusOK {
		t.Fatalf("release: %d %s", w.Code, w.Body)
	}
	var holds []shares.HAHoldArgs
	for _, c := range pv.calls {
		if c.op == "shares.ha.hold" {
			holds = append(holds, c.args.(shares.HAHoldArgs))
		}
	}
	if len(holds) != 3 || holds[0].Release || holds[0].Adopted || !holds[1].Release || holds[1].Adopted || holds[1].Conv != "abcdefgh12s0" {
		t.Fatalf("root was asked %+v", holds)
	}
	if w := post(t, mux, "storage/ha/share/snapshot", HARequest{Workload: web, Pool: "tank", Name: "hardyos-ha-x-final1"}, c1, alice); w.Code != http.StatusForbidden {
		t.Fatalf("a VM's snapshot taken as a shared folder's: %d", w.Code)
	}
	if w := post(t, mux, "storage/ha/share/snapshot", HARequest{Workload: media, Pool: "tank", Name: "hardyos-ha-abcdefgh12s0-final1"}, c1, alice); w.Code != http.StatusOK {
		t.Fatalf("snapshot: %d %s", w.Code, w.Body)
	}
	var snap hacopy.SnapArgs
	for _, c := range pv.calls {
		if c.op == hacopy.OpSnapshot {
			snap = c.args.(hacopy.SnapArgs)
		}
	}
	if snap.Kind != hacopy.KindShare || snap.Side != hacopy.SideCluster || snap.Pool != "tank" || snap.ID != "media" {
		t.Fatalf("root snapshotted %+v", snap)
	}
	// A shared folder that isn't used in the cluster is sent only to the
	// conversion holding it (root checks the hold, L4).
	sendReq := HAStreamRequest{Workload: media, Pool: "tank", To: "hardyos-ha-abcdefgh12s0-final1"}
	if w := post(t, mux, "storage/ha/send", sendReq, c1, alice); w.Code != http.StatusForbidden {
		t.Fatalf("sent a folder nobody holds: %d %s", w.Code, w.Body)
	}
	if w := post(t, mux, "storage/ha/park", HARequest{Workload: media, Pool: "tank", Confirm: "media", Conv: "abcdefgh12s0", Since: "hardyos-ha-abcdefgh12s0-final1", RefuseChanged: true}, c1, alice); w.Code != http.StatusOK {
		t.Fatalf("park: %d %s", w.Code, w.Body)
	}
	var park hacopy.ParkArgs
	for _, c := range pv.calls {
		if c.op == hacopy.OpPark {
			park = c.args.(hacopy.ParkArgs)
		}
	}
	if !park.RefuseChanged || park.Conv != "abcdefgh12s0" || park.Expect != "" {
		t.Fatalf("root parked with %+v", park)
	}
}
