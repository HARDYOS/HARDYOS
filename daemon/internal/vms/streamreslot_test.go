package vms

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/ports"
)

// Two published VMs with one port set running on one server (an HA VM
// that came here after a failover): root reports the clash with the VM
// that was here first in front, moves only a VM that still clashes, set
// up for every port set, to the lowest set no other published VM has,
// and then forwards both (decision 535).
func TestStreamingClashReslot(t *testing.T) {
	e := streamEnv(t)
	e.seedStreaming(t)
	ctx := context.Background()
	if _, err := e.m.Create(ctx, CreateArgs{Spec: gamingStreamSpec(t), Password: "Windows pass 1", StreamingPassword: streamPW}); err != nil {
		t.Fatal(err)
	}
	other := gamingStreamSpec(t)
	other.ID, other.Name, other.NICs[0].MAC = "game2", "Game 2", ""
	if _, err := e.m.Create(ctx, CreateArgs{Spec: other, Password: "Windows pass 1", StreamingPassword: streamPW}); err != nil {
		t.Fatal(err)
	}
	g1, _ := e.m.Get(ctx, "game")
	fdbFor(e, g1.UUID, "52:54:00:12:34:56")
	nb := streamNetBird()
	e.m.NetBird = func(context.Context) NetBirdInfo { return nb }
	e.m.streamDial = func(context.Context, string) error { return nil }
	for _, id := range []string{"game", "game2"} {
		if _, err := e.m.SetStreamingRemote(ctx, StreamingPublishArgs{ID: id, Enabled: true, Peers: []string{"100.92.0.5"}}); err != nil {
			t.Fatal(err)
		}
	}
	BootKeyPresses = 0
	if _, err := e.m.Start(ctx, "game"); err != nil {
		t.Fatal(err)
	}
	_ = e.m.syncStreaming(ctx) // game is seen here first
	time.Sleep(5 * time.Millisecond)
	if _, err := e.m.Start(ctx, "game2"); err != nil {
		t.Fatal(err)
	}
	if l, err := e.m.StreamingClashes(ctx); err != nil || len(l) != 0 {
		t.Fatalf("clashes before the failover: %+v %v", l, err)
	}
	// game2 arrives with the same set as game (as it had on its server).
	st, _ := e.m.find(ctx, "game2")
	st.spec.Streaming.Slot = 0
	if err := e.m.saveSpec(st); err != nil {
		t.Fatal(err)
	}
	l, err := e.m.StreamingClashes(ctx)
	if err != nil || len(l) != 1 || l[0].Slot != 0 || len(l[0].VMs) != 2 || l[0].VMs[0].ID != "game" || l[0].VMs[1].ID != "game2" {
		t.Fatalf("clashes %+v %v", l, err)
	}
	// hardyd-priv restarts (the VMs keep running): who was here first is
	// read back, not taken anew (review L3).
	e.m.streamSeenMu.Lock()
	e.m.streamSeen = nil
	e.m.streamSeenMu.Unlock()
	if l2, _ := e.m.StreamingClashes(ctx); len(l2) != 1 || l2[0].VMs[0].ID != "game" || !l2[0].VMs[0].Since.Equal(l[0].VMs[0].Since) {
		t.Fatalf("after a restart %+v", l2)
	}
	if l[0].VMs[0].Address != "192.168.1.77" || l[0].VMs[1].Address != "" || l[0].VMs[1].Problem == "" || !l[0].VMs[1].AllSlots {
		t.Fatalf("what decides the move %+v", l[0].VMs)
	}
	// Only from the set it has, only while it clashes, only one set up for
	// every set.
	if _, err := e.m.ReslotStreaming(ctx, StreamingReslotArgs{ID: "game2", From: 3}); err == nil {
		t.Fatal("moved from a set it doesn't have")
	}
	st, _ = e.m.find(ctx, "game2")
	st.spec.Streaming.AllSlots = false
	_ = e.m.saveSpec(st)
	if _, err := e.m.ReslotStreaming(ctx, StreamingReslotArgs{ID: "game2", From: 0}); err == nil || !strings.Contains(err.Error(), "standard ones") {
		t.Fatalf("moved a VM set up before port sets: %v", err)
	}
	st.spec.Streaming.AllSlots = true
	_ = e.m.saveSpec(st)
	res, err := e.m.ReslotStreaming(ctx, StreamingReslotArgs{ID: "game2", From: 0})
	if err != nil || res.Slot != 1 || res.Base != ports.StreamingSlot(1).Base || res.HashBefore != "" {
		t.Fatalf("reslot %+v %v", res, err)
	}
	if v, _ := e.m.Get(ctx, "game2"); v.Streaming.Slot != 1 {
		t.Fatalf("saved slot %d", v.Streaming.Slot)
	}
	if v, _ := e.m.Get(ctx, "game"); v.Streaming.Slot != 0 {
		t.Fatalf("the VM there first moved: %d", v.Streaming.Slot)
	}
	if l, _ := e.m.StreamingClashes(ctx); len(l) != 0 {
		t.Fatalf("still clashes %+v", l)
	}
	if _, err := e.m.ReslotStreaming(ctx, StreamingReslotArgs{ID: "game2", From: 1}); err == nil || !strings.Contains(err.Error(), "no longer shares") {
		t.Fatalf("moved without a clash: %v", err)
	}
	// game, the one there first, is forwarded again.
	_ = e.m.syncStreaming(ctx)
	if info, _ := e.m.StreamingInfo(ctx, "game"); !info.Forwarding {
		t.Fatalf("game isn't forwarded after the move: %+v", info)
	}
}
