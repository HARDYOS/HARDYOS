package api

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/ports"
	"github.com/hardyos/hardyos/daemon/internal/priv"
	"github.com/hardyos/hardyos/daemon/internal/vms"
)

// Which VM of a clash moves (decision 535): one that came later first, the
// one there first only when no later one can; never one that can't be
// reached or was set up before port sets; none: why.
func TestChooseReslot(t *testing.T) {
	first := vms.StreamingClashVM{ID: "a", Name: "A", AllSlots: true, Address: "192.168.1.7"}
	later := vms.StreamingClashVM{ID: "b", Name: "B", AllSlots: true, Address: "192.168.1.8"}
	if v, _ := chooseReslot(vms.StreamingClash{VMs: []vms.StreamingClashVM{first, later}}); v == nil || v.ID != "b" {
		t.Fatalf("moved %+v", v)
	}
	off := later
	off.Address, off.Problem = "", "the VM is off"
	if v, _ := chooseReslot(vms.StreamingClash{VMs: []vms.StreamingClashVM{first, off}}); v == nil || v.ID != "a" {
		t.Fatalf("moved %+v", v)
	}
	old := first
	old.AllSlots = false
	v, why := chooseReslot(vms.StreamingClash{VMs: []vms.StreamingClashVM{old, off}})
	if v != nil || !strings.Contains(why, "B can't be reached (the VM is off)") || !strings.Contains(why, "A's game streaming was set up before") {
		t.Fatalf("moved %+v (%s)", v, why)
	}
}

// A clash heals itself: hardyd asks root for clashes, root moves the VM
// that came later to a free port set, hardyd moves Sunshine in the VM there
// through its pinned API and checks it answers; a clash nobody can be
// moved out of starts no job.
func TestStreamingHeal(t *testing.T) {
	env, stub, sun, srv := newStreamEnv(t)
	admin := env.client(t)
	admin.do("POST", "/api/v1/setup/admin", map[string]string{"username": "cade", "password": "supersecret1"}, nil)
	var acc jobAccepted
	if code := admin.do("POST", "/api/v1/vms", gamingRequest(), &acc); code != 202 {
		t.Fatalf("create = %d", code)
	}
	if j := waitJobDone(t, admin, acc.Job.ID); j["state"] != "succeeded" {
		t.Fatalf("create job: %v", j)
	}
	var ca vms.CreateArgs
	_ = json.Unmarshal([]byte(strings.TrimPrefix(stub.called(priv.OpVMsCreate)[0], priv.OpVMsCreate+" ")), &ca)
	sun.mu.Lock()
	sun.pass = ca.StreamingPassword
	sun.mu.Unlock()
	stub.mu.Lock()
	stub.vms["game"].Streaming = &vms.Streaming{Sunshine: true, User: vms.SunshineUser, CertSHA256: strings.Repeat("a", 64), Remote: true, Peers: []string{"100.92.0.5"}, AllSlots: true}
	stub.vms["game"].State = "running"
	// Nobody can move: no job.
	stub.clashes = []vms.StreamingClash{{Slot: 0, VMs: []vms.StreamingClashVM{
		{ID: "other", Name: "Other", AllSlots: false, Address: "192.168.1.7"},
		{ID: "game", Name: "Game", AllSlots: true, Problem: "the VM is off"}}}}
	stub.mu.Unlock()
	ctx := context.Background()
	srv.healStreaming(ctx)
	srv.healStreaming(ctx)
	if len(stub.called(priv.OpVMsStreamingReslot)) != 0 {
		t.Fatal("a VM that can't be reached was moved")
	}
	// game came later and answers: it moves.
	stub.mu.Lock()
	stub.clashes[0].VMs[1].Problem, stub.clashes[0].VMs[1].Address = "", "127.0.0.1"
	stub.mu.Unlock()
	srv.healStreaming(ctx)
	var id string
	for i := 0; i < 200 && id == ""; i++ {
		_ = env.db.QueryRow(`SELECT id FROM jobs WHERE kind = ?`, JobKindVMStreamReslot).Scan(&id)
		time.Sleep(10 * time.Millisecond)
	}
	if id == "" {
		t.Fatal("no re-slot job")
	}
	if j := waitJobDone(t, admin, id); j["state"] != "succeeded" {
		t.Fatalf("re-slot job: %v", j)
	}
	calls := stub.called(priv.OpVMsStreamingReslot)
	if len(calls) != 1 || !strings.Contains(calls[0], `"id":"game"`) || !strings.Contains(calls[0], `"from":0`) {
		t.Fatalf("root was asked %v", calls)
	}
	sun.mu.Lock()
	port, configs := sun.port, sun.configs
	sun.mu.Unlock()
	if port != strconv.Itoa(ports.StreamingSlot(1).Base) || configs != 1 {
		t.Fatalf("Sunshine's port setting %q (%d writes)", port, configs)
	}
	var detail string
	_ = env.db.QueryRow(`SELECT detail FROM audit_log WHERE action = 'vms.streaming.reslot'`).Scan(&detail)
	if !strings.Contains(detail, "to 1") {
		t.Fatalf("audit %q", detail)
	}
}
