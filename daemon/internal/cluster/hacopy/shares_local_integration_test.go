package hacopy

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/shares"
	"github.com/hardyos/hardyos/daemon/internal/sysexec"
)

// TestHAShareLocalIntegration brings a shared folder back from the storage
// pool with its app ("Make local again", decisions 530-534) against the
// real kernel: a copy while people still write it (the pre snapshot), the
// storage server's folder held as shares.HAHold holds it, the final
// increment, adopted on this server held (read-only, unmounted, its
// conversion's mark) with its settings and the files' ACLs; the storage
// server's copy parked only while that conversion holds it, never while
// exported, never when written after its final snapshot; then this
// server's copy let go of (the released mark) with every write that came
// before the hold.
//
// Needs root and ZFS (acl's getfacl/setfacl): CI's Cluster (namespaces)
// job, HARDYOS_CLUSTER_INTEGRATION=1.
func TestHAShareLocalIntegration(t *testing.T) {
	if os.Getenv("HARDYOS_CLUSTER_INTEGRATION") != "1" {
		t.Skip("set HARDYOS_CLUSTER_INTEGRATION=1 to run against real ZFS (needs root)")
	}
	if os.Geteuid() != 0 {
		t.Fatal("must run as root")
	}
	for _, tool := range []string{"zpool", "zfs", "setfacl", "getfacl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s isn't installed", tool)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	sh := func(name string, args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		return string(out), err
	}
	must := func(name string, args ...string) string {
		t.Helper()
		out, err := sh(name, args...)
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return out
	}
	dir := t.TempDir()
	mkPool := func(name string) {
		vdev := filepath.Join(dir, name+".vdev")
		f, _ := os.Create(vdev)
		_ = f.Truncate(512 << 20)
		f.Close()
		_, _ = sh("zpool", "destroy", "-f", name)
		must("zpool", "create", "-o", "ashift=12", "-m", "/mnt/"+name, "-O", "xattr=sa", name, vdev)
		t.Cleanup(func() { _, _ = exec.Command("zpool", "destroy", "-f", name).CombinedOutput() })
	}
	const localPool, storePool = "hclslocal", "hclsstore"
	mkPool(localPool)
	mkPool(storePool)

	// The storage server's shared folder as an earlier "Make highly
	// available" left it (adopted there, let go of, used in the cluster).
	ds := storePool + "/shares/media"
	must("zfs", "create", "-o", "org.hardyos:role=shares", storePool+"/shares")
	must("zfs", "create", "-o", "acltype=posixacl", "-o", "xattr=sa", "-o", "aclinherit=passthrough", "-o", "devices=off", "-o", "setuid=off",
		"-o", shares.PropShare+"=1", "-o", shares.PropName+"=Media", "-o", PropParkedConv+"=haconv0001s0", "-o", propHAReleased+"=haconv0001s0", ds)
	file := "/mnt/" + ds + "/movie.mkv"
	if err := os.WriteFile(file, []byte("a family movie"), 0o640); err != nil {
		t.Fatal(err)
	}
	must("setfacl", "-m", "u:30001:rw-,g:2000100:r--", file)

	run := sysexec.Exec{}
	busy := false
	storage := &Root{Runner: run, ShareChanged: func(context.Context) {}, ShareRelease: func(context.Context, string) func() { return nil },
		ShareBusy: func(context.Context, string, string) (bool, error) { return busy, nil }}
	compute := &Root{Runner: run, ShareTaken: func(context.Context, string, string) error { return nil }, ShareChanged: func(context.Context) {}}
	const conv = "localconv1s0"
	clRef := Ref{Kind: KindShare, ID: "media", Pool: storePool, Side: SideCluster}
	local := Ref{Kind: KindShare, ID: "media", Pool: localPool, Side: SideLocal}
	wait := func(r *Root, id string) StreamState {
		for i := 0; i < 600; i++ {
			st, err := r.Stream(id)
			if err != nil {
				t.Fatal(err)
			}
			if st.Done {
				return *st
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("a stream never finished")
		return StreamState{}
	}
	send := func(from, to string) {
		t.Helper()
		ss, rf, err := storage.Send(ctx, SendArgs{Ref: clRef, From: from, To: to})
		if err != nil {
			t.Fatal(err)
		}
		rs, wf, err := compute.Recv(ctx, RecvArgs{Ref: local, Conv: conv, Label: to})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(wf, rf)
		wf.Close()
		rf.Close()
		if st := wait(storage, ss.Stream); !st.OK {
			t.Fatalf("send: %s", st.Error)
		}
		if st := wait(compute, rs.Stream); !st.OK {
			t.Fatalf("receive: %s", st.Error)
		}
	}

	// A copy while people still use it.
	pre := SnapPrefix + conv + "-pre1"
	if err := storage.Snapshot(ctx, SnapArgs{Ref: clRef, Name: pre}); err != nil {
		t.Fatal(err)
	}
	send("", pre)
	if err := os.WriteFile("/mnt/"+ds+"/written-while-copying.txt", []byte("still in use"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Held as shares.HAHold holds it (out of file sharing, read-only,
	// unmounted, its conversion's mark), then its final increment.
	must("zfs", "set", "canmount=noauto", "readonly=on", propHAHold+"="+conv, ds)
	must("zfs", "unmount", ds)
	final := SnapPrefix + conv + "-final1"
	if err := storage.Snapshot(ctx, SnapArgs{Ref: clRef, Name: final}); err != nil {
		t.Fatal(err)
	}
	send(pre, final)

	// Adopted here held, with the storage server's settings.
	set := &shares.Settings{Name: "Media", Access: []shares.Rule{{Kind: shares.KindGroup, Name: `HOME\Family`, Level: shares.LevelRead}},
		Apps: []shares.AppGrant{{App: "jellyfin", UID: 30001, Level: shares.LevelWrite}}, Services: shares.DefaultServices()}
	res, err := compute.Adopt(ctx, AdoptArgs{Ref: local, Conv: conv, Share: set})
	if err != nil {
		t.Fatal(err)
	}
	lds := localPool + "/shares/media"
	got := strings.Fields(must("zfs", "get", "-H", "-o", "value", "readonly,canmount,mounted,"+propHAHold+","+shares.PropShare+","+shares.PropName, lds))
	if res.Dataset != lds || strings.Join(got, " ") != "on noauto no "+conv+" 1 Media" {
		t.Fatalf("adopted here %+v: %v", res, got)
	}
	if r := strings.TrimSpace(must("zfs", "get", "-H", "-o", "value", "org.hardyos:role", lds)); r == "cluster" {
		t.Fatal("adopted as cluster storage")
	}

	// The storage server's copy: never with another conversion's hold,
	// never while compute servers still have it exported, never when
	// written after its final snapshot.
	if _, err := storage.Park(ctx, ParkArgs{Ref: clRef, Confirm: "media", Conv: "otherconv1s0", Since: final, RefuseChanged: true}); err == nil {
		t.Fatal("parked under another conversion")
	}
	busy = true
	if _, err := storage.Park(ctx, ParkArgs{Ref: clRef, Confirm: "media", Conv: conv, Since: final, RefuseChanged: true}); !errors.Is(err, ErrBusy) {
		t.Fatalf("parked while exported: %v", err)
	}
	busy = false
	must("zfs", "set", "readonly=off", ds)
	must("zfs", "mount", ds)
	if err := os.WriteFile("/mnt/"+ds+"/late.txt", []byte("after the final snapshot"), 0o600); err != nil {
		t.Fatal(err)
	}
	must("zfs", "unmount", ds)
	must("zfs", "set", "readonly=on", ds)
	if _, err := storage.Park(ctx, ParkArgs{Ref: clRef, Confirm: "media", Conv: conv, Since: final, RefuseChanged: true}); !errors.Is(err, ErrChanged) {
		t.Fatalf("parked a copy written after its final snapshot: %v", err)
	}
	must("zfs", "rollback", ds+"@"+final)
	pr, err := storage.Park(ctx, ParkArgs{Ref: clRef, Confirm: "media", Conv: conv, Since: final, RefuseChanged: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sh("zfs", "list", ds); err == nil {
		t.Fatal("still a shared folder on the storage pool after parking")
	}
	l, err := storage.ParkedList(ctx)
	if err != nil || len(l) != 1 || l[0].Name != pr.Name || l[0].Kind != KindShare || l[0].Side != SideCluster || l[0].Conv != conv || !l[0].KeepUntil.IsZero() {
		t.Fatalf("parked on the storage pool: %+v %v", l, err)
	}
	// Asked again (its answer lost): the same copy.
	if again, err := storage.Park(ctx, ParkArgs{Ref: clRef, Confirm: "media", Conv: conv, Since: final, RefuseChanged: true}); err != nil || again.Name != pr.Name {
		t.Fatalf("park again %+v %v", again, err)
	}

	// Let go of here as shares.HAHold's release of an adopted folder does
	// (released mark first, then the hold ends, mounted).
	must("zfs", "set", propHAReleased+"="+conv, lds)
	must("zfs", "inherit", "readonly", lds)
	must("zfs", "inherit", propHAHold, lds)
	must("zfs", "set", "canmount=on", lds)
	must("zfs", "mount", lds)
	lfile := "/mnt/" + lds + "/movie.mkv"
	if b, err := os.ReadFile(lfile); err != nil || string(b) != "a family movie" {
		t.Fatalf("the movie here: %q %v", b, err)
	}
	if _, err := os.Stat("/mnt/" + lds + "/written-while-copying.txt"); err != nil {
		t.Fatalf("a write from before the hold didn't come back: %v", err)
	}
	if _, err := os.Stat("/mnt/" + lds + "/late.txt"); err == nil {
		t.Fatal("a write after the final snapshot came back")
	}
	acl := must("getfacl", "-n", lfile)
	if !strings.Contains(acl, "user:30001:rw-") || !strings.Contains(acl, "group:2000100:r--") {
		t.Fatalf("the ACL didn't come back:\n%s", acl)
	}
	if err := os.WriteFile("/mnt/"+lds+"/new.txt", []byte("written here"), 0o600); err != nil {
		t.Fatalf("this server's copy isn't writable once let go of: %v", err)
	}
	// An adopt asked again (its answer lost) leaves a released folder as
	// it is (mounted, writable).
	if _, err := compute.Adopt(ctx, AdoptArgs{Ref: local, Conv: conv, Share: set}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(must("zfs", "get", "-H", "-o", "value", "readonly,mounted", lds)); strings.Join(got, " ") != "off yes" {
		t.Fatalf("after an adopt asked again %v", got)
	}
}
