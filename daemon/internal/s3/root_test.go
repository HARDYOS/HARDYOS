package s3

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/sysexec"
)

// testRoot is a Root writing into a temp folder with a fake runner: no
// ZFS, no systemd, never a real disk.
func testRoot(t *testing.T) (*Root, *sysexec.Fake, string) {
	t.Helper()
	dir := t.TempDir()
	f := &sysexec.Fake{}
	r := &Root{
		Runner:    f,
		StateFile: filepath.Join(dir, "state", "s3.json"),
		RunDir:    filepath.Join(dir, "run"),
		DropInDir: filepath.Join(dir, "unit.d"),
		Write: func(p string, b []byte, m os.FileMode) error {
			_ = os.MkdirAll(filepath.Dir(p), 0o700)
			return os.WriteFile(p, b, m)
		},
		LookupUser: func(string) (int, int, error) { return 990, 990, nil },
		Prepare:    func(string, int, int) error { return nil },
		Now:        func() time.Time { return time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC) },
	}
	return r, f, dir
}

func goodArgs() ApplyArgs {
	return ApplyArgs{Pool: "tank", QuotaBytes: 2 << 30, Root: Creds{"hardyosrootABCDEFGHIJ", strings.Repeat("s", 48)}}
}

func TestRootApplyMakesDatasetAndStarts(t *testing.T) {
	r, f, dir := testRoot(t)
	f.OnResult("zfs get -H -p -o value mountpoint,mounted,org.hardyos:s3 tank/s3", sysexec.Result{ExitCode: 1, Stderr: []byte("cannot open 'tank/s3': dataset does not exist")})
	f.On("zpool list -H -o name tank", "tank\n")
	f.OnPrefix("zfs create -o org.hardyos:s3=1", sysexec.Result{})
	f.OnPrefix("zfs set refquota=2147483648 tank/s3", sysexec.Result{})
	f.OnPrefix("systemctl ", sysexec.Result{Stdout: []byte("active\n")})
	f.OnPrefix("zfs get -H -p -o value mounted,used", sysexec.Result{Stdout: []byte("yes\n100\n2147483648\n500\n0\n")})
	// After create, the dataset exists: answer the second get.
	r.Runner = &seqRunner{Fake: f, line: "zfs get -H -p -o value mountpoint,mounted,org.hardyos:s3 tank/s3", then: "/mnt/tank/s3\nyes\n1\n"}
	st, err := r.Apply(context.Background(), goodArgs())
	if err != nil {
		t.Fatal(err)
	}
	if !st.On || st.Dataset != "tank/s3" || !st.Mounted {
		t.Fatalf("status %+v", st)
	}
	env, _ := os.ReadFile(filepath.Join(dir, "run", "rustfs.env"))
	if !strings.Contains(string(env), "RUSTFS_VOLUMES=/mnt/tank/s3/data") || strings.Contains(string(env), strings.Repeat("s", 48)) {
		t.Fatalf("env: %s", env)
	}
	for _, n := range []string{"root-access", "root-secret"} {
		fi, err := os.Stat(filepath.Join(dir, "run", n))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", n, fi, err)
		}
	}
	di, _ := os.ReadFile(filepath.Join(dir, "unit.d", "hardyos-volume.conf"))
	if !strings.Contains(string(di), "BindPaths=/mnt/tank/s3/data\n") {
		t.Fatalf("drop-in: %s", di)
	}
	lines := strings.Join(f.Lines(), "\n")
	if !strings.Contains(lines, "zfs create -o org.hardyos:s3=1 -o devices=off -o setuid=off -o exec=off") || !strings.Contains(lines, "systemctl restart hardyos-rustfs.service") {
		t.Fatalf("commands:\n%s", lines)
	}
	// The same setup again doesn't restart RustFS.
	if _, err := r.Apply(context.Background(), goodArgs()); err != nil {
		t.Fatal(err)
	}
	if last := f.Lines(); !strings.Contains(strings.Join(last[len(last)-3:], "\n"), "systemctl start hardyos-rustfs.service") {
		t.Fatalf("restarted needlessly: %v", last[len(last)-3:])
	}
	// Another pool is refused while it's on.
	other := goodArgs()
	other.Pool = "pool2"
	if _, err := r.Apply(context.Background(), other); err == nil || !IsInvalid(err) {
		t.Fatalf("pool change: %v", err)
	}
	// Stop forgets the setup and the credentials.
	if err := r.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "run", "root-secret")); !os.IsNotExist(err) {
		t.Fatal("secret left behind")
	}
	if _, err := r.load(); err != ErrNotSetUp {
		t.Fatalf("state kept: %v", err)
	}
}

// seqRunner answers line with then once something has been created.
type seqRunner struct {
	*sysexec.Fake
	line, then string
	created    bool
}

func (s *seqRunner) Run(ctx context.Context, stdin []byte, name string, args ...string) (sysexec.Result, error) {
	l := strings.Join(append([]string{name}, args...), " ")
	if strings.HasPrefix(l, "zfs create") {
		s.created = true
	}
	if l == s.line && s.created {
		s.Fake.Calls = append(s.Fake.Calls, sysexec.Call{Line: l})
		return sysexec.Result{Stdout: []byte(s.then)}, nil
	}
	return s.Fake.Run(ctx, stdin, name, args...)
}

func TestRootRefusesForeignDataset(t *testing.T) {
	r, f, _ := testRoot(t)
	f.On("zfs get -H -p -o value mountpoint,mounted,org.hardyos:s3 tank/s3", "/mnt/tank/s3\nyes\n-\n")
	if _, err := r.Apply(context.Background(), goodArgs()); err == nil || !strings.Contains(err.Error(), "wasn't made by HardlineOS") {
		t.Fatalf("foreign dataset: %v", err)
	}
	bad := goodArgs()
	bad.Root.SecretKey = "x\nRUSTFS_ACCESS_KEY=evil" + strings.Repeat("s", 40)
	if _, err := r.Apply(context.Background(), bad); err == nil {
		t.Fatal("injected env line accepted")
	}
}

func TestRootSnapshotsAndRollback(t *testing.T) {
	r, f, _ := testRoot(t)
	b := []byte(`{"pool":"tank","quotaBytes":0,"root":{"accessKey":"hardyosrootABCDEFGHIJ","secretKey":"` + strings.Repeat("s", 48) + `"},"domains":[]}`)
	if err := r.write(r.stateFile(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.TakeSnapshot(context.Background(), SnapshotArgs{Name: "../evil"}); err == nil {
		t.Fatal("bad name")
	}
	f.On("zfs snapshot tank/s3@hardyos-manual-1", "")
	if _, err := r.TakeSnapshot(context.Background(), SnapshotArgs{Name: "hardyos-manual-1"}); err != nil {
		t.Fatal(err)
	}
	if err := r.DeleteSnapshot(context.Background(), SnapshotArgs{Name: "hardyos-manual-1"}); err == nil {
		t.Fatal("delete without confirmation")
	}
	if _, err := r.Rollback(context.Background(), SnapshotArgs{Name: "hardyos-manual-1", Confirm: "hardyos-manual-2"}); err == nil {
		t.Fatal("rollback with the wrong confirmation")
	}
	f.On("zfs list -H -o name tank/s3@hardyos-manual-1", "tank/s3@hardyos-manual-1\n")
	f.OnPrefix("systemctl ", sysexec.Result{})
	f.On("zfs rename tank/s3 tank/s3-before-20261214-120000", "")
	f.OnPrefix("zfs clone -o org.hardyos:s3=1", sysexec.Result{})
	f.On("zfs promote tank/s3", "")
	f.OnPrefix("zfs set ", sysexec.Result{})
	f.OnPrefix("zfs unmount ", sysexec.Result{})
	f.On("zfs get -H -p -o value mountpoint,mounted,org.hardyos:s3 tank/s3", "/mnt/tank/s3\nyes\n1\n")
	kept, err := r.Rollback(context.Background(), SnapshotArgs{Name: "hardyos-manual-1", Confirm: "hardyos-manual-1"})
	if err != nil {
		t.Fatal(err)
	}
	if kept != "tank/s3-before-20261214-120000" {
		t.Fatal(kept)
	}
	lines := strings.Join(f.Lines(), "\n")
	if !strings.Contains(lines, "zfs clone -o org.hardyos:s3=1 -o devices=off -o setuid=off -o exec=off tank/s3-before-20261214-120000@hardyos-manual-1 tank/s3") {
		t.Fatalf("commands:\n%s", lines)
	}
	if strings.Index(lines, "systemctl stop") > strings.Index(lines, "zfs rename") {
		t.Fatal("renamed before stopping RustFS")
	}
	// RustFS stays stopped until hardyd applies again (review of #63, M1).
	if strings.Contains(lines, "systemctl start") || strings.Contains(lines, "systemctl restart") {
		t.Fatalf("RustFS started after replacing its data:\n%s", lines)
	}
	if !r.held() {
		t.Fatal("not held after a rollback")
	}
	if st, _ := r.Status(context.Background()); !st.Held {
		t.Fatal("status doesn't say held")
	}
	n := len(f.Lines())
	r.OnStart(context.Background())
	if len(f.Lines()) != n {
		t.Fatalf("OnStart ran %v while held", f.Lines()[n:])
	}
	r.unhold()
	snaps := ParseSnapshots([]byte("tank/s3@a\t1700000000\t10\ntank/other@b\t1\t1\nbad\n"), "tank/s3")
	if len(snaps) != 1 || snaps[0].Name != "a" || snaps[0].Used != 10 {
		t.Fatalf("%+v", snaps)
	}
}

// A cloud restore whose fill fails puts the data from before it back and
// stays held; when that fails too, it's held as failed (security
// re-review of #63, L-b).
func TestRootRestoreDataFailure(t *testing.T) {
	for _, rollbackOK := range []bool{true, false} {
		r, f, _ := testRoot(t)
		b := []byte(`{"pool":"tank","quotaBytes":0,"root":{"accessKey":"hardyosrootABCDEFGHIJ","secretKey":"` + strings.Repeat("s", 48) + `"}}`)
		if err := r.write(r.stateFile(), b, 0o600); err != nil {
			t.Fatal(err)
		}
		f.On("zfs get -H -p -o value mountpoint,mounted,org.hardyos:s3 tank/s3", "/mnt/tank/s3\nyes\n1\n")
		f.OnPrefix("systemctl ", sysexec.Result{})
		f.OnPrefix("zfs snapshot tank/s3@hardyos-before-restore-", sysexec.Result{})
		if rollbackOK {
			f.OnPrefix("zfs rollback tank/s3@hardyos-before-restore-", sysexec.Result{})
		} else {
			f.OnPrefix("zfs rollback ", sysexec.Result{ExitCode: 1, Stderr: []byte("busy")})
		}
		_, err := r.RestoreData(context.Background(), "s3", func(context.Context, string, string) error { return errors.New("network gone") })
		if err == nil {
			t.Fatal("no error")
		}
		want := HeldRestoreUndone
		if !rollbackOK {
			want = HeldRestoreFailed
		}
		if got := r.heldReason(); got != want {
			t.Fatalf("rollback ok %v: held %q", rollbackOK, got)
		}
		if !rollbackOK {
			// Never started on the half-written data (third review of
			// #63, L-3); a rollback replaces it first.
			if _, err := r.Apply(context.Background(), goodArgs()); err == nil || !strings.Contains(err.Error(), "half way") {
				t.Fatalf("applied over a failed restore: %v", err)
			}
			// Turning it off and on again doesn't end the hold (final
			// check of #63, Low-2); the setup stays for a rollback.
			if err := r.Stop(context.Background()); err != nil {
				t.Fatal(err)
			}
			if !r.HalfRestored() {
				t.Fatal("not a backup or replication source to refuse")
			}
			if r.heldReason() != HeldRestoreFailed || !r.held() {
				t.Fatalf("stop ended the hold: %q", r.heldReason())
			}
			if _, err := r.load(); err != nil {
				t.Fatalf("setup gone: %v", err)
			}
			if _, err := r.Apply(context.Background(), goodArgs()); err == nil || !strings.Contains(err.Error(), "half way") {
				t.Fatalf("applied after off and on: %v", err)
			}
		}
		lines := strings.Join(f.Lines(), "\n")
		if strings.Contains(lines, "systemctl start") || strings.Contains(lines, "systemctl restart") {
			t.Fatalf("started:\n%s", lines)
		}
	}
}
