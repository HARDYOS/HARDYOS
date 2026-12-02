package vms

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// After an update the pool's TPM state goes back to libvirt owned by
// swtpm's user as the new image numbers it, not the number the old image
// saved it with (decision 521).
func TestRestoreTPMGivesStateToSwtpmUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to change owners")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "pool", "vms", "win")
	uuid := "3f1c2a7e-8b9d-4c1e-9f00-1a2b3c4d5e6f"
	state := filepath.Join(dir, tpmDir, "tpm2")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "tpm2-00.permall"), []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(state, "tpm2-00.permall"), 0o640); err != nil {
		t.Fatal(err)
	}
	// Saved by the old image's tss (107).
	for _, p := range []string{filepath.Join(dir, tpmDir), state, filepath.Join(state, "tpm2-00.permall")} {
		if err := os.Chown(p, 107, 107); err != nil {
			t.Fatal(err)
		}
	}
	m := &Manager{Root: root, SwtpmUser: func() (int, int, bool) { return 113, 118, true }}
	st := &stored{spec: Spec{ID: "win", UUID: uuid}, dir: "/pool/vms/win"}
	if err := m.restoreTPM(st); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(root, "var/lib/libvirt/swtpm", uuid)
	err := filepath.Walk(dst, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		s := fi.Sys().(*syscall.Stat_t)
		if s.Uid != 113 || s.Gid != 118 {
			t.Errorf("%s owned by %d:%d, want 113:118", p, s.Uid, s.Gid)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "tpm2", "tpm2-00.permall")); err != nil || string(b) != "state" {
		t.Fatalf("state %q %v", b, err)
	}
	if fi, _ := os.Stat(filepath.Join(dst, "tpm2", "tpm2-00.permall")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v: group and other bits must be dropped", fi.Mode())
	}
}

func TestQemuConfValue(t *testing.T) {
	conf := "# swtpm_user = \"nobody\"\n#swtpm_group = \"nogroup\"\nuser = \"libvirt-qemu\"\n  swtpm_user = \"swtpm\"\nswtpm_group=\"tss\"\n"
	if got := qemuConfValue(conf, "swtpm_user"); got != "swtpm" {
		t.Errorf("swtpm_user = %q", got)
	}
	if got := qemuConfValue(conf, "swtpm_group"); got != "tss" {
		t.Errorf("swtpm_group = %q", got)
	}
	if got := qemuConfValue("#swtpm_user = \"x\"\n", "swtpm_user"); got != "" {
		t.Errorf("commented out: %q", got)
	}
}
