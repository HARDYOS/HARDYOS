package vms

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/rootfile"
)

// A VM's folder can come back from a backup: a link as its NVRAM or seed
// must never be handed to libvirt (decision 223).
func TestCheckStateFilesRefusesLinks(t *testing.T) {
	root := t.TempDir()
	m := &Manager{Root: root}
	st := &stored{dir: "/vm"}
	dir := filepath.Join(root, "vm")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := m.checkStateFiles(st); err != nil {
		t.Fatalf("empty folder: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nvram.fd"), []byte("nv"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.checkStateFiles(st); err != nil {
		t.Fatalf("regular nvram: %v", err)
	}
	key := filepath.Join(root, "master.key")
	if err := os.WriteFile(key, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"nvram.fd", seedFile} {
		p := filepath.Join(dir, name)
		_ = os.Remove(p)
		if err := os.Symlink(key, p); err != nil {
			t.Fatal(err)
		}
		if err := m.checkStateFiles(st); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Errorf("%s as a link: %v", name, err)
		}
		_ = os.Remove(p)
	}
	if err := os.Symlink(root, filepath.Join(dir, "tpm")); err != nil {
		t.Fatal(err)
	}
	if err := m.checkStateFiles(st); err == nil {
		t.Error("tpm as a link to a folder was accepted")
	}
}

// A server that went down while a UEFI VM ran (an update's restart, a power
// cut) finds the NVRAM still QEMU's, as libvirt left it: the VM must start
// again. Other owners and hard links are still refused (decision 522).
func TestCheckStateFilesNVRAMLeftToQEMU(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to change owners")
	}
	rootfile.Enforce = true
	defer func() { rootfile.Enforce = false }()
	root := t.TempDir()
	m := &Manager{Root: root, QEMUUser: func() (uint32, error) { return 64055, nil }}
	st := &stored{dir: "/vm"}
	dir := filepath.Join(root, "vm")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	nv := filepath.Join(dir, "nvram.fd")
	if err := os.WriteFile(nv, []byte("nv"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(nv, 64055, 64055); err != nil {
		t.Fatal(err)
	}
	if err := m.checkStateFiles(st); err != nil {
		t.Fatalf("NVRAM left to QEMU: %v", err)
	}
	if err := os.Chmod(nv, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := m.checkStateFiles(st); err == nil || !strings.Contains(err.Error(), "others than QEMU") {
		t.Fatalf("QEMU's NVRAM readable by its group: %v", err)
	}
	if err := os.Chmod(nv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(nv, 1234, 1234); err != nil {
		t.Fatal(err)
	}
	if err := m.checkStateFiles(st); err == nil {
		t.Fatal("NVRAM owned by someone else was accepted")
	}
	if err := os.Chown(nv, 64055, 64055); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(nv, filepath.Join(root, "other")); err != nil {
		t.Fatal(err)
	}
	if err := m.checkStateFiles(st); err == nil {
		t.Fatal("a hard-linked NVRAM was accepted")
	}
}
