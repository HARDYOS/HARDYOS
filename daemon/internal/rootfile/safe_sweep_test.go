package rootfile

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCreateExclusiveAndSweep(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	p := filepath.Join(dir, "a.key")
	if err := CreateExclusive(p, []byte("secret"), 0o600, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CreateExclusive(p, []byte("other"), 0o600, 0o700); !os.IsExist(err) {
		t.Fatalf("second create = %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "secret" {
		t.Fatalf("content = %q", b)
	}
	old := filepath.Join(dir, ".a.key.new-0123456789abcdef")
	fresh := filepath.Join(dir, ".b.key.new-0123456789abcdef")
	_ = os.WriteFile(old, []byte("x"), 0o600)
	_ = os.WriteFile(fresh, []byte("x"), 0o600)
	past := time.Now().Add(-time.Hour)
	_ = os.Chtimes(old, past, past)
	if err := EnsureRootDir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("an old stray file stayed")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("a file being written was removed")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != "a.key" && e.Name() != filepath.Base(fresh) {
			t.Fatalf("left behind: %s", e.Name())
		}
	}
}
