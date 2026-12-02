package sanclient

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A cluster app never starts with a shared folder that isn't actually
// mounted from the storage server (decision 538): the resolver (asked
// before every start, apps.currentShareBinds) refuses a recorded share
// whose mount point the kernel's mount table doesn't have, so an app can
// never write into a bare mountpoint (a folder taken out of the cluster by
// a "make local").
func TestShareResolverNeedsTheMount(t *testing.T) {
	c, _ := newClient(t)
	mp := "/mnt/hc/nas/shares/media"
	if err := c.saveRecords(&Records{Workloads: map[string]Record{}, Shares: map[string]ShareMount{"media": {ID: "media", Dataset: "nas/shares/media", MountPath: mp}}}); err != nil {
		t.Fatal(err)
	}
	mi := c.sys("/proc/self/mountinfo")
	if err := os.MkdirAll(filepath.Dir(mi), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(mi, []byte("22 1 0:21 / /mnt/hc rw - tmpfs tmpfs rw\n"), 0o644)
	r := ShareResolver{C: c}
	if _, err := r.Resolve(context.Background(), "media", ""); err == nil {
		t.Fatal("resolved a shared folder that isn't mounted")
	}
	_ = os.WriteFile(mi, []byte("23 1 0:44 / "+mp+" rw - nfs4 10.77.0.10:/nas/shares/media rw\n"), 0o644)
	if p, err := r.Resolve(context.Background(), "media", ""); err != nil || p != mp {
		t.Fatalf("resolve %q %v", p, err)
	}
}
