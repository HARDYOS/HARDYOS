package replica

import (
	"context"
	"errors"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/sysexec"
)

// Decision 587: an S3 replica holds RustFS's IAM state (access keys'
// secrets); it's never browsed, and its item is exactly s3/s3.
func TestS3ReplicaRules(t *testing.T) {
	f := &sysexec.Fake{}
	m := &Manager{Runner: f, BrowseDir: t.TempDir()}
	_, err := m.Browse(context.Background(), BrowseArgs{Target: Target{Pool: "tank", Source: "a1b2c3d4", Kind: KindS3, Item: S3Item}, Snapshot: label})
	if !errors.Is(err, ErrInvalid) || len(f.Lines()) != 0 {
		t.Fatalf("browsed: %v %v", err, f.Lines())
	}
	if (Item{Kind: KindS3, ID: "other"}).Validate() == nil || (Item{Kind: KindS3, ID: S3Item}).Validate() != nil {
		t.Fatal("item rules")
	}
	if (Target{Pool: "tank", Source: "a1b2c3d4", Kind: KindS3, Item: S3Item, Child: "x"}).Validate() == nil {
		t.Fatal("a child of the S3 item accepted")
	}
	a := RestoreArgs{Kind: KindS3, ID: S3Item, NewID: "sabc123"}
	m.Restore = fakeRestorer{}
	ds, err := m.restoreDataset(context.Background(), &a)
	if err != nil || ds != "tank/s3-restores/sabc123" {
		t.Fatalf("restore dataset %q %v", ds, err)
	}
}
