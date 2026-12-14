package manage

import (
	"strings"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/s3"
)

func TestGrantsFor(t *testing.T) {
	buckets := []Bucket{
		{Name: "alice-own", OwnerID: 1},
		{Name: "bob-own", OwnerID: 2},
		{Name: "family", OwnerID: 2, Shares: []Share{{Principal: s3.Principal{Kind: "group", Name: `HOME\Family`}, Access: s3.ReadOnly}}},
		{Name: "both", OwnerID: 2, Shares: []Share{
			{Principal: s3.Principal{Kind: "group", Name: `HOME\Family`}, Access: s3.ReadOnly},
			{Principal: s3.Principal{Kind: "user", Name: `HOME\alice`}, Access: s3.ReadWrite},
		}},
		{Name: "orphan", OwnerID: 0},
	}
	alice := Account{ID: 1, Username: `HOME\alice`, Principal: `HOME\alice`, Groups: []string{`HOME\family`}, Active: true}
	got := map[string]s3.Grant{}
	for _, g := range GrantsFor(alice, buckets) {
		got[g.Bucket] = g
	}
	if len(got) != 3 || !got["alice-own"].Owner || got["family"].Access != s3.ReadOnly || got["both"].Access != s3.ReadWrite {
		t.Fatalf("grants: %+v", got)
	}
	if _, ok := got["bob-own"]; ok {
		t.Fatal("cross-user grant")
	}
	if _, ok := got["orphan"]; ok {
		t.Fatal("orphan granted")
	}
	// Cross-user isolation: someone else with a similar name gets nothing.
	mallory := Account{ID: 3, Username: "alice2", Active: true}
	if g := GrantsFor(mallory, buckets); len(g) != 0 {
		t.Fatalf("mallory: %+v", g)
	}
	// An administrator gets no S3 grants from being one (decision 581).
	admin := Account{ID: 9, Username: "admin", Admin: true, Active: true}
	if g := GrantsFor(admin, buckets); len(g) != 0 {
		t.Fatalf("admin grants: %+v", g)
	}
	if access(admin, buckets[1]) != "admin" || access(mallory, buckets[1]) != "" || access(alice, buckets[0]) != "owner" {
		t.Fatal("access levels")
	}
}

func TestListAllMyBucketsXML(t *testing.T) {
	x := string(ListAllMyBucketsXML("alice", []Bucket{{Name: "abc", Created: time.Unix(0, 0)}}))
	if !strings.Contains(x, "<Name>abc</Name>") || !strings.Contains(x, "<ID>alice</ID>") {
		t.Fatal(x)
	}
}
