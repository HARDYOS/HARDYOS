package s3

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Manifest is HardlineOS's record of the buckets, written into the
// dataset (<mp>/hardyos/manifest.json) whenever it changes (decision
// 587): a snapshot, a cloud backup or a replica then carries who owns
// each bucket and who it's shared with alongside RustFS's own state
// (objects, IAM users, policies and access keys). On a server whose
// database lost those records (a rebuild), hardyd takes them back from it.
type Manifest struct {
	Format  int              `json:"format"`
	Written time.Time        `json:"written"`
	Buckets []ManifestBucket `json:"buckets"`
	// Users maps account ids to what the records need to find them again
	// on another server's database.
	Users []ManifestUser `json:"users"`
	// Keys are the access keys' records (names and owners; never secrets:
	// RustFS keeps those in the same dataset). A restore onto a server
	// whose database lost them takes them back (security review of #63,
	// L6).
	Keys []ManifestKey `json:"keys,omitempty"`
}

// ManifestKey is one access key's record.
type ManifestKey struct {
	AccessKey string     `json:"accessKey"`
	UserID    int64      `json:"userId"`
	Name      string     `json:"name"`
	Expires   *time.Time `json:"expires,omitempty"`
}

// ManifestBucket is one bucket's record.
type ManifestBucket struct {
	Name string `json:"name"`
	// Owner is the account id (0: the owner was removed).
	Owner   int64           `json:"owner"`
	Created time.Time       `json:"created"`
	Shares  []ManifestShare `json:"shares"`
}

// ManifestShare is one share of a bucket.
type ManifestShare struct {
	Principal Principal `json:"principal"`
	Access    Access    `json:"access"`
}

// ManifestUser is one account the records name.
type ManifestUser struct {
	ID        int64  `json:"id"`
	Principal string `json:"principal"`
	// Limit is the account's storage limit in bytes (-1: the default, 0:
	// none).
	Limit int64 `json:"limit"`
	// Domain: a domain account; Anchor is its directory object (GUID,
	// else SID) when the manifest was written. Restoring a domain
	// account's keys needs the same anchor here (final check of #63, M1).
	Domain bool   `json:"domain,omitempty"`
	Anchor string `json:"anchor,omitempty"`
}

// MaxBuckets bounds the buckets HardlineOS manages on one server.
const MaxBuckets = 10000

// Check validates a manifest (root writes and hardyd reads only checked
// ones).
func (m *Manifest) Check() error {
	if m.Format != 1 {
		return invalid("unknown manifest format %d", m.Format)
	}
	if len(m.Buckets) > MaxBuckets || len(m.Users) > 100000 || len(m.Keys) > 1000000 {
		return invalid("the manifest is too large")
	}
	seen := map[string]bool{}
	for _, b := range m.Buckets {
		if err := ValidBucket(b.Name); err != nil {
			return err
		}
		if seen[b.Name] {
			return invalid("%s is listed twice", b.Name)
		}
		seen[b.Name] = true
		if b.Owner < 0 || len(b.Shares) > 1000 {
			return invalid("bad record for %s", b.Name)
		}
		for _, s := range b.Shares {
			if err := s.Principal.Valid(); err != nil {
				return err
			}
			if !s.Access.Valid() {
				return invalid("bad share access for %s", b.Name)
			}
		}
	}
	for _, u := range m.Users {
		if u.ID <= 0 || u.Limit < -1 || len(u.Principal) > 200 || len(u.Anchor) > 200 || strings.ContainsAny(u.Anchor, "\x00\n\r") {
			return invalid("bad user record")
		}
	}
	for _, k := range m.Keys {
		if k.UserID <= 0 || ValidAccessKey(k.AccessKey) != nil || ValidKeyName(k.Name) != nil {
			return invalid("bad access key record")
		}
	}
	return nil
}

// Caller is hardyd-priv's client.
type Caller interface {
	Call(ctx context.Context, op string, args, out any) error
}

// String names a bucket record for logs.
func (b ManifestBucket) String() string { return fmt.Sprintf("%s (owner %d)", b.Name, b.Owner) }
