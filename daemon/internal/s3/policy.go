package s3

import (
	"encoding/json"
	"sort"
)

// What a person's policy allows (decision 581). Only these actions are
// ever allowed; everything else (bucket policies and ACLs that could make
// a bucket public, replication and notification targets, object lock,
// lifecycle, creating and deleting buckets, listing all buckets) is
// denied because no statement allows it. Buckets are created and deleted
// through HardlineOS, which keeps who owns them.
var (
	readActions = []string{
		"s3:GetBucketLocation",
		"s3:GetBucketVersioning",
		"s3:GetObject",
		"s3:GetObjectTagging",
		"s3:GetObjectVersion",
		"s3:GetObjectVersionTagging",
		"s3:ListBucket",
		"s3:ListBucketVersions",
	}
	writeActions = []string{
		"s3:AbortMultipartUpload",
		"s3:DeleteObject",
		"s3:DeleteObjectTagging",
		"s3:DeleteObjectVersion",
		"s3:DeleteObjectVersionTagging",
		"s3:ListBucketMultipartUploads",
		"s3:ListMultipartUploadParts",
		"s3:PutObject",
		"s3:PutObjectTagging",
	}
	ownerActions = []string{
		"s3:PutBucketVersioning",
	}
)

// Grant is one bucket a person may use and how.
type Grant struct {
	Bucket string
	Access Access
	Owner  bool
}

type statement struct {
	Effect   string   `json:"Effect"`
	Action   []string `json:"Action"`
	Resource []string `json:"Resource"`
}

type policyDoc struct {
	Version   string      `json:"Version"`
	Statement []statement `json:"Statement"`
}

func arns(buckets []string) []string {
	out := make([]string, 0, 2*len(buckets))
	for _, b := range buckets {
		out = append(out, "arn:aws:s3:::"+b, "arn:aws:s3:::"+b+"/*")
	}
	return out
}

// PolicyFor is the policy document of a person with these grants: one
// statement per access level, buckets sorted, so the same grants always
// give the same bytes (hardyd compares them to skip needless updates).
// A person with no grants gets a policy that denies everything.
func PolicyFor(grants []Grant) []byte {
	var read, write, own []string
	seen := map[string]Grant{}
	for _, g := range grants {
		if ValidBucket(g.Bucket) != nil || (!g.Owner && !g.Access.Valid()) {
			continue
		}
		prev, ok := seen[g.Bucket]
		if ok {
			// The strongest grant wins.
			if prev.Owner || (prev.Access == ReadWrite && !g.Owner) {
				continue
			}
		}
		seen[g.Bucket] = g
	}
	for b, g := range seen {
		switch {
		case g.Owner:
			own = append(own, b)
		case g.Access == ReadWrite:
			write = append(write, b)
		default:
			read = append(read, b)
		}
	}
	sort.Strings(read)
	sort.Strings(write)
	sort.Strings(own)
	doc := policyDoc{Version: "2012-10-17", Statement: []statement{}}
	add := func(actions []string, buckets []string) {
		if len(buckets) == 0 {
			return
		}
		a := append([]string(nil), actions...)
		sort.Strings(a)
		doc.Statement = append(doc.Statement, statement{Effect: "Allow", Action: a, Resource: arns(buckets)})
	}
	rw := append(append([]string(nil), readActions...), writeActions...)
	add(readActions, read)
	add(rw, write)
	add(append(rw, ownerActions...), own)
	if len(doc.Statement) == 0 {
		doc.Statement = append(doc.Statement, statement{Effect: "Deny", Action: []string{"s3:*"}, Resource: []string{"arn:aws:s3:::*"}})
	}
	// Explicitly never: administration and temporary credentials
	// (security review of #63, H2), whatever else a policy might allow.
	// One statement per action family (RustFS refuses mixed ones).
	doc.Statement = append(doc.Statement,
		statement{Effect: "Deny", Action: []string{"admin:*"}, Resource: []string{"arn:aws:s3:::*"}},
		statement{Effect: "Deny", Action: []string{"sts:*"}, Resource: []string{"arn:aws:s3:::*"}})
	b, _ := json.Marshal(doc)
	return b
}
