// Package s3 is HardlineOS's S3 object storage (docs/s3.md, decisions
// 580-589): RustFS run by hardyd-priv on one dataset, <pool>/s3, and
// managed by hardyd through RustFS's admin API. Every HardlineOS account
// maps to one RustFS IAM user whose policy hardyd writes from its own
// records (buckets owned, buckets shared); access keys are RustFS service
// accounts under that user.
package s3

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ValidationError is a request hardyd or root refuses as malformed.
type ValidationError struct{ msg string }

func (e *ValidationError) Error() string { return e.msg }

func invalid(format string, a ...any) error { return &ValidationError{msg: fmt.Sprintf(format, a...)} }

// IsInvalid reports whether err is a ValidationError.
func IsInvalid(err error) bool {
	var ve *ValidationError
	return errors.As(err, &ve)
}

var bucketRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)

// RustFSRoutes is the one denylist of first path segments RustFS routes
// to itself (its control plane, RPC, health, metrics, Iceberg tables,
// Swift's /v1, profiling, version and license pages). Every request the
// endpoint passes on is checked against it whatever its style
// (RustFSRoute, FrontPath), and no bucket can take such a name (security
// re-review of #63, H-1).
var RustFSRoutes = map[string]bool{"rustfs": true, "minio": true, "iceberg": true, "_iceberg": true, "health": true, "profile": true,
	"version": true, "license": true, "metrics": true, "v1": true, "admin": true, "console": true, "sts": true, ".well-known": true}

// reservedBuckets are HardlineOS's own names, kept besides RustFSRoutes.
var reservedBuckets = map[string]bool{"hardyos": true, "hardlineos": true}

// ValidBucket checks a bucket name: 3-63 lower-case letters, digits and
// hyphens, starting and ending with a letter or digit. Dots aren't allowed
// (a dotted name breaks TLS for virtual-host addressing), nor names S3
// keeps for itself (xn--, sthree-, -s3alias, --ol-s3) or ones that look
// like an address (decision 583).
func ValidBucket(name string) error {
	if !bucketRE.MatchString(name) {
		return invalid("a bucket's name is 3-63 lower-case letters, digits and hyphens, starting and ending with a letter or digit")
	}
	if strings.Contains(name, "--") || strings.HasPrefix(name, "xn-") || strings.HasPrefix(name, "sthree-") ||
		strings.HasSuffix(name, "-s3alias") || strings.HasSuffix(name, "--ol-s3") {
		return invalid("%q is a name S3 keeps for itself", name)
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return invalid("a bucket's name can't look like an address")
	}
	if reservedBuckets[name] || RustFSRoutes[name] {
		return invalid("%q is reserved", name)
	}
	return nil
}

// MaxKeyBytes is S3's limit on an object key.
const MaxKeyBytes = 1024

// ValidKey checks an object key that hardyd sends to RustFS for a person
// (File Manager, S3 Buckets): UTF-8, 1-1024 bytes, no control characters,
// no empty, "." or ".." segments and no leading slash (decision 586).
// Such keys could never name something outside the bucket in RustFS, but
// refusing them keeps every key the desktop shows a plain path. A key
// ending in "/" is a folder marker.
func ValidKey(key string) error {
	if key == "" || len(key) > MaxKeyBytes {
		return invalid("an object's name is 1-%d bytes", MaxKeyBytes)
	}
	if !utf8.ValidString(key) {
		return invalid("an object's name must be UTF-8")
	}
	for _, r := range key {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return invalid("an object's name can't hold control characters or backslashes")
		}
	}
	trimmed := strings.TrimSuffix(key, "/")
	if trimmed == "" {
		return invalid("an object's name can't be only a slash")
	}
	for _, seg := range strings.Split(trimmed, "/") {
		switch seg {
		case "", ".", "..":
			return invalid("an object's name can't have empty, \".\" or \"..\" parts")
		}
	}
	return nil
}

// ValidPrefix checks a folder prefix in a listing ("" or a valid key
// ending in "/").
func ValidPrefix(p string) error {
	if p == "" {
		return nil
	}
	if !strings.HasSuffix(p, "/") {
		return invalid("a folder ends in /")
	}
	return ValidKey(p)
}

// IAM names. A HardlineOS account's IAM user and its policy are named by
// the account's id, never by a name a person chose.
const (
	userPrefix   = "hl-u"
	policyPrefix = "hl-u"
)

// IAMUser is the IAM user (and policy) of HardlineOS account id.
func IAMUser(id int64) string { return userPrefix + strconv.FormatInt(id, 10) }

// PolicyName is account id's policy.
func PolicyName(id int64) string { return policyPrefix + strconv.FormatInt(id, 10) }

// ParseIAMUser reads an account id back from an IAM user's name.
func ParseIAMUser(name string) (int64, bool) {
	rest, ok := strings.CutPrefix(name, userPrefix)
	if !ok || rest == "" || strings.HasPrefix(rest, "0") {
		return 0, false
	}
	id, err := strconv.ParseInt(rest, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != rest {
		return 0, false
	}
	return id, true
}

// Access keys hardyd makes: "HL" and 18 upper-case letters or digits; the
// person's own IAM user has "HLU" and 17. Never chosen by a person.
var (
	accessKeyRE = regexp.MustCompile(`^HL[A-Z0-9]{18}$`)
	keyNameRE   = regexp.MustCompile(`^[\p{L}\p{N} ._()'-]{1,48}$`)
)

// ValidAccessKey checks an access key id from a request.
func ValidAccessKey(k string) error {
	if !accessKeyRE.MatchString(k) {
		return invalid("not an access key HardlineOS made")
	}
	return nil
}

// ValidKeyName checks an access key's name (what the person calls it).
func ValidKeyName(n string) error {
	if n != strings.TrimSpace(n) || !keyNameRE.MatchString(n) {
		return invalid("an access key's name is 1-48 letters, digits, spaces and . _ ( ) ' -")
	}
	return nil
}

// Access is what a share gives.
type Access string

// Share access levels.
const (
	ReadOnly  Access = "read"
	ReadWrite Access = "write"
)

// Valid checks an access level.
func (a Access) Valid() bool { return a == ReadOnly || a == ReadWrite }

// principalRE: a HardlineOS username, or NETBIOS\name for a domain user
// or group (as app access uses them).
var principalRE = regexp.MustCompile(`^(?:[a-z][a-z0-9._-]{1,31}|[A-Za-z0-9][A-Za-z0-9-]{0,14}\\[^\\/:*?"<>|\x00-\x1f]{1,64})$`)

// Principal is who a share is for.
type Principal struct {
	Kind string `json:"kind"` // user, group
	Name string `json:"name"` // username, NETBIOS\user, NETBIOS\group
}

// Valid checks a principal.
func (p Principal) Valid() error {
	if p.Kind != "user" && p.Kind != "group" {
		return invalid("share with a user or a group")
	}
	if !principalRE.MatchString(p.Name) {
		return invalid("%q isn't a user or group name", p.Name)
	}
	if p.Kind == "group" && !strings.Contains(p.Name, `\`) {
		return invalid("groups are domain groups (DOMAIN\\group)")
	}
	return nil
}

// Key is the principal as stored: "user:name" or "group:DOMAIN\group",
// case-folded for domain names (Windows names are case-insensitive).
func (p Principal) Key() string {
	n := p.Name
	if strings.Contains(n, `\`) {
		n = strings.ToLower(n)
	}
	return p.Kind + ":" + n
}

// Invalid makes a ValidationError.
func Invalid(format string, a ...any) error { return invalid(format, a...) }

const alnumUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
const alnumMixed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// RandomAlnum is n random characters (upper-case and digits, or mixed).
func RandomAlnum(n int, mixed bool) string {
	set := alnumUpper
	if mixed {
		set = alnumMixed
	}
	b := make([]byte, n)
	max := big.NewInt(int64(len(set)))
	for i := range b {
		v, err := rand.Int(rand.Reader, max)
		if err != nil {
			panic(err)
		}
		b[i] = set[v.Int64()]
	}
	return string(b)
}

// NewAccessKey makes an access key pair for a person.
func NewAccessKey() Creds {
	return Creds{AccessKey: "HL" + RandomAlnum(18, false), SecretKey: RandomAlnum(40, true)}
}
