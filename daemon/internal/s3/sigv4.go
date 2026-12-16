package s3

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AWS Signature Version 4, the way S3 clients sign requests: hardyd signs
// its own requests to RustFS (as the root account for administration, as a
// person's own IAM user for the File Manager and the S3 Buckets app) and
// presigns share links. Only what hardyd needs is here: header signing
// with an explicit payload hash, and query presigning for GET.

// Creds is an access key pair.
type Creds struct {
	AccessKey string `json:"accessKey"`
	SecretKey string `json:"secretKey"`
}

// Valid reports whether both halves are set.
func (c Creds) Valid() bool { return c.AccessKey != "" && c.SecretKey != "" }

// Region is the region RustFS answers for (its default).
const Region = "us-east-1"

const (
	sigAlgorithm = "AWS4-HMAC-SHA256"
	// UnsignedPayload is the payload hash of a request whose body isn't
	// hashed (streamed uploads over TLS or loopback, presigned URLs).
	UnsignedPayload = "UNSIGNED-PAYLOAD"
	// EmptyPayloadHash is the SHA-256 of an empty body.
	EmptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	// MaxPresign is the longest a presigned URL may last (SigV4's own limit).
	MaxPresign = 7 * 24 * time.Hour
)

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func signingKey(secret, date, region string) []byte {
	k := hmacSHA256([]byte("AWS4"+secret), date)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, "s3")
	return hmacSHA256(k, "aws4_request")
}

// uriEncode is S3's URI encoding: everything but unreserved characters is
// percent-encoded; '/' is kept in paths.
func uriEncode(s string, path bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && path:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// canonicalQuery sorts and encodes a query.
func canonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), q[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, uriEncode(k, false)+"="+uriEncode(v, false))
		}
	}
	return strings.Join(parts, "&")
}

// canonicalPath is the request's path as signed: the unescaped path
// encoded again ("" is "/").
func canonicalPath(u *url.URL) string {
	p := u.Path
	if p == "" {
		p = "/"
	}
	return uriEncode(p, true)
}

// Sign signs r with c (header authentication). payloadHash is the body's
// SHA-256 in hex, or UnsignedPayload. r.Host (or r.URL.Host) must be the
// host the server sees.
func Sign(r *http.Request, c Creds, payloadHash string, now time.Time) {
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	r.Header.Set("X-Amz-Date", amzDate)
	r.Header.Set("X-Amz-Content-Sha256", payloadHash)
	headers := map[string]string{"host": host}
	for k, v := range r.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-") || lk == "content-type" || lk == "content-md5" {
			headers[lk] = strings.TrimSpace(strings.Join(v, ","))
		}
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var ch strings.Builder
	for _, k := range names {
		ch.WriteString(k + ":" + headers[k] + "\n")
	}
	signed := strings.Join(names, ";")
	creq := strings.Join([]string{r.Method, canonicalPath(r.URL), canonicalQuery(r.URL.Query()), ch.String(), signed, payloadHash}, "\n")
	scope := date + "/" + Region + "/s3/aws4_request"
	sts := strings.Join([]string{sigAlgorithm, amzDate, scope, sha256Hex([]byte(creq))}, "\n")
	sig := hex.EncodeToString(hmacSHA256(signingKey(c.SecretKey, date, Region), sts))
	r.Header.Set("Authorization", sigAlgorithm+" Credential="+c.AccessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}

// Presign returns u (scheme, host, path of one object) with a query that
// lets anyone holding it make method on it until now+expires. Only the
// host header is signed.
func Presign(method string, u *url.URL, c Creds, now time.Time, expires time.Duration) (string, error) {
	if expires <= 0 || expires > MaxPresign {
		return "", fmt.Errorf("a share link lasts between a second and %v", MaxPresign)
	}
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	scope := date + "/" + Region + "/s3/aws4_request"
	q := url.Values{}
	q.Set("X-Amz-Algorithm", sigAlgorithm)
	q.Set("X-Amz-Credential", c.AccessKey+"/"+scope)
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-Expires", strconv.Itoa(int(expires/time.Second)))
	q.Set("X-Amz-SignedHeaders", "host")
	creq := strings.Join([]string{method, canonicalPath(u), canonicalQuery(q), "host:" + u.Host + "\n", "host", UnsignedPayload}, "\n")
	sts := strings.Join([]string{sigAlgorithm, amzDate, scope, sha256Hex([]byte(creq))}, "\n")
	q.Set("X-Amz-Signature", hex.EncodeToString(hmacSHA256(signingKey(c.SecretKey, date, Region), sts)))
	out := *u
	out.RawQuery = canonicalQuery(q)
	out.RawPath = canonicalPath(u)
	return out.String(), nil
}

// SignedRequest reports whether r carries an S3 signature (header or
// presigned query; SigV4, or SigV2 which RustFS also checks). Whether the
// signature is right is RustFS's to say; this only keeps anonymous
// requests away from it (decision 584).
func SignedRequest(r *http.Request) bool {
	a := r.Header.Get("Authorization")
	if strings.HasPrefix(a, sigAlgorithm+" ") || strings.HasPrefix(a, "AWS ") {
		return true
	}
	q := r.URL.Query()
	if q.Get("X-Amz-Algorithm") == sigAlgorithm && q.Get("X-Amz-Signature") != "" && q.Get("X-Amz-Credential") != "" {
		return true
	}
	// SigV2 presigned.
	if q.Get("AWSAccessKeyId") != "" && q.Get("Signature") != "" && q.Get("Expires") != "" {
		return true
	}
	// Browser POST uploads carry the signature in the form, which a proxy
	// can't see without reading the body: refused (decision 584).
	return false
}

// AccessKeyOf is the access key a signed request names ("" when none).
func AccessKeyOf(r *http.Request) string {
	a := r.Header.Get("Authorization")
	if rest, ok := strings.CutPrefix(a, sigAlgorithm+" "); ok {
		for _, part := range strings.Split(rest, ",") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(part), "Credential="); ok {
				k, _, _ := strings.Cut(v, "/")
				return k
			}
		}
		return ""
	}
	if rest, ok := strings.CutPrefix(a, "AWS "); ok {
		k, _, _ := strings.Cut(rest, ":")
		return k
	}
	q := r.URL.Query()
	if v := q.Get("X-Amz-Credential"); v != "" {
		k, _, _ := strings.Cut(v, "/")
		return k
	}
	return q.Get("AWSAccessKeyId")
}

// FrontPath checks what the endpoint passes on to RustFS (security review
// of #63, H2): the bucket is the first path segment, or the host's first
// label when the host is <bucket>.<domain> for one of domains (virtual-host
// style, only while published); it must be a valid bucket name, which
// excludes everything RustFS routes to itself (/rustfs/admin,
// /minio/admin, /rustfs/rpc, /iceberg/v1, /health, Swift's /v1/AUTH_...,
// /profile, /version, /license). Path style may also be exactly "/"
// (ListBuckets, GET or HEAD). No encoded slashes or backslashes, no ".",
// ".." or empty segments, no STS (an Action parameter; forms are refused
// before this). nil: it may be passed on.
func FrontPath(r *http.Request, domains []string) error {
	p := r.URL.Path
	if p == "" || p[0] != '/' {
		return invalid("bad path")
	}
	for k := range r.URL.Query() {
		if strings.EqualFold(k, "Action") {
			return invalid("STS isn't available here")
		}
	}
	// STS also comes as a form posted to "/" (on any host RustFS serves).
	if p == "/" && r.Method == http.MethodPost {
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if strings.HasPrefix(ct, "application/x-www-form-urlencoded") || strings.HasPrefix(ct, "multipart/form-data") {
			return invalid("STS isn't available here")
		}
	}
	raw := r.URL.EscapedPath()
	low := strings.ToLower(raw)
	if strings.Contains(low, "%2f") || strings.Contains(low, "%5c") || strings.Contains(p, `\`) {
		return invalid("encoded slashes aren't accepted")
	}
	key := ""
	if b, ok := vhostBucket(r.Host, domains); ok {
		if ValidBucket(b) != nil {
			return invalid("not a bucket")
		}
		key = p[1:]
	} else {
		if p == "/" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				return invalid("only listing buckets is available at /")
			}
			return nil
		}
		bucket, k, _ := strings.Cut(p[1:], "/")
		if ValidBucket(bucket) != nil {
			return invalid("not a bucket")
		}
		// The bucket segment must be written as it is: no encoding
		// RustFS's router could read differently.
		if !strings.HasPrefix(raw, "/"+bucket) || (len(raw) > len(bucket)+1 && raw[len(bucket)+1] != '/') {
			return invalid("bad path")
		}
		key = k
	}
	if key != "" {
		for _, seg := range strings.Split(key, "/") {
			if seg == "." || seg == ".." {
				return invalid("dot segments aren't accepted")
			}
		}
		if strings.HasPrefix(key, "/") || strings.Contains(strings.TrimSuffix(key, "/"), "//") {
			return invalid("empty segments aren't accepted")
		}
	}
	return nil
}

// vhostBucket reads <bucket>.<domain> (any port, any case).
func vhostBucket(host string, domains []string) (string, bool) {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, d := range domains {
		d = strings.ToLower(d)
		if b, ok := strings.CutSuffix(host, "."+d); ok && b != "" {
			return b, true
		}
	}
	return "", false
}
