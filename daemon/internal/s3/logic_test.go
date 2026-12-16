package s3

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestValidBucket(t *testing.T) {
	good := []string{"abc", "my-photos", "a1b2c3", strings.Repeat("a", 63)}
	bad := []string{"health", "iceberg", "minio", "profile", "version", "license", "", "ab", "Abc", "a_b", "a.b", "-abc", "abc-", "a--b", "xn-abc", "sthree-x", "abc-s3alias", "192.168.1.1",
		strings.Repeat("a", 64), "rustfs", "hardyos", "a/b", "abc\n"}
	for _, n := range good {
		if err := ValidBucket(n); err != nil {
			t.Errorf("%q refused: %v", n, err)
		}
	}
	for _, n := range bad {
		if ValidBucket(n) == nil {
			t.Errorf("%q accepted", n)
		}
	}
}

func TestValidKey(t *testing.T) {
	good := []string{"a", "dir/file.txt", "dir/", "ünïcode/文件", "a b/c", strings.Repeat("x", 1024)}
	bad := []string{"", "/abs", "a//b", "../etc/passwd", "a/../b", "a/./b", ".", "..", "a\\b", "a\x00b", "a\nb",
		strings.Repeat("x", 1025), "/", string([]byte{0xff, 0xfe})}
	for _, k := range good {
		if err := ValidKey(k); err != nil {
			t.Errorf("%q refused: %v", k, err)
		}
	}
	for _, k := range bad {
		if ValidKey(k) == nil {
			t.Errorf("%q accepted", k)
		}
	}
	if ValidPrefix("") != nil || ValidPrefix("a/") != nil || ValidPrefix("a") == nil || ValidPrefix("../") == nil {
		t.Fatal("prefix checks")
	}
}

func TestIAMNames(t *testing.T) {
	if IAMUser(42) != "hl-u42" || PolicyName(7) != "hl-u7" {
		t.Fatal("names")
	}
	for _, n := range []string{"hl-u", "hl-u0", "hl-u01", "hl-u-1", "hl-ux", "other", "hl-u1a"} {
		if _, ok := ParseIAMUser(n); ok {
			t.Errorf("%q parsed", n)
		}
	}
	if id, ok := ParseIAMUser("hl-u123"); !ok || id != 123 {
		t.Fatal("parse")
	}
	k := NewAccessKey()
	if ValidAccessKey(k.AccessKey) != nil || len(k.SecretKey) != 40 {
		t.Fatalf("key %+v", k)
	}
	if ValidAccessKey("AKIAEXAMPLE") == nil || ValidAccessKey("hl-u1") == nil {
		t.Fatal("foreign keys accepted")
	}
	if ValidKeyName("laptop backup") != nil || ValidKeyName("") == nil || ValidKeyName(" x") == nil || ValidKeyName("a<b>") == nil {
		t.Fatal("key names")
	}
}

func TestPrincipals(t *testing.T) {
	ok := []Principal{{"user", "alice"}, {"user", `HOME\Bob`}, {"group", `HOME\Family Members`}}
	for _, p := range ok {
		if err := p.Valid(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	bad := []Principal{{"user", "A"}, {"group", "family"}, {"role", "x"}, {"user", `HOME\a/b`}, {"user", ""}}
	for _, p := range bad {
		if p.Valid() == nil {
			t.Errorf("%+v accepted", p)
		}
	}
	if (Principal{"group", `HOME\Family`}).Key() != `group:home\family` || (Principal{"user", "alice"}).Key() != "user:alice" {
		t.Fatal("keys")
	}
}

type stmt struct {
	Effect   string
	Action   []string
	Resource []string
}

func parsePolicy(t *testing.T, b []byte) []stmt {
	t.Helper()
	var d struct{ Statement []stmt }
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return d.Statement
}

func TestPolicyFor(t *testing.T) {
	doc := PolicyFor([]Grant{
		{Bucket: "mine", Owner: true},
		{Bucket: "shared-ro", Access: ReadOnly},
		{Bucket: "shared-rw", Access: ReadWrite},
		{Bucket: "shared-rw", Access: ReadOnly}, // the stronger one stays
		{Bucket: "Bad.Name", Access: ReadWrite},
	})
	st := parsePolicy(t, doc)
	da, ds := st[len(st)-2], st[len(st)-1]
	if da.Effect != "Deny" || len(da.Action) != 1 || da.Action[0] != "admin:*" || ds.Effect != "Deny" || len(ds.Action) != 1 || ds.Action[0] != "sts:*" {
		t.Fatalf("no explicit deny of admin and STS: %+v %+v", da, ds)
	}
	for _, s := range st[:len(st)-2] {
		if s.Effect != "Allow" {
			t.Fatalf("unexpected %+v", s)
		}
		for _, a := range s.Action {
			if a == "s3:*" || !strings.HasPrefix(a, "s3:") {
				t.Fatalf("allows %s", a)
			}
		}
		for _, r := range s.Resource {
			if r == "arn:aws:s3:::*" {
				t.Fatal("allows every bucket")
			}
		}
	}
	st = st[:len(st)-2]
	if len(st) != 3 {
		t.Fatalf("statements: %s", doc)
	}
	all := string(doc)
	for _, never := range []string{"PutBucketPolicy", "PutBucketAcl", "PutObjectAcl", "CreateBucket", "DeleteBucket\"", "ListAllMyBuckets",
		"PutReplicationConfiguration", "PutBucketNotification", "PutObjectRetention", "PutObjectLegalHold", "PutBucketObjectLockConfiguration",
		"PutLifecycleConfiguration", "Bad.Name"} {
		if strings.Contains(all, never) {
			t.Errorf("policy allows %s: %s", never, all)
		}
	}
	find := func(bucket string) stmt {
		for _, s := range st {
			for _, r := range s.Resource {
				if r == "arn:aws:s3:::"+bucket {
					return s
				}
			}
		}
		t.Fatalf("no statement for %s", bucket)
		return stmt{}
	}
	has := func(s stmt, a string) bool {
		for _, x := range s.Action {
			if x == a {
				return true
			}
		}
		return false
	}
	ro, rw, own := find("shared-ro"), find("shared-rw"), find("mine")
	if has(ro, "s3:PutObject") || !has(ro, "s3:GetObject") || !has(ro, "s3:ListBucket") {
		t.Fatalf("read-only: %+v", ro)
	}
	if !has(rw, "s3:PutObject") || !has(rw, "s3:DeleteObject") || has(rw, "s3:PutBucketVersioning") {
		t.Fatalf("read-write: %+v", rw)
	}
	if !has(own, "s3:PutBucketVersioning") || !has(own, "s3:PutObject") {
		t.Fatalf("owner: %+v", own)
	}
	// Same grants, same bytes.
	if string(PolicyFor([]Grant{{Bucket: "b", Access: ReadOnly}, {Bucket: "a", Access: ReadOnly}})) !=
		string(PolicyFor([]Grant{{Bucket: "a", Access: ReadOnly}, {Bucket: "b", Access: ReadOnly}})) {
		t.Fatal("not deterministic")
	}
	none := parsePolicy(t, PolicyFor(nil))
	if len(none) != 3 || none[0].Effect != "Deny" || none[0].Action[0] != "s3:*" {
		t.Fatalf("empty policy: %+v", none)
	}
}

func TestAllocate(t *testing.T) {
	// No limit: no quotas.
	q := Allocate(0, []BucketUse{{"a", 10}, {"b", 20}})
	if q["a"] != 0 || q["b"] != 0 {
		t.Fatal(q)
	}
	// 100 limit, 30 used: each bucket may take all 70 left.
	q = Allocate(100, []BucketUse{{"a", 10}, {"b", 20}})
	if q["a"] != 80 || q["b"] != 90 {
		t.Fatal(q)
	}
	// Over the limit: frozen at what they use.
	q = Allocate(100, []BucketUse{{"a", 70}, {"b", 50}})
	if q["a"] != 70 || q["b"] != 50 {
		t.Fatal(q)
	}
	// Exactly at the limit, an empty bucket: 1 byte (never "none").
	q = Allocate(100, []BucketUse{{"a", 100}, {"b", 0}})
	if q["a"] != 100 || q["b"] != 1 {
		t.Fatal(q)
	}
	// Many buckets: the sum of headroom never exceeds the limit for any
	// single bucket's view.
	var many []BucketUse
	for i := 0; i < 100; i++ {
		many = append(many, BucketUse{Bucket: string(rune('a'+i%26)) + string(rune('a'+i/26)), Used: 1})
	}
	q = Allocate(1000, many)
	for _, v := range q {
		if v != 1000-99 {
			t.Fatalf("many: %d", v)
		}
	}
}

func TestNeedsUpdate(t *testing.T) {
	lim := int64(10 << 30)
	if NeedsUpdate(100, 100, 50, lim) {
		t.Fatal("same")
	}
	if !NeedsUpdate(0, 100, 50, lim) || !NeedsUpdate(100, 0, 50, lim) {
		t.Fatal("setting or clearing")
	}
	if NeedsUpdate(lim, lim-1000, 50, lim) {
		t.Fatal("tiny change")
	}
	if !NeedsUpdate(lim, lim-(32<<20), 50, lim) {
		t.Fatal("big change")
	}
	if !NeedsUpdate(lim, 50, 50, lim) || !NeedsUpdate(50, 60, 50, lim) {
		t.Fatal("freezing and thawing are exact")
	}
	if !Near(90, 100, 90) || Near(89, 100, 90) || Near(5, 0, 90) {
		t.Fatal("near")
	}
}

func TestSigV4KnownAnswer(t *testing.T) {
	// AWS's documented GET Object example (Signature Version 4, header).
	u, _ := url.Parse("https://examplebucket.s3.amazonaws.com/test.txt")
	r, _ := http.NewRequest("GET", u.String(), nil)
	r.Header.Set("Range", "bytes=0-9")
	c := Creds{AccessKey: "AKIAIOSFODNN7EXAMPLE", SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
	now, _ := time.Parse("20060102T150405Z", "20130524T000000Z")
	// The example signs range too; our signer signs host and x-amz-*, so
	// check the presign known answer instead, which has no extra headers.
	_ = r
	pu, _ := url.Parse("https://examplebucket.s3.amazonaws.com/test.txt")
	s, err := Presign("GET", pu, c, now, 86400*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	want := "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
	if !strings.Contains(s, "X-Amz-Signature="+want) {
		t.Fatalf("presign: %s", s)
	}
	if _, err := Presign("GET", pu, c, now, 8*24*time.Hour); err == nil {
		t.Fatal("over 7 days accepted")
	}
}

func TestSignedRequest(t *testing.T) {
	mk := func(raw string, auth string) *http.Request {
		r, _ := http.NewRequest("GET", raw, nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		return r
	}
	if SignedRequest(mk("https://h/b/k", "")) {
		t.Fatal("anonymous")
	}
	if SignedRequest(mk("https://h/b/k", "Bearer x")) {
		t.Fatal("bearer")
	}
	r := mk("https://h/b/k", "AWS4-HMAC-SHA256 Credential=HLABC/20240101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00")
	if !SignedRequest(r) || AccessKeyOf(r) != "HLABC" {
		t.Fatal("header")
	}
	r = mk("https://h/b/k?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=HLQ%2F20240101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=ab", "")
	if !SignedRequest(r) || AccessKeyOf(r) != "HLQ" {
		t.Fatal("query")
	}
	if SignedRequest(mk("https://h/b/k?X-Amz-Algorithm=AWS4-HMAC-SHA256", "")) {
		t.Fatal("partial query")
	}
	r = mk("https://h/b/k", "AWS HLV2:sig")
	if !SignedRequest(r) || AccessKeyOf(r) != "HLV2" {
		t.Fatal("v2")
	}
}

func TestEnvAndApplyCheck(t *testing.T) {
	e := Env("/mnt/tank/s3", []string{"s3.home.example.net"})
	for _, want := range []string{"RUSTFS_VOLUMES=/mnt/tank/s3/data", "RUSTFS_ADDRESS=127.0.0.1:44701", "RUSTFS_CONSOLE_ENABLE=false", "RUSTFS_SERVER_DOMAINS=s3.home.example.net"} {
		if !strings.Contains(e, want+"\n") {
			t.Errorf("env lacks %s:\n%s", want, e)
		}
	}
	if strings.Contains(e, "SECRET") || strings.Contains(e, "ACCESS_KEY") {
		t.Fatal("credentials in the env file")
	}
	good := ApplyArgs{Pool: "tank", Root: Creds{"hardyosrootABCDEFGHIJ", strings.Repeat("s", 48)}, Domains: []string{"s3.home.example.net"}}
	if err := good.Check(); err != nil {
		t.Fatal(err)
	}
	for _, mut := range []func(*ApplyArgs){
		func(a *ApplyArgs) { a.Pool = "rpool" },
		func(a *ApplyArgs) { a.Pool = "../x" },
		func(a *ApplyArgs) { a.QuotaBytes = 1000 },
		func(a *ApplyArgs) { a.Root.AccessKey = "short" },
		func(a *ApplyArgs) { a.Root.SecretKey = "has space and newline\n" + strings.Repeat("x", 40) },
		func(a *ApplyArgs) { a.Domains = []string{"evil\nRUSTFS_X=1"} },
	} {
		a := good
		a.Domains = append([]string(nil), good.Domains...)
		mut(&a)
		if a.Check() == nil {
			t.Errorf("accepted %+v", a)
		}
	}
}

func TestManifestCheck(t *testing.T) {
	m := Manifest{Format: 1, Buckets: []ManifestBucket{{Name: "abc", Owner: 1, Shares: []ManifestShare{{Principal: Principal{"user", "bob"}, Access: ReadOnly}}}}}
	if err := m.Check(); err != nil {
		t.Fatal(err)
	}
	m.Buckets = append(m.Buckets, m.Buckets[0])
	if m.Check() == nil {
		t.Fatal("duplicate accepted")
	}
	m.Buckets = []ManifestBucket{{Name: "../x"}}
	if m.Check() == nil {
		t.Fatal("bad name accepted")
	}
}

func TestFrontPath(t *testing.T) {
	ok := []string{"GET /", "HEAD /", "GET /bucket", "GET /bucket/", "PUT /bucket/a/b.txt", "GET /bucket/a/b/?list-type=2", "POST /bucket/key?uploads",
		"GET /bucket/with%20space.txt", "DELETE /bucket/x"}
	bad := []string{"POST /", "PUT /", "GET /rustfs/admin/v3/list-users", "GET /minio/admin/v3/info", "POST /rustfs/rpc/x", "GET /iceberg/v1/config",
		"GET /_iceberg/v1/config", "GET /health/ready", "GET /minio/health/live", "GET /v1/AUTH_abc/photos", "GET /profile/cpu", "GET /version",
		"GET /license", "GET /node_service.NodeService/Ping", "GET /favicon.ico", "GET /%72ustfs/admin/v3/info", "GET /bucket%2F..%2Frustfs/admin",
		"GET /bucket/../rustfs/admin/v3/info", "GET /bucket/./x", "GET /bucket//x", "GET /bucket/a//b", "GET /Bucket/x",
		"GET /bucket?Action=AssumeRole", "POST /bucket?action=AssumeRoleWithWebIdentity", "GET /bucket/a%5Cb"}
	mk := func(line string) *http.Request {
		m, target, _ := strings.Cut(line, " ")
		r := httptest.NewRequest(m, "http://h"+target, nil)
		return r
	}
	for _, l := range ok {
		if err := FrontPath(mk(l), nil); err != nil {
			t.Errorf("%s refused: %v", l, err)
		}
	}
	for _, l := range bad {
		if FrontPath(mk(l), nil) == nil {
			t.Errorf("%s accepted", l)
		}
	}
	// Virtual-host style (published).
	dom := []string{"s3.home.example.net"}
	vh := func(m, host, target string) *http.Request {
		r := httptest.NewRequest(m, "http://"+host+target, nil)
		return r
	}
	del := vh("POST", "photos.s3.home.example.net", "/?delete")
	del.Header.Set("Content-Type", "application/xml")
	for _, r := range []*http.Request{del, vh("GET", "photos.s3.home.example.net", "/a/b.jpg"), vh("PUT", "photos.S3.home.example.net:443", "/"),
		vh("DELETE", "photos.s3.home.example.net", "/"), vh("GET", "s3.home.example.net", "/photos/x")} {
		if err := FrontPath(r, dom); err != nil {
			t.Errorf("%s %s%s refused: %v", r.Method, r.Host, r.URL.Path, err)
		}
	}
	for _, r := range []*http.Request{vh("GET", "rustfs.s3.home.example.net", "/admin/v3/info"), vh("GET", "a.b.s3.home.example.net", "/x"),
		vh("GET", "photos.s3.home.example.net", "/../x"), vh("GET", "photos.s3.home.example.net", "/?Action=AssumeRole"),
		vh("PUT", "s3.home.example.net", "/"), func() *http.Request {
			r := vh("POST", "photos.s3.home.example.net", "/")
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return r
		}()} {
		if FrontPath(r, dom) == nil {
			t.Errorf("%s %s%s accepted", r.Method, r.Host, r.URL.Path)
		}
	}
}
