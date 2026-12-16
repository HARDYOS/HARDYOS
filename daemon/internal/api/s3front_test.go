package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/priv"
	"github.com/hardyos/hardyos/daemon/internal/publish"
	"github.com/hardyos/hardyos/daemon/internal/s3/manage"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

const sigHeader = "AWS4-HMAC-SHA256 Credential=HLABCDEFGHIJKLMNOPQR/20261214/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00"

type upstreamLog struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (u *upstreamLog) n() int { u.mu.Lock(); defer u.mu.Unlock(); return len(u.reqs) }

func newS3FrontServer(t *testing.T, status int, body string) (*Server, *upstreamLog) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "s3.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	log := &upstreamLog{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.mu.Lock()
		log.reqs = append(log.reqs, r.Clone(context.Background()))
		log.mu.Unlock()
		w.Header().Set("Set-Cookie", "evil=1")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(up.Close)
	pub := &publish.Publisher{Store: &publish.Store{DB: db, Sealer: &publish.Sealer{KeyFile: filepath.Join(t.TempDir(), "k", "hardyd.key")}}}
	if _, err := pub.Store.Save(ctx, publish.Settings{BaseDomain: "home.example.net"}); err != nil {
		t.Fatal(err)
	}
	s := New(Config{DB: db, Priv: priv.NewClient(filepath.Join(t.TempDir(), "none.sock")), S3Endpoint: up.URL, Insecure: true, Remote: pub,
		PublicHost: func() string { return "nas.home.example.net" }})
	if s.s3 == nil {
		t.Fatal("no S3 service")
	}
	if err := (&manage.Store{DB: db}).SaveSettings(ctx, manage.Settings{Enabled: true, Pool: "tank", Published: true, MaxBuckets: 100}); err != nil {
		t.Fatal(err)
	}
	s.s3.SetReady(true)
	return s, log
}

func s3Req(method, target, auth string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.Host = "s3.home.example.net"
	r.RemoteAddr = "198.51.100.7:4000"
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	return r
}

// Decision 584: only signed requests reach RustFS; hardyd's and the
// client's own headers don't.
func TestS3FrontOnlySignedRequests(t *testing.T) {
	s, up := newS3FrontServer(t, 200, "ok")
	for _, c := range []struct {
		name string
		r    *http.Request
	}{
		{"anonymous", s3Req("GET", "/bucket/key", "")},
		{"bearer", s3Req("GET", "/bucket/key", "Bearer abc")},
		{"half a presign", s3Req("GET", "/bucket/key?X-Amz-Algorithm=AWS4-HMAC-SHA256", "")},
		{"options (CORS preflight)", s3Req("OPTIONS", "/bucket/key", sigHeader)},
	} {
		w := httptest.NewRecorder()
		s.serveS3Front(w, c.r, true)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", c.name, w.Code)
		}
	}
	form := s3Req("POST", "/bucket", sigHeader)
	form.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	w := httptest.NewRecorder()
	s.serveS3Front(w, form, true)
	if w.Code != http.StatusForbidden {
		t.Errorf("form upload: %d", w.Code)
	}
	if up.n() != 0 {
		t.Fatalf("%d requests reached RustFS", up.n())
	}

	r := s3Req("GET", "/bucket/key", sigHeader)
	r.Header.Set("Cookie", "__Host-hardyos_session=secret")
	r.Header.Set("X-Forwarded-For", "10.0.0.1")
	r.Header.Set("X-Real-Ip", "10.0.0.1")
	w = httptest.NewRecorder()
	s.serveS3Front(w, r, true)
	if w.Code != 200 || up.n() != 1 {
		t.Fatalf("signed: %d, %d upstream", w.Code, up.n())
	}
	got := up.reqs[0]
	if got.Host != "s3.home.example.net" {
		t.Errorf("host changed to %q (it's signed)", got.Host)
	}
	for _, h := range []string{"Cookie", "X-Forwarded-For", "X-Real-Ip"} {
		if got.Header.Get(h) != "" {
			t.Errorf("%s passed on: %q", h, got.Header.Get(h))
		}
	}
	if got.Header.Get("Authorization") != sigHeader {
		t.Error("the signature wasn't passed on")
	}
	if w.Header().Get("Set-Cookie") != "" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "sandbox") || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("answer headers: %v", w.Header())
	}
	// A presigned link is a signed request too.
	w = httptest.NewRecorder()
	s.serveS3Front(w, s3Req("GET", "/bucket/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=HLX%2F20261214%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=ab", ""), true)
	if w.Code != 200 {
		t.Fatalf("presigned: %d", w.Code)
	}
}

func TestS3FrontPublishedOnlyWhenOn(t *testing.T) {
	s, up := newS3FrontServer(t, 200, "ok")
	if err := s.s3.Store.SaveSettings(context.Background(), manage.Settings{Enabled: true, Pool: "tank", MaxBuckets: 100}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.serveS3Front(w, s3Req("GET", "/bucket/key", sigHeader), true)
	if w.Code != http.StatusServiceUnavailable || up.n() != 0 {
		t.Fatalf("not published, through the gateway: %d", w.Code)
	}
	// From outside without the gateway (the 44700 listener or s3.<base>
	// on 443): the home network and NetBird only.
	w = httptest.NewRecorder()
	r := s3Req("GET", "/bucket/key", sigHeader)
	r.RemoteAddr = "203.0.113.9:5000"
	s.serveS3Front(w, r, false)
	if w.Code != http.StatusForbidden || up.n() != 0 {
		t.Fatalf("from outside: %d", w.Code)
	}
}

// Refused signatures slow an address down: after 30 in 10 minutes from
// outside, nothing more from it reaches RustFS for 15 minutes.
func TestS3FrontRefusedSignaturesBlock(t *testing.T) {
	s, up := newS3FrontServer(t, 403, `<?xml version="1.0"?><Error><Code>SignatureDoesNotMatch</Code><Message>no</Message></Error>`)
	for i := 0; i < s3FailsPublic; i++ {
		w := httptest.NewRecorder()
		s.serveS3Front(w, s3Req("GET", "/bucket/key", sigHeader), true)
		if w.Code != http.StatusForbidden {
			t.Fatalf("try %d: %d", i, w.Code)
		}
		if !strings.Contains(w.Body.String(), "SignatureDoesNotMatch") {
			t.Fatalf("RustFS's answer changed: %s", w.Body.String())
		}
	}
	n := up.n()
	w := httptest.NewRecorder()
	s.serveS3Front(w, s3Req("GET", "/bucket/key", sigHeader), true)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "SlowDown") || up.n() != n {
		t.Fatalf("after %d refusals: %d %s", s3FailsPublic, w.Code, w.Body.String())
	}
	// Another address isn't affected.
	r := s3Req("GET", "/bucket/key", sigHeader)
	r.RemoteAddr = "198.51.100.8:4000"
	w = httptest.NewRecorder()
	s.serveS3Front(w, r, true)
	if w.Code != http.StatusForbidden || up.n() != n+1 {
		t.Fatalf("another address: %d", w.Code)
	}
}

// Security review of #63, H2: a signature header doesn't open RustFS's own
// routes or STS; only bucket and object requests are passed on.
// Security re-review of #63, H-1: no virtual-host addressing. Only the
// endpoint's own names reach RustFS; RustFS's routes behind any other host
// (a bucket-looking label included) never do, also right after the base
// domain changed.
func TestS3FrontHostsAndRoutes(t *testing.T) {
	s, up := newS3FrontServer(t, 200, "ok")
	s.inside.lanFor = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")} }
	s.inside.at = time.Time{}
	ctx := context.Background()
	routes := []string{"/rustfs/admin/v3/info", "/minio/admin/v3/info", "/rustfs/rpc/x", "/iceberg/v1/config", "/health/ready",
		"/profile/cpu", "/version", "/license", "/", "/bucket/key"}
	for _, host := range []string{"x.s3.home.example.net", "bucket.s3.home.example.net:443", "s3.other.example", "rustfs.s3.home.example.net", "evil.example"} {
		for _, target := range routes {
			for _, public := range []bool{true, false} {
				r := s3Req("GET", target, sigHeader)
				r.Host = host
				if !public {
					r.RemoteAddr = "192.168.1.20:4000"
				}
				w := httptest.NewRecorder()
				s.serveS3Front(w, r, public)
				if w.Code < 400 {
					t.Errorf("%s%s (public %v): %d", host, target, public, w.Code)
				}
			}
		}
	}
	if up.n() != 0 {
		t.Fatalf("%d requests reached RustFS", up.n())
	}
	// The endpoint's own names, path style.
	for _, c := range []struct {
		host   string
		public bool
	}{{"s3.home.example.net", true}, {"S3.Home.Example.Net:443", true}, {"s3.home.example.net", false}, {"nas.home.example.net:44700", false}, {"192.168.1.10:44700", false}} {
		r := s3Req("GET", "/bucket/key", sigHeader)
		r.Host = c.host
		if !c.public {
			r.RemoteAddr = "192.168.1.20:4000"
		}
		w := httptest.NewRecorder()
		s.serveS3Front(w, r, c.public)
		if w.Code != 200 {
			t.Errorf("%s (public %v): %d", c.host, c.public, w.Code)
		}
	}
	// RustFS's routes on the endpoint's own name are refused too.
	n := up.n()
	for _, target := range routes[:8] {
		w := httptest.NewRecorder()
		s.serveS3Front(w, s3Req("GET", target, sigHeader), true)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", target, w.Code)
		}
	}
	// The base domain changes (RustFS not applied again yet): the old
	// name stops at once, the new one works.
	if _, err := s.cfg.Remote.Store.Save(ctx, publish.Settings{BaseDomain: "new.example.net"}); err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]int{"s3.home.example.net": http.StatusBadRequest, "x.s3.new.example.net": http.StatusBadRequest, "s3.new.example.net": 200} {
		r := s3Req("GET", "/bucket/key", sigHeader)
		r.Host = host
		w := httptest.NewRecorder()
		s.serveS3Front(w, r, true)
		if w.Code != want {
			t.Errorf("after the change, %s: %d", host, w.Code)
		}
	}
	if up.n() != n+1 {
		t.Fatalf("%d requests reached RustFS", up.n()-n)
	}
}

func TestS3FrontOnlyS3Paths(t *testing.T) {
	s, up := newS3FrontServer(t, 200, "ok")
	for _, target := range []string{"/rustfs/admin/v3/list-users", "/minio/admin/v3/info", "/rustfs/rpc/read_file", "/iceberg/v1/config",
		"/health/ready", "/minio/health/live", "/v1/AUTH_test/photos", "/profile/cpu", "/?Action=AssumeRole&Version=2011-06-15",
		"/bucket?Action=AssumeRoleWithWebIdentity", "/bucket%2F..%2Frustfs/admin/v3/info", "/bucket/../rustfs/admin/v3/info"} {
		for _, auth := range []string{sigHeader, "AWS4-HMAC-SHA256 x"} {
			w := httptest.NewRecorder()
			s.serveS3Front(w, s3Req("GET", target, auth), true)
			if w.Code != http.StatusForbidden {
				t.Errorf("%s: %d", target, w.Code)
			}
		}
	}
	w := httptest.NewRecorder()
	s.serveS3Front(w, s3Req("POST", "/", sigHeader), true)
	if w.Code != http.StatusForbidden {
		t.Errorf("POST /: %d", w.Code)
	}
	if up.n() != 0 {
		t.Fatalf("%d requests reached RustFS", up.n())
	}
	w = httptest.NewRecorder()
	s.serveS3Front(w, s3Req("GET", "/", sigHeader), true)
	if w.Code != 200 || up.n() != 1 {
		t.Fatalf("ListBuckets: %d", w.Code)
	}
}

// Security review of #63, M1: until a reconcile has brought RustFS in
// step, nothing reaches it.
func TestS3FrontClosedUntilReady(t *testing.T) {
	s, up := newS3FrontServer(t, 200, "ok")
	s.s3.SetReady(false)
	w := httptest.NewRecorder()
	s.serveS3Front(w, s3Req("GET", "/bucket/key", sigHeader), true)
	if w.Code != http.StatusServiceUnavailable || up.n() != 0 {
		t.Fatalf("not ready: %d", w.Code)
	}
}

// RustFS answers a malformed SigV4 header with AccessDenied: that counts
// as a refused signature too (review of #63, M3).
func TestS3FrontMalformedSigV4Counts(t *testing.T) {
	s, _ := newS3FrontServer(t, 403, `<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>Invalid SigV4 authorization header</Message></Error>`)
	for i := 0; i < s3FailsPublic; i++ {
		s.serveS3Front(httptest.NewRecorder(), s3Req("GET", "/bucket/key", sigHeader), true)
	}
	w := httptest.NewRecorder()
	s.serveS3Front(w, s3Req("GET", "/bucket/key", sigHeader), true)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("after %d malformed signatures: %d", s3FailsPublic, w.Code)
	}
	if s3RefusedSignature([]byte(`<Error><Code>AccessDenied</Code><Message>Access Denied.</Message></Error>`)) {
		t.Fatal("a policy refusal counted as a refused signature")
	}
}

func TestS3LimiterCapAndInFlight(t *testing.T) {
	l := newS3Limiter()
	for i := 0; i < s3MaxAddresses+500; i++ {
		l.allow(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), true)
	}
	if len(l.addrs) > s3MaxAddresses || l.lru.Len() != len(l.addrs) {
		t.Fatalf("%d addresses remembered", len(l.addrs))
	}
	for i := 0; i < s3InFlightLimit; i++ {
		if !l.enter("192.0.2.9") {
			t.Fatalf("request %d refused", i)
		}
	}
	if l.enter("192.0.2.9") {
		t.Fatal("more than the in-flight limit")
	}
	l.leave("192.0.2.9")
	if !l.enter("192.0.2.9") {
		t.Fatal("not let in after one finished")
	}
}

func TestS3ConnCap(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cl := &s3ConnCap{Listener: ln, per: map[string]int{}}
	defer cl.Close()
	accepted := make(chan net.Conn, s3ConnsPerAddr+1)
	go func() {
		for {
			c, err := cl.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var dials []net.Conn
	for i := 0; i < s3ConnsPerAddr+1; i++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		dials = append(dials, c)
	}
	defer func() {
		for _, c := range dials {
			c.Close()
		}
	}()
	var got []net.Conn
	for len(got) < s3ConnsPerAddr {
		got = append(got, <-accepted)
	}
	select {
	case <-accepted:
		t.Fatal("more connections than the cap")
	case <-time.After(200 * time.Millisecond):
	}
	got[0].Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case x := <-accepted:
		x.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("not accepted after one closed")
	}
	for _, x := range got[1:] {
		x.Close()
	}
}

func TestS3LimiterRate(t *testing.T) {
	l := newS3Limiter()
	ok := 0
	for i := 0; i < int(s3BurstPublic)+50; i++ {
		if a, _ := l.allow("192.0.2.1", true); a {
			ok++
		}
	}
	if ok < int(s3BurstPublic) || ok > int(s3BurstPublic)+5 {
		t.Fatalf("burst allowed %d", ok)
	}
	// IPv6 addresses count by their /64.
	if s3LimitKey("2001:db8::1") != s3LimitKey("2001:db8::ffff") || s3LimitKey("2001:db8:0:1::1") == s3LimitKey("2001:db8::1") {
		t.Fatal("/64 keys")
	}
}

func TestS3Published(t *testing.T) {
	s, _ := newS3FrontServer(t, 200, "")
	if !s3Published(context.Background(), s.cfg.DB) {
		t.Fatal("on and published")
	}
	_ = s.s3.Store.SaveSettings(context.Background(), manage.Settings{Enabled: false, Published: true, MaxBuckets: 100})
	if s3Published(context.Background(), s.cfg.DB) {
		t.Fatal("published while off")
	}
}

// Security review of #63, H1: a suspended domain account stays inactive
// for S3 storage across restarts (it's in the database, not in memory).
func TestS3SuspensionPersists(t *testing.T) {
	s, _ := newS3FrontServer(t, 200, "")
	ctx := context.Background()
	u, err := s.users.Create(ctx, auth.NewUser{Username: "dave", Role: auth.RoleUser, Password: "correct horse battery d"})
	if err != nil {
		t.Fatal(err)
	}
	s.s3MarkGone(ctx, u.ID)
	// A new server on the same database (a restart).
	s2 := New(Config{DB: s.cfg.DB, Priv: s.cfg.Priv, S3Endpoint: s.cfg.S3Endpoint, Insecure: true})
	list, err := s3Accounts{s2}.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		if a.ID == u.ID && a.Active {
			t.Fatal("suspended account active after a restart")
		}
	}
}

// Security re-review of #63, L-f: when starting RustFS again keeps
// failing (root refused, RustFS down), hardyd backs off instead of
// restarting it every pass.
func TestS3AutoResumeBacksOff(t *testing.T) {
	s, _ := newS3FrontServer(t, 200, "ok")
	ctx := context.Background()
	if _, err := s.s3AutoResume(ctx); err == nil {
		t.Fatal("resume worked without root")
	}
	s.s3run.mu.Lock()
	fails, next := s.s3run.resumeFails, s.s3run.resumeNext
	s.s3run.mu.Unlock()
	if fails != 1 || time.Until(next) < 50*time.Second {
		t.Fatalf("no back-off: %d %v", fails, time.Until(next))
	}
	if _, err := s.s3AutoResume(ctx); err == nil || !strings.Contains(err.Error(), "starting RustFS again in") {
		t.Fatalf("tried again at once: %v", err)
	}
	s.s3run.mu.Lock()
	if s.s3run.resumeFails != 1 {
		t.Fatalf("counted a skipped try: %d", s.s3run.resumeFails)
	}
	// Later failures wait longer, up to 30 minutes.
	s.s3run.resumeNext = time.Time{}
	s.s3run.resumeFails = 9
	s.s3run.mu.Unlock()
	_, _ = s.s3AutoResume(ctx)
	s.s3run.mu.Lock()
	defer s.s3run.mu.Unlock()
	if w := time.Until(s.s3run.resumeNext); w > 30*time.Minute || w < 29*time.Minute {
		t.Fatalf("wait %v", w)
	}
}

// Third review of #63, L-4: the per-network limiter is for requests from
// outside only; at home, refused signatures from many devices on one /24
// don't block the others.
func TestS3FrontNetworkLimitPublicOnly(t *testing.T) {
	s, _ := newS3FrontServer(t, 403, `<?xml version="1.0"?><Error><Code>SignatureDoesNotMatch</Code><Message>no</Message></Error>`)
	s.inside.lanFor = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")} }
	s.inside.at = time.Time{}
	// 20 home devices, each just under its own limit: 20x99 refusals,
	// more than the network limit would allow.
	for d := 2; d < 22; d++ {
		for i := 0; i < s3FailsHome-1; i++ {
			r := s3Req("GET", "/bucket/key", sigHeader)
			r.Host = "nas.home.example.net:44700"
			r.RemoteAddr = fmt.Sprintf("192.168.1.%d:4000", d)
			w := httptest.NewRecorder()
			s.serveS3Front(w, r, false)
			if w.Code != http.StatusForbidden {
				t.Fatalf("device %d try %d: %d %s", d, i, w.Code, w.Body.String())
			}
		}
	}
	// From outside, rotating addresses in one /24 is blocked as a network.
	blocked := false
	for i := 0; i < s3FailsPublic*10+5 && !blocked; i++ {
		r := s3Req("GET", "/bucket/key", sigHeader)
		r.RemoteAddr = fmt.Sprintf("198.51.100.%d:4000", 1+i%200)
		w := httptest.NewRecorder()
		s.serveS3Front(w, r, true)
		blocked = w.Code == http.StatusServiceUnavailable
	}
	if !blocked {
		t.Fatal("rotating addresses from outside weren't blocked")
	}
}
