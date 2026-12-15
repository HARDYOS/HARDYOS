package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/priv"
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
	s := New(Config{DB: db, Priv: priv.NewClient(filepath.Join(t.TempDir(), "none.sock")), S3Endpoint: up.URL, Insecure: true})
	if s.s3 == nil {
		t.Fatal("no S3 service")
	}
	if err := (&manage.Store{DB: db}).SaveSettings(ctx, manage.Settings{Enabled: true, Pool: "tank", Published: true, MaxBuckets: 100}); err != nil {
		t.Fatal(err)
	}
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
