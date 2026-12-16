package api

// S3 storage's endpoint (decision 584). RustFS listens on 127.0.0.1 only;
// hardyd is in front of it on three ways in:
//
//   - port 44700 on every address, TLS with the desktop's certificate,
//     taking requests from the home network and NetBird only;
//   - s3.<base> on hardyd's 443 while hostnames are on (home only too);
//   - s3.<base> through Remote Access (NetBird's proxy, then the app
//     gateway), public with nothing in front, when an administrator
//     publishes it.
//
// There's no HardlineOS sign-in in front of S3: clients sign every
// request. hardyd passes on only requests that carry a signature (header
// or presigned query), never anonymous ones or browser form uploads, and
// only S3 paths: the bucket (path style, or the host's first label while
// published) must be a valid bucket name, which keeps RustFS's own routes
// (admin, RPC, Iceberg, health, Swift) out, and STS is refused
// (s3.FrontPath, security review of #63, H2). It slows down addresses
// whose signatures RustFS keeps refusing, caps each address's connections
// and requests in flight, and stays closed (503) until a reconcile has
// brought RustFS in step after a (re)start. RustFS checks every signature
// itself; ListBuckets lists only what the key's owner may use (RustFS
// filters it by policy; checked in CI).

import (
	"bytes"
	"container/list"
	"context"
	"crypto/tls"
	"encoding/xml"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/s3"
	"github.com/hardyos/hardyos/daemon/internal/s3/manage"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

// s3Front is the endpoint's listener, proxy and limits.
type s3Front struct {
	s    *Server
	opts S3Options

	mu   sync.Mutex
	addr string
	srv  *http.Server

	proxy *httputil.ReverseProxy
	lim   *s3Limiter
}

func newS3Front(s *Server) *s3Front {
	f := &s3Front{s: s, lim: newS3Limiter()}
	f.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			target, _ := url.Parse(f.target())
			pr.SetURL(target)
			// The Host the client signed stays (SigV4 signs it).
			pr.Out.Host = pr.In.Host
			h := pr.Out.Header
			for _, k := range []string{"Cookie", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip"} {
				h.Del(k)
			}
		},
		ModifyResponse: f.modify,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s3ErrorXML(w, http.StatusServiceUnavailable, "ServiceUnavailable", "S3 storage isn't answering right now")
		},
		ErrorLog:      log.New(io.Discard, "", 0),
		FlushInterval: -1,
	}
	return f
}

func (f *s3Front) target() string {
	if f.s.cfg.S3Endpoint != "" {
		return f.s.cfg.S3Endpoint
	}
	return "http://" + s3.InternalAddr
}

// listen makes the endpoint listen at addr ("" stops it).
func (f *s3Front) listen(addr string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.addr == addr && (addr == "" || f.srv != nil) {
		return
	}
	if f.srv != nil {
		_ = f.srv.Close()
		f.srv, f.addr = nil, ""
	}
	if addr == "" || f.opts.TLS == nil {
		return
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		f.s.log.Warn("s3 endpoint", "addr", addr, "err", err)
		return
	}
	cfg := f.opts.TLS.Clone()
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f.s.serveS3Front(w, r, false)
		}),
		ReadHeaderTimeout: 15 * time.Second,
		// A whole request or answer may take an hour (a 5 GiB part on a
		// slow link); nothing is held open longer.
		ReadTimeout:    s3IOTimeout,
		WriteTimeout:   s3IOTimeout,
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 64 << 10,
		ErrorLog:       log.New(io.Discard, "", 0),
	}
	f.srv, f.addr = srv, addr
	go func() { _ = srv.Serve(tls.NewListener(&s3ConnCap{Listener: ln, per: map[string]int{}}, cfg)) }()
}

// Connection and request limits per address.
const (
	s3IOTimeout     = time.Hour
	s3ConnsPerAddr  = 64
	s3InFlightLimit = 64
)

// s3ConnCap refuses an address's connections beyond s3ConnsPerAddr (the
// endpoint's own listener; through the app gateway the gateway's limits
// apply).
type s3ConnCap struct {
	net.Listener
	mu  sync.Mutex
	per map[string]int
}

func (l *s3ConnCap) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		k := ""
		if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
			k = s3LimitKey(a.IP.String())
		}
		l.mu.Lock()
		if l.per[k] >= s3ConnsPerAddr {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		l.per[k]++
		l.mu.Unlock()
		return &s3Conn{Conn: c, done: func() {
			l.mu.Lock()
			if l.per[k]--; l.per[k] <= 0 {
				delete(l.per, k)
			}
			l.mu.Unlock()
		}}, nil
	}
}

type s3Conn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *s3Conn) Close() error {
	c.once.Do(c.done)
	return c.Conn.Close()
}

// s3ErrorXML writes an S3-style error.
func s3ErrorXML(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n<Error><Code>" + s3.XMLEscape(code) + "</Code><Message>" + s3.XMLEscape(msg) + "</Message></Error>"))
}

// serveS3Front handles one request to the endpoint. public: through the
// app gateway (published); otherwise the client must be at home.
func (s *Server) serveS3Front(w http.ResponseWriter, r *http.Request, public bool) {
	f := s.s3run.front
	if s.s3 == nil || f == nil {
		s3ErrorXML(w, http.StatusNotFound, "NotFound", "S3 storage isn't here")
		return
	}
	h := w.Header()
	// Nothing an object holds runs as a page on this origin, and no
	// browser guesses a type (presigned links opened in a browser).
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	if !public && s.notHome(r) {
		s3ErrorXML(w, http.StatusForbidden, "AccessDenied", "S3 storage takes requests from the home network and NetBird; ask an administrator to publish it")
		return
	}
	ctx := r.Context()
	st, err := s.s3.Store.Settings(ctx)
	if err != nil || !st.Enabled || (public && !st.Published) {
		s3ErrorXML(w, http.StatusServiceUnavailable, "ServiceUnavailable", "S3 storage is off")
		return
	}
	if !s.s3.Ready() {
		// RustFS was (re)started and isn't in step with the records yet
		// (keys revoked since a restored copy was made must not work).
		h.Set("Retry-After", "30")
		s3ErrorXML(w, http.StatusServiceUnavailable, "ServiceUnavailable", "S3 storage is starting; try again in a minute")
		return
	}
	ip := s.clientIP(r)
	if ok, wait := f.lim.allow(ip, public); !ok {
		h.Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		s3ErrorXML(w, http.StatusServiceUnavailable, "SlowDown", "too many requests or refused signatures from this address; try again later")
		return
	}
	if !f.lim.enter(ip) {
		h.Set("Retry-After", "1")
		s3ErrorXML(w, http.StatusServiceUnavailable, "SlowDown", "too many requests in progress from this address")
		return
	}
	defer f.lim.leave(ip)
	if r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		// Browser form uploads carry their signature in the body.
		s3ErrorXML(w, http.StatusForbidden, "AccessDenied", "form uploads aren't accepted here")
		return
	}
	if r.Method == http.MethodOptions {
		// No cross-origin use from browsers (no CORS is ever approved).
		s3ErrorXML(w, http.StatusForbidden, "AccessDenied", "cross-origin requests aren't accepted")
		return
	}
	if !s3.SignedRequest(r) {
		s3ErrorXML(w, http.StatusForbidden, "AccessDenied", "S3 storage takes signed requests only")
		return
	}
	if err := s3.FrontPath(r, s.s3Domains(ctx, st)); err != nil {
		s3ErrorXML(w, http.StatusForbidden, "AccessDenied", "S3 storage takes bucket and object requests only")
		return
	}
	r = r.WithContext(context.WithValue(ctx, s3FrontKey{}, &s3FrontInfo{ip: ip, public: public}))
	f.proxy.ServeHTTP(w, r)
}

type s3FrontKey struct{}

type s3FrontInfo struct {
	ip     string
	public bool
}

// s3Code reads an S3 error's code.
func s3Code(b []byte) string {
	var x struct {
		Code string `xml:"Code"`
	}
	_ = xml.Unmarshal(b, &x)
	return x.Code
}

// modify counts refused signatures per address (the limiter slows them
// down) and keeps RustFS's own headers out that could set cookies.
func (f *s3Front) modify(res *http.Response) error {
	res.Header.Del("Set-Cookie")
	info, _ := res.Request.Context().Value(s3FrontKey{}).(*s3FrontInfo)
	if info == nil || (res.StatusCode != http.StatusForbidden && res.StatusCode != http.StatusBadRequest) {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	res.Body.Close()
	res.Body = io.NopCloser(bytes.NewReader(b))
	res.ContentLength = int64(len(b))
	res.Header.Del("Content-Length")
	if s3RefusedSignature(b) {
		f.lim.fail(info.ip, info.public)
	}
	return nil
}

// s3RefusedSignature reports whether an S3 error says the request's
// signature or credentials were refused (RustFS answers a malformed SigV4
// header with AccessDenied "Invalid SigV4 authorization header").
func s3RefusedSignature(b []byte) bool {
	var x struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	_ = xml.Unmarshal(b, &x)
	switch x.Code {
	case "InvalidAccessKeyId", "SignatureDoesNotMatch", "AuthorizationHeaderMalformed", "AuthorizationQueryParametersError", "ExpiredToken", "InvalidToken":
		return true
	case "AccessDenied":
		m := strings.ToLower(x.Message)
		return strings.Contains(m, "sigv4") || strings.Contains(m, "signature") || strings.Contains(m, "authorization header")
	}
	return false
}

// s3Limiter: per address, a request rate (token bucket), requests in
// flight and refused signatures (at most 30 in 10 minutes from outside,
// 100 from home, then 15 minutes of SlowDown). At most s3MaxAddresses are
// remembered: the least recently seen ones with nothing in flight are
// forgotten first, so the map's size is a hard cap.
type s3Limiter struct {
	mu    sync.Mutex
	addrs map[string]*list.Element
	lru   *list.List // of *s3Addr, most recently seen first
	now   func() time.Time
}

type s3Addr struct {
	key      string
	tokens   float64
	last     time.Time
	fails    []time.Time
	blocked  time.Time
	inFlight int
}

func newS3Limiter() *s3Limiter {
	return &s3Limiter{addrs: map[string]*list.Element{}, lru: list.New(), now: time.Now}
}

// Limits.
const (
	s3RatePublic   = 50.0  // requests per second from outside
	s3BurstPublic  = 200.0 //
	s3RateHome     = 500.0
	s3BurstHome    = 2000.0
	s3FailsPublic  = 30
	s3FailsHome    = 100
	s3FailWindow   = 10 * time.Minute
	s3BlockFor     = 15 * time.Minute
	s3MaxAddresses = 20000
)

// key is the address, IPv6 by its /64.
func s3LimitKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

func (l *s3Limiter) get(ip string) *s3Addr {
	k := s3LimitKey(ip)
	if e := l.addrs[k]; e != nil {
		l.lru.MoveToFront(e)
		return e.Value.(*s3Addr)
	}
	for e := l.lru.Back(); e != nil && len(l.addrs) >= s3MaxAddresses; {
		prev := e.Prev()
		if a := e.Value.(*s3Addr); a.inFlight == 0 {
			l.lru.Remove(e)
			delete(l.addrs, a.key)
		}
		e = prev
	}
	a := &s3Addr{key: k, tokens: -1}
	l.addrs[k] = l.lru.PushFront(a)
	return a
}

func (l *s3Limiter) allow(ip string, public bool) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	a := l.get(ip)
	if now.Before(a.blocked) {
		return false, a.blocked.Sub(now)
	}
	rate, burst := s3RateHome, s3BurstHome
	if public {
		rate, burst = s3RatePublic, s3BurstPublic
	}
	if a.tokens < 0 {
		a.tokens, a.last = burst, now
	}
	a.tokens = min(burst, a.tokens+now.Sub(a.last).Seconds()*rate)
	a.last = now
	if a.tokens < 1 {
		return false, time.Second
	}
	a.tokens--
	return true, 0
}

// enter counts a request in flight (false: the address has too many).
func (l *s3Limiter) enter(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.get(ip)
	if a.inFlight >= s3InFlightLimit {
		return false
	}
	a.inFlight++
	return true
}

func (l *s3Limiter) leave(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.addrs[s3LimitKey(ip)]; e != nil {
		if a := e.Value.(*s3Addr); a.inFlight > 0 {
			a.inFlight--
		}
	}
}

func (l *s3Limiter) fail(ip string, public bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	a := l.get(ip)
	keep := a.fails[:0]
	for _, t := range a.fails {
		if now.Sub(t) < s3FailWindow {
			keep = append(keep, t)
		}
	}
	a.fails = append(keep, now)
	max := s3FailsHome
	if public {
		max = s3FailsPublic
	}
	if len(a.fails) >= max {
		a.blocked = now.Add(s3BlockFor)
		a.fails = nil
	}
}

// s3Published reports whether S3 storage is on and published (Remote
// Access's sync input).
func s3Published(ctx context.Context, db *store.DB) bool {
	if db == nil {
		return false
	}
	st, err := (&manage.Store{DB: db}).Settings(ctx)
	return err == nil && st.Enabled && st.Published
}
