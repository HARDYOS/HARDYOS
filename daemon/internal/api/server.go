// Package api implements hardyd's HTTP API and serves the web desktop.
package api

import (
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/appstore"
	"github.com/hardyos/hardyos/daemon/internal/audit"
	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/backups"
	"github.com/hardyos/hardyos/daemon/internal/clientip"
	"github.com/hardyos/hardyos/daemon/internal/cloudbackups"
	"github.com/hardyos/hardyos/daemon/internal/cluster/ha"
	"github.com/hardyos/hardyos/daemon/internal/docsign"
	"github.com/hardyos/hardyos/daemon/internal/events"
	"github.com/hardyos/hardyos/daemon/internal/files"
	"github.com/hardyos/hardyos/daemon/internal/hostnames"
	"github.com/hardyos/hardyos/daemon/internal/installer"
	"github.com/hardyos/hardyos/daemon/internal/jobs"
	"github.com/hardyos/hardyos/daemon/internal/mail/manage"
	"github.com/hardyos/hardyos/daemon/internal/metrics"
	"github.com/hardyos/hardyos/daemon/internal/monitor"
	"github.com/hardyos/hardyos/daemon/internal/notify"
	"github.com/hardyos/hardyos/daemon/internal/oidc"
	"github.com/hardyos/hardyos/daemon/internal/photos"
	"github.com/hardyos/hardyos/daemon/internal/priv"
	"github.com/hardyos/hardyos/daemon/internal/publish"
	"github.com/hardyos/hardyos/daemon/internal/replication"
	manage3 "github.com/hardyos/hardyos/daemon/internal/s3/manage"
	"github.com/hardyos/hardyos/daemon/internal/secretbox"
	"github.com/hardyos/hardyos/daemon/internal/sharelinks"
	"github.com/hardyos/hardyos/daemon/internal/storage"
	"github.com/hardyos/hardyos/daemon/internal/store"
	"github.com/hardyos/hardyos/daemon/internal/streaming"
	"github.com/hardyos/hardyos/daemon/internal/updates"
)

// Config controls the API server. Every dependency except DB is optional in
// tests; New fills in defaults.
type Config struct {
	DB      *store.DB
	Jobs    *jobs.Manager
	Events  *events.Broker
	Priv    *priv.Client
	Limiter *auth.LoginLimiter
	Storage *storage.Service // nil disables storage endpoints
	Notify  *notify.Center   // nil disables notification endpoints
	// Alerts routes events to channels (Control Panel > Notifications);
	// nil leaves those endpoints out.
	Alerts *notify.Dispatcher
	// Monitor is resource history, disk health and the UPS (nil: none).
	Monitor *monitor.Service
	Metrics *metrics.Collector
	// Installer, when set, turns hardyd into the live ISO's web installer:
	// only the installer API is served.
	Installer *installer.Service
	// Updates enables the update and version endpoints (nil disables them).
	Updates *updates.Service
	// Backups enables settings backups (nil disables them).
	Backups *backups.Service
	// CloudBackups enables versioned cloud backups (nil disables them).
	CloudBackups *cloudbackups.Service
	// Apps finds Docker app packages and keeps app access, imported
	// catalogs and window proxy ports; nil uses the default folders and DB.
	Apps *appstore.Store
	// AppPrincipals says who a signed-in person is for app access (domain
	// sign-in plugs in here); nil treats every account as a HardlineOS user.
	AppPrincipals AppPrincipals
	Root          fs.FS // filesystem rooted at "/" for system info; nil uses the real one
	Logger        *slog.Logger
	WebRoot       string // directory with the built web desktop; empty disables static serving
	Insecure      bool   // allow session cookies over plain HTTP (true until TLS lands)
	// Kerberos checks domain passwords; nil uses the real Kerberos client
	// (tests pass a fake).
	Kerberos auth.PasswordChecker
	// DomainInfoTTL is how long the domain's realm and DCs are cached for
	// sign-in (default 30 s; tests use less).
	DomainInfoTTL time.Duration

	// Files reads and writes files as a person (internal/files); share
	// links use it. nil: links can't be made and existing ones don't open.
	// When it's also a files.Service (files.Client is), the File Manager's
	// /files endpoints are served.
	Files files.Access

	// Remote publishes the desktop and apps through NetBird's reverse
	// proxy (Control Panel › Remote Access); nil leaves publishing out.
	Remote *publish.Publisher
	// SSOIssuer is HardlineOS's own OIDC provider's issuer, for the setup
	// check (part B, internal/oidc, plugs in here; nil: none yet).
	SSOIssuer publish.SSOIssuer
	// Resolver looks up the base domain's CNAME (nil: the system's DNS).
	Resolver publish.Resolver

	// TrustedProxies are the reverse proxies whose X-Forwarded-For is
	// believed for the client's address (sign-in limits, audit, share link
	// limits). Empty (the default): the header is never read.
	TrustedProxies []netip.Prefix

	// Secrets seals what hardyd keeps encrypted at rest (the sign-in
	// provider's signing keys); nil: a key that lasts as long as the
	// process (tests, development).
	Secrets secretbox.Source
	// OIDCNames are Remote Access's base domain and desktop name, for the
	// sign-in provider's issuer; nil reads them from the settings table.
	OIDCNames oidc.Names
	// PublicHost is the desktop's own HTTPS name (the issuer without a base
	// domain); nil uses the hostname.
	PublicHost func() string
	// Replication sends replicas to and receives them from other HardlineOS
	// servers (nil leaves it out).
	Replication *replication.Service
	// GPUUploadDir is where uploaded vGPU driver files are saved for
	// hardyd-priv (default gpu.UploadDir; tests use a temp dir).
	GPUUploadDir string
	// Mail is the family mail server (Control Panel › Mail); nil leaves it
	// out.
	Mail *manage.Service
	// ClusterHA is Phase 8 part C (placement, moves, HA); nil or outside a
	// cluster its endpoints say so.
	ClusterHA *ha.Service
	// NetCheck is the cluster's local-network check (decision 492); nil
	// answers "not running".
	NetCheck NetChecker

	// Hostnames gives apps their own names under the base domain with a
	// trusted wildcard certificate (Control Panel › Hostnames); nil leaves
	// it out (everything on ports and the self-signed certificate).
	Hostnames *hostnames.Manager

	// OfficeInternal replaces looking the Document Server up among the
	// apps (tests, the office integration job): its http://127.0.0.1:port.
	OfficeInternal func() (*url.URL, error)
	// OfficeCallbackBase replaces http://host.docker.internal:44251, how
	// the Document Server reaches hardyd (tests, the integration job).
	OfficeCallbackBase string

	// PDFWorker parses PDFs for signing and checking (a default one when
	// nil: this binary started as the worker).
	PDFWorker *docsign.Worker

	// StreamingClient replaces the client for Sunshine's API in game
	// streaming VMs (tests).
	StreamingClient *streaming.Client

	// S3Endpoint replaces RustFS's address, http://127.0.0.1:44701 (tests,
	// the S3 integration job).
	S3Endpoint string
}

// Server is hardyd's HTTP handler.
type Server struct {
	cfg      Config
	convert  convertState
	users    *auth.Users
	stream   *vmStreaming
	sessions *auth.Sessions
	signin   *auth.SignIn
	audit    *audit.Log
	mux      *http.ServeMux
	tickets  terminalTickets
	proxy    *appProxy
	remote   *remoteRuntime
	hosts    *hostRuntime
	// cluster is the cluster desktop (AttachCluster; nil outside hardyd's
	// cluster wiring), windows the routing of app windows to other members
	// (clusterwindows.go).
	cluster *clusterAPI
	windows windowRouter
	links   *sharelinks.Store
	uploads uploads
	// pdfReauth: desktop sessions whose person re-authenticated to sign
	// PDFs (decision 597).
	pdfReauth pdfStepUps
	// pdfWorker parses PDFs in child processes (decision 599).
	pdfWorker *docsign.Worker
	dav       davState
	started   time.Time
	log       *slog.Logger
	ips       *clientip.Resolver
	oidc      *oidc.Provider
	// pubLimiter slows down failed sign-ins from the internet (through the
	// app gateway) in buckets of their own: decision 156.
	pubLimiter *auth.DelayLimiter
	// sftpNotes keeps "rate limited" SFTP sign-ins from filling the audit log.
	sftpNotes sftpLimited
	// sftpAudits are SFTP audit writes in flight (tests wait for them).
	sftpAudits sync.WaitGroup
	// sftpPwSeen: when each account's password was last known to be set
	// (its older SFTP sessions were ended then).
	sftpPwSeen sync.Map
	// waits hands a job's in-memory outcome (a new client secret) back to
	// the request that started it.
	waits jobWaits
	// office is the office suite (Control Panel › Office, the editor).
	office *officeRuntime
	// photos keeps Photos (Immich set up by HardlineOS) state; nil without
	// a database or the sign-in provider.
	photos    *photos.Store
	photosRun photosState
	// mfa, appPw and challenges are two-factor sign-in (decisions
	// 440-449): second factors, app passwords, and sign-ins waiting for a
	// code.
	mfa        *auth.MFA
	appPw      *auth.AppPasswords
	challenges *auth.Challenges
	// passkeys are WebAuthn passkeys (decisions 540-549);
	// passkeyRPOverride replaces passkeyRP in tests.
	passkeys          *auth.Passkeys
	passkeyRPOverride func(*http.Request) (auth.RP, string)
	// pkOpts bounds passwordless starts per address.
	pkOpts *auth.LoginLimiter
	// inside knows this server's LAN networks and router (inside.go).
	inside insideNets
	// s3 is S3 storage (decisions 580-589); nil on the live ISO and
	// without the root helper. s3run its uploads, gone domain accounts
	// and the endpoint.
	s3    *manage3.Service
	s3run s3State
	// signup is family sign-up with administrator approval (decisions
	// 590-594); nil without a database.
	signup *signupState
}

// New builds the API server and registers its routes.
func New(cfg Config) *Server {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Events == nil {
		cfg.Events = events.NewBroker()
	}
	if cfg.Limiter == nil {
		cfg.Limiter = auth.NewLoginLimiter()
	}
	if cfg.Root == nil {
		cfg.Root = os.DirFS("/")
	}
	if cfg.ClusterHA != nil {
		clusterSpecs.Store(cfg.ClusterHA)
	}
	s := &Server{cfg: cfg, mux: http.NewServeMux(), started: time.Now(), log: cfg.Logger,
		ips: &clientip.Resolver{Trusted: cfg.TrustedProxies}, pubLimiter: auth.NewDelayLimiter()}
	s.pdfWorker = cfg.PDFWorker
	if s.pdfWorker == nil {
		s.pdfWorker = &docsign.Worker{}
	}
	s.proxy = &appProxy{s: s}
	s.remote = &remoteRuntime{s: s}
	s.hosts = &hostRuntime{s: s}
	if cfg.DB != nil {
		s.users = &auth.Users{DB: cfg.DB}
		s.sessions = &auth.Sessions{DB: cfg.DB}
		s.audit = &audit.Log{DB: cfg.DB, Events: cfg.Events}
		s.signin = &auth.SignIn{Users: s.users, Kerberos: cfg.Kerberos, Log: cfg.Logger}
		if cfg.Priv != nil && cfg.Installer == nil {
			s.signin.Domain = &privDirectory{pc: cfg.Priv, ttl: cfg.DomainInfoTTL}
		}
		if cfg.Installer == nil {
			s.signup = newSignupState(cfg.DB)
			s.auditExpiries()
			s.signin.Claim = s.claimSignup
			if cfg.Jobs != nil {
				s.registerSignupJobs(cfg.Jobs)
			}
			s.newMFA()
			s.mfa.FactorConfirmed = s.signupFactorConfirmed
			if s.cfg.PublicHost == nil {
				s.cfg.PublicHost = func() string { h, _ := os.Hostname(); return strings.ToLower(h) }
			}
			s.oidc = s.newOIDC()
			if s.oidc != nil && s.passkeys != nil {
				// Passkeys work only under the directory object they were
				// registered for (decision 541).
				s.passkeys.Anchor = s.oidc
			}
			if s.oidc != nil {
				// A domain account row stays one directory object's (decision
				// 144), and a password set in the domain ends what was signed
				// in with the old one.
				s.signin.Anchor = s.oidc
				s.signin.PasswordSet = s.passwordSet
				if cfg.Jobs != nil {
					s.registerOIDCJobs(cfg.Jobs)
				}
				s.newPhotos()
			}
		}
	}
	// Remote access and the sign-in provider see each other: the provider's
	// issuer follows Remote Access's names (https://sso.<base>), and the
	// setup check looks for that issuer among NetBird's identity providers.
	if s.cfg.Remote != nil && s.oidc != nil {
		s.cfg.Remote.OnNamesChanged = s.oidc.NamesChanged
		s.cfg.Remote.Issuer = s.oidc.Issuer
		if s.cfg.SSOIssuer == nil {
			s.cfg.SSOIssuer = s.oidc.Issuer
		}
	}
	s.configureMail()
	if cfg.CloudBackups != nil && cfg.Jobs != nil && cfg.Installer == nil {
		s.registerCloudJobs(cfg.Jobs)
	}
	if cfg.Jobs != nil && cfg.Installer == nil {
		s.registerDocSignJobs(cfg.Jobs)
	}
	if cfg.DB != nil && cfg.Installer == nil {
		s.office = s.newOffice()
	}
	s.newS3()
	s.routes()
	return s
}

func (s *Server) routes() {
	m := s.mux
	// Public
	m.HandleFunc("GET /api/v1/health", s.handleHealth)
	m.HandleFunc("GET /api/v1/version", s.handleVersion)

	if s.cfg.Installer != nil {
		s.installerRoutes()
	} else if s.cfg.DB != nil {
		m.HandleFunc("GET /api/v1/installer", s.handleInstallerStatus)
		m.HandleFunc("GET /api/v1/setup", s.handleSetupStatus)
		m.HandleFunc("POST /api/v1/setup/admin", s.handleSetupAdmin)
		m.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
		m.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
		s.signupRoutes() // "Request an account" (public) and Control Panel › Account requests

		// Signed in
		m.Handle("GET /api/v1/auth/me", s.authed(s.handleMe))
		m.Handle("POST /api/v1/auth/password", s.authed(s.handleChangePassword))
		s.mfaRoutes() // two-factor sign-in and app passwords
		m.Handle("GET /api/v1/jobs", s.authed(s.handleListJobs))
		m.Handle("GET /api/v1/jobs/{id}", s.authed(s.handleGetJob))
		m.Handle("POST /api/v1/jobs/{id}/cancel", s.authed(s.handleCancelJob))
		m.Handle("GET /api/v1/events", s.authed(s.handleEvents))
		m.Handle("GET /api/v1/system/info", s.authed(s.handleSystemInfo))
		m.Handle("GET /api/v1/system/metrics", s.authed(s.handleMetrics))
		s.shareLinkRoutes() // includes the public /s/<token> pages

		// Admin
		m.Handle("GET /api/v1/users", s.admin(s.handleListUsers))
		m.Handle("POST /api/v1/users", s.admin(s.handleCreateUser))
		m.Handle("GET /api/v1/users/{id}", s.admin(s.handleGetUser))
		m.Handle("PATCH /api/v1/users/{id}", s.admin(s.handleUpdateUser))
		m.Handle("DELETE /api/v1/users/{id}", s.admin(s.handleDeleteUser))
		m.Handle("POST /api/v1/users/{id}/password", s.admin(s.handleResetPassword))
		m.Handle("GET /api/v1/audit", s.admin(s.handleListAudit))
		m.Handle("POST /api/v1/system/self-test", s.admin(s.handleSelfTest))
		s.storageRoutes()
		s.notifyRoutes()
		s.monitorRoutes()
		s.mailRoutes() // Control Panel › Mail and what mail apps ask (installed systems: Config.Mail is nil on the live ISO)
		if s.cfg.Updates != nil {
			// Installed systems only, like updates (the live installer has neither).
			s.updateRoutes()
			s.networkRoutes()
			s.bootRoutes()
			s.terminalRoutes()
			s.domainRoutes()
			s.appRoutes()
			s.remoteRoutes()
			s.hostnamesRoutes()
			s.nbStandbyRoutes()
			s.photosRoutes()
			s.shareRoutes()
			s.fileServiceRoutes()
			s.snapshotRoutes()
			s.vmRoutes()
			s.vmPolishRoutes()
			s.newVMStreaming()
			s.vmStreamingRoutes()
			s.deviceRoutes()
			s.replicationRoutes()
			s.clusterHARoutes()
			s.s3Routes()
		}
		if s.cfg.Backups != nil {
			s.backupRoutes()
		}
		if s.cfg.CloudBackups != nil {
			s.cloudBackupRoutes()
		}
		s.oidcRoutes() // Control Panel > Sign-in (OIDC); the provider itself is routed in ServeHTTP
		if _, ok := s.cfg.Files.(files.Service); ok {
			s.fileRoutes()
			s.pdfRoutes()
			s.davRoutes() // WebDAV at /dav/, outside /api and the desktop session
			s.officeRoutes()
		}
	}

	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "no such API endpoint")
	})
	if s.cfg.WebRoot != "" {
		m.Handle("/", spaHandler(os.DirFS(s.cfg.WebRoot)))
	}
}

// ServeHTTP implements http.Handler with request logging, baseline security
// headers and CSRF protection for state-changing API calls.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	// A request another member relayed carries the entry node's Host (its
	// desktop's name, decision 373): always this server's API, never one of
	// this server's host routes (decision 474).
	if !viaGateway(r) && r.Context().Value(hostsDoneKey{}) == nil && relayedFrom(r) == nil && s.hosts.serve(w, r) {
		// A hostname under the base: its own app, the provider, the office
		// editor (hostnames.go).
		return
	}
	if relayedFrom(r) == nil && s.oidc != nil && s.oidc.Owns(r) {
		s.serveProvider(w, r, start)
		return
	}
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'self'; font-src 'self' data:; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:"+s.hosts.connectSrc()+"; frame-src "+frameSrc(r)+s.remote.frameSrc()+s.hosts.frameSrc()+"; frame-ancestors 'self'")

	rw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	if strings.HasPrefix(r.URL.Path, "/api/") && !csrfSafe(r) {
		writeError(rw, http.StatusForbidden, "csrf", "missing X-HardyOS-Request header or cross-site origin")
	} else {
		s.mux.ServeHTTP(rw, r)
	}
	s.log.Debug("http request",
		"method", r.Method, "path", logPath(r.URL.Path), "status", rw.status,
		"duration", time.Since(start).String())
}

// serveProvider hands a request to the sign-in provider: its own host
// (sso.<base>) or /oidc on the desktop's, with its own headers and no
// desktop routes.
func (s *Server) serveProvider(w http.ResponseWriter, r *http.Request, start time.Time) {
	rw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	s.oidc.ServeHTTP(rw, r)
	s.log.Debug("http request", "method", r.Method, "path", r.URL.Path, "status", rw.status,
		"duration", time.Since(start).String())
}

// logPath is a request path as it may be logged: a share link's token is
// as good as the link, so "/s/<token>/download" is logged as "/s/…/download".
func logPath(p string) string {
	rest, ok := strings.CutPrefix(p, "/s/")
	if !ok || strings.HasPrefix(rest, "-/") {
		return p
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		return "/s/…" + rest[i:]
	}
	return "/s/…"
}

// csrfSafe allows safe methods, and requires state-changing requests to carry
// a custom header (which browsers won't send cross-site without a CORS
// preflight we never approve) and, when present, a same-host Origin.
func csrfSafe(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if r.Header.Get("X-HardyOS-Request") != "1" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		o := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
		if o != r.Host {
			return false
		}
	}
	return true
}

// spaHandler serves files from root and falls back to index.html for client-side routes.
func spaHandler(root fs.FS) http.Handler {
	files := http.FileServerFS(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "."
		}
		if _, err := fs.Stat(root, p); errors.Is(err, fs.ErrNotExist) {
			r = r.Clone(r.Context())
			r.URL.Path = "/"
		}
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		files.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController (and the WebSocket upgrade) reach the
// underlying writer's Hijacker and Flusher.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
