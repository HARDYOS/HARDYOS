package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/apps"
	"github.com/hardyos/hardyos/daemon/internal/appstore"
	"github.com/hardyos/hardyos/daemon/internal/audit"
	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/domain"
	"github.com/hardyos/hardyos/daemon/internal/jobs"
	"github.com/hardyos/hardyos/daemon/internal/mail/manage"
	"github.com/hardyos/hardyos/daemon/internal/notify"
	"github.com/hardyos/hardyos/daemon/internal/office"
	"github.com/hardyos/hardyos/daemon/internal/photos"
	"github.com/hardyos/hardyos/daemon/internal/priv"
	"github.com/hardyos/hardyos/daemon/internal/signup"
	"github.com/hardyos/hardyos/daemon/internal/smb"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

// Family sign-up with administrator approval (decisions 590-594): the
// sign-in page's "Request an account" form (public, two endpoints), and
// Control Panel › Account requests (administrators).

// Job kinds.
const (
	JobKindSignupProvision = "signup.provision"
	JobKindSignupReject    = "signup.reject"
)

// Public endpoint limits.
const (
	signupMaxBody = 8 << 10
	// A form must be at least this old when it's sent (a person typing),
	// and at most signupFormTTL.
	signupMinFill = 3 * time.Second
	signupFormTTL = 2 * time.Hour
	// Requests per address (IPv6: per /64) and for the whole server, in
	// signupWindow; every attempt counts, accepted or not.
	signupPerAddr = 5
	signupGlobal  = 60
	signupWindow  = time.Hour
	// Administrators hear about requests at most once per signupAlertGap;
	// those in between are summed up in the next alert.
	signupAlertGap = 15 * time.Minute
	// How long the domain's account and group names are remembered for
	// the public form's name check.
	signupNamesTTL = time.Minute
)

// signupState is the feature's in-memory part.
type signupState struct {
	store   *signup.Store
	formKey []byte
	perAddr *auth.LoginLimiter
	global  *auth.LoginLimiter
	// hashing bounds Argon2id hashes running at once (64 MB each).
	hashing chan struct{}
	// minFill is signupMinFill (tests shorten it).
	minFill time.Duration

	alertMu   sync.Mutex
	lastAlert time.Time
	held      int
	alertTmr  *time.Timer

	namesMu sync.Mutex
	names   []string
	namesAt time.Time

	// deps replaces the real directory, home folders, mail, apps and
	// e-mail in tests.
	deps *signupDeps

	// claimLocks serializes claims per account (two first sign-ins at
	// once, or a first factor and an administrator's change); an entry
	// lives only while someone holds or waits for it. submitMu makes "not
	// busy, so start a job" one step.
	claimMu    sync.Mutex
	claimLocks map[string]*claimLockEntry
	submitMu   sync.Mutex
}

type claimLockEntry struct {
	mu    sync.Mutex
	users int
}

// claimLock locks one account's claim; the returned func unlocks it. An
// entry exists only while someone holds or waits for it (it is removed
// when the last holder lets go), so the map never grows with accounts.
// Sign-in and the first factor check HasClaim first and take no lock for
// accounts without a claim; administrators' changes and set-up jobs
// always lock.
func (st *signupState) claimLock(account string) func() {
	key := strings.ToLower(strings.TrimSpace(account))
	st.claimMu.Lock()
	if st.claimLocks == nil {
		st.claimLocks = map[string]*claimLockEntry{}
	}
	e := st.claimLocks[key]
	if e == nil {
		e = &claimLockEntry{}
		st.claimLocks[key] = e
	}
	e.users++
	st.claimMu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		st.claimMu.Lock()
		if e.users--; e.users == 0 {
			delete(st.claimLocks, key)
		}
		st.claimMu.Unlock()
	}
}

// claimLockCount is how many accounts' claim locks exist (tests).
func (st *signupState) claimLockCount() int {
	st.claimMu.Lock()
	defer st.claimMu.Unlock()
	return len(st.claimLocks)
}

// signupDeps are the provisioning steps' back ends.
type signupDeps struct {
	Directory signup.Directory
	Homes     signup.Homes
	Mail      signup.Mail
	Apps      signup.Apps
	Mailer    signup.Mailer
	// DomainOn replaces asking whether this server runs a domain.
	DomainOn func(ctx context.Context) (netbios string, on bool)
}

// auditExpiries records expired requests (decision 592).
func (s *Server) auditExpiries() {
	s.signup.store.OnExpire = func(n int) {
		s.recordSystem(context.Background(), "signup.expire", "", fmt.Sprintf("%d account request(s) expired after 30 days; their passwords are gone", n))
	}
}

func newSignupState(db *store.DB) *signupState {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return &signupState{
		store:   &signup.Store{DB: db},
		formKey: key,
		perAddr: &auth.LoginLimiter{MaxFailures: signupPerAddr, Window: signupWindow, Lockout: signupWindow},
		global:  &auth.LoginLimiter{MaxFailures: signupGlobal, Window: signupWindow, Lockout: signupWindow},
		hashing: make(chan struct{}, 2),
		minFill: signupMinFill,
	}
}

func (s *Server) signupRoutes() {
	if s.signup == nil {
		return
	}
	m := s.mux
	// Public: what the sign-in page needs, and the request itself.
	m.HandleFunc("GET /api/v1/signup", s.handleSignupInfo)
	m.HandleFunc("POST /api/v1/signup", s.handleSignupSubmit)
	// Administrators.
	m.Handle("GET /api/v1/signup/settings", s.admin(s.handleSignupSettings))
	m.Handle("PUT /api/v1/signup/settings", s.admin(s.handleSignupSaveSettings))
	m.Handle("GET /api/v1/signup/requests", s.admin(s.handleSignupRequests))
	m.Handle("POST /api/v1/signup/requests/{id}/approve", s.admin(s.handleSignupApprove))
	m.Handle("POST /api/v1/signup/requests/{id}/reject", s.admin(s.handleSignupReject))
	m.Handle("POST /api/v1/signup/requests/{id}/retry", s.admin(s.handleSignupRetry))
}

// ---- public ------------------------------------------------------------------

// SignupInfo is what the sign-in page learns: whether to offer the form
// here, and if so a form token and the rules.
type SignupInfo struct {
	Offered     bool   `json:"offered"`
	FormToken   string `json:"formToken,omitempty"`
	UsernameMin int    `json:"usernameMin,omitempty"`
	UsernameMax int    `json:"usernameMax,omitempty"`
	PasswordMin int    `json:"passwordMin,omitempty"`
}

// signupOffered reports whether the form is offered to r: turned on, and
// at home (LAN or NetBird) unless sign-up from the internet is allowed.
func (s *Server) signupOffered(r *http.Request) bool {
	if s.signup == nil {
		return false
	}
	st, err := s.signup.store.LoadSettings(r.Context())
	if err != nil || !st.Enabled {
		return false
	}
	return st.AllowPublic || !s.notHome(r)
}

func (s *Server) handleSignupInfo(w http.ResponseWriter, r *http.Request) {
	if !s.signupOffered(r) {
		writeJSON(w, http.StatusOK, SignupInfo{})
		return
	}
	writeJSON(w, http.StatusOK, SignupInfo{Offered: true, FormToken: s.signupFormToken(r, time.Now()),
		UsernameMin: 2, UsernameMax: signup.MaxUsername, PasswordMin: auth.MinPasswordLength})
}

// signupFormToken is when the form was handed out, bound to the address
// (HMAC with a key that lives as long as hardyd).
func (s *Server) signupFormToken(r *http.Request, at time.Time) string {
	b := make([]byte, 8, 8+16)
	binary.BigEndian.PutUint64(b, uint64(at.Unix()))
	mac := hmac.New(sha256.New, s.signup.formKey)
	mac.Write(b)
	mac.Write([]byte(auth.AddrKey(s.clientIP(r))))
	return base64.RawURLEncoding.EncodeToString(append(b, mac.Sum(nil)[:16]...))
}

// signupFormAge checks a form token: its age, or ok false when it isn't
// one of ours for this address.
func (s *Server) signupFormAge(r *http.Request, tok string, now time.Time) (time.Duration, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(raw) != 24 {
		return 0, false
	}
	mac := hmac.New(sha256.New, s.signup.formKey)
	mac.Write(raw[:8])
	mac.Write([]byte(auth.AddrKey(s.clientIP(r))))
	if !hmac.Equal(mac.Sum(nil)[:16], raw[8:]) {
		return 0, false
	}
	at := time.Unix(int64(binary.BigEndian.Uint64(raw[:8])), 0)
	return now.Sub(at), true
}

// SignupRequest is the form.
type SignupRequest struct {
	DisplayName string `json:"displayName"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	Email       string `json:"email"`
	Note        string `json:"note"`
	FormToken   string `json:"formToken"`
	// Website is the honeypot: a field people never see. Anything in it
	// marks a robot, which gets the same answer as a person and nothing
	// is stored.
	Website string `json:"website"`
}

// SignupAccepted is the answer to a request (the same for robots).
type SignupAccepted struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

var signupThanks = SignupAccepted{Status: "pending", Message: "Thanks! Your request is waiting for an administrator. You can sign in once it's approved."}

func (s *Server) handleSignupSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.signupOffered(r) {
		writeError(w, http.StatusNotFound, "signup_off", "account requests aren't open here; ask the family's administrator for an account")
		return
	}
	ip := s.clientIP(r)
	key := auth.AddrKey(ip)
	origin := signup.OriginHome
	if s.notHome(r) {
		origin = signup.OriginPublic
		key = "pub-" + key
	}
	// Every attempt counts, before anything is looked at: guessing which
	// names are taken costs as much as asking for an account.
	for _, l := range []struct {
		lim *auth.LoginLimiter
		key string
	}{{s.signup.perAddr, key}, {s.signup.global, "all-" + origin}} {
		if ok, wait := l.lim.Try(l.key); !ok {
			secs := int(math.Ceil(wait.Seconds()))
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			writeError(w, http.StatusTooManyRequests, "rate_limited",
				fmt.Sprintf("too many account requests; please try again in %d minutes", (secs+59)/60))
			return
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, signupMaxBody)
	var req SignupRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	age, ok := s.signupFormAge(r, req.FormToken, time.Now())
	if !ok || age > signupFormTTL {
		writeError(w, http.StatusBadRequest, "form_expired", "the form is out of date; reload the page and try again")
		return
	}
	if strings.TrimSpace(req.Website) != "" || age < s.signup.minFill {
		why := "honeypot field filled"
		if age < s.signup.minFill {
			why = "sent too fast after the form opened"
		}
		s.record(r, nil, "signup.request", "", audit.Denied, why+"; answered like a request, nothing stored")
		writeJSON(w, http.StatusAccepted, signupThanks)
		return
	}
	name, err := signup.NormalizeUsername(req.Username)
	if err == nil && signup.Reserved(name) {
		err = signup.ErrNameUnavailable
	}
	if err != nil {
		writeSignupError(w, err)
		return
	}
	display, err := signup.CleanDisplayName(req.DisplayName)
	if err != nil {
		writeSignupError(w, err)
		return
	}
	email, err := signup.CleanEmail(req.Email)
	if err != nil {
		writeSignupError(w, err)
		return
	}
	note, err := signup.CleanNote(req.Note)
	if err != nil {
		writeSignupError(w, err)
		return
	}
	if err := signup.CheckPassword(req.Password, name); err != nil {
		writeError(w, http.StatusBadRequest, "weak_password", err.Error())
		return
	}
	// The public check fails open when the domain can't be asked: the
	// approval checks again and refuses then.
	if taken, _ := s.signupNameTaken(r.Context(), name, 0, false); taken {
		writeSignupError(w, signup.ErrNameUnavailable)
		return
	}
	select {
	case s.signup.hashing <- struct{}{}:
	case <-r.Context().Done():
		return
	}
	hash, err := auth.HashPassword(req.Password)
	<-s.signup.hashing
	if err != nil {
		internalError(s, w, err)
		return
	}
	created, err := s.signup.store.Create(r.Context(), signup.New{Username: name, DisplayName: display, Email: email, Note: note,
		PasswordHash: hash, AddrKey: key, AddrCoarse: s.coarseFrom(r, ip), Origin: origin})
	if err != nil {
		s.record(r, nil, "signup.request", name, audit.Failure, err.Error())
		writeSignupError(w, err)
		return
	}
	s.record(r, nil, "signup.request", name, audit.Success, fmt.Sprintf("request %d from %s (%s)", created.ID, created.From, origin))
	s.signupAlert(r.Context(), created)
	writeJSON(w, http.StatusAccepted, signupThanks)
}

func writeSignupError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, signup.ErrNameUnavailable):
		writeError(w, http.StatusBadRequest, "name_unavailable", err.Error())
	case errors.Is(err, signup.ErrFull):
		writeError(w, http.StatusServiceUnavailable, "signup_full", err.Error())
	case errors.Is(err, signup.ErrAddrFull):
		writeError(w, http.StatusTooManyRequests, "signup_addr_full", err.Error())
	case errors.Is(err, signup.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, signup.ErrNotPending):
		writeError(w, http.StatusConflict, "not_pending", err.Error())
	case errors.Is(err, signup.ErrExpired):
		writeError(w, http.StatusConflict, "expired", err.Error())
	case isErr(err, signup.ErrBadUsername, signup.ErrBadDisplayName, signup.ErrBadEmail, signup.ErrNoteTooLong):
		writeError(w, http.StatusBadRequest, "invalid", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal", "something went wrong; see the system log")
	}
}

// coarseFrom is what administrators see of where a request came from:
// the network (IPv4 /24, IPv6 /48) and whether it is home, NetBird or the
// internet. The full address is only in the audit log.
func (s *Server) coarseFrom(r *http.Request, ip string) string {
	where := "the internet"
	if !s.notHome(r) {
		where = "home network"
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return where
	}
	a = a.Unmap()
	if nb := s.remote.netbirdNetwork(); nb.IsValid() && nb.Contains(a) && !s.notHome(r) {
		where = "NetBird"
	}
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, _ := a.Prefix(bits)
	return p.String() + " (" + where + ")"
}

// signupNameTaken reports whether a name (or one that looks like it) is
// an account already: a HardlineOS account, a domain account or group, or
// an approved request's. strict fails closed when the domain can't be
// asked (approvals); otherwise it is skipped.
func (s *Server) signupNameTaken(ctx context.Context, name string, except int64, strict bool) (bool, error) {
	var names []string
	users, err := s.users.List(ctx)
	if err != nil {
		return false, err
	}
	for _, u := range users {
		n := u.Username
		if i := strings.LastIndexByte(n, '\\'); i >= 0 {
			n = n[i+1:]
		}
		names = append(names, n)
	}
	approved, err := s.signup.store.TakenNames(ctx, except)
	if err != nil {
		return false, err
	}
	names = append(names, approved...)
	if except != 0 {
		pending, err := s.signup.store.PendingNames(ctx, except)
		if err != nil {
			return false, err
		}
		names = append(names, pending...)
	}
	names = append(names, s.signupMachineNames(ctx)...)
	dir, err := s.domainNames(ctx, strict)
	if err != nil {
		if strict {
			return false, err
		}
		s.log.Warn("account request: the domain's names couldn't be read", "err", err)
	}
	names = append(names, dir...)
	for _, n := range names {
		if strings.EqualFold(n, name) || signup.SameName(n, name) {
			return true, nil
		}
	}
	return false, nil
}

// signupMachineNames are names of computers a username mustn't look like:
// this server's host name and file server name, the domain's NetBIOS name
// and its domain controllers' names (computer accounts are NAME$).
func (s *Server) signupMachineNames(ctx context.Context) []string {
	var out []string
	add := func(n string) {
		n = strings.ToLower(strings.TrimSpace(n))
		if i := strings.IndexByte(n, '.'); i >= 0 {
			n = n[:i]
		}
		if n != "" {
			out = append(out, n)
		}
	}
	h, _ := os.Hostname()
	add(h)
	if s.cfg.PublicHost != nil {
		add(s.cfg.PublicHost())
	}
	add(domain.DCHostName)
	if s.cfg.Priv == nil {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var st domain.Status
	if err := s.cfg.Priv.Call(ctx, priv.OpDomainStatus, nil, &st); err == nil && st.Config != nil {
		add(st.Config.NetBIOS)
		for _, dc := range st.Config.Others {
			add(dc.Name)
		}
		add(st.Config.HostName())
	}
	var fs smb.Status
	if err := s.cfg.Priv.Call(ctx, priv.OpFilesStatus, nil, &fs); err == nil {
		add(fs.ServerName)
	}
	return out
}

// domainNames are the domain's account and group names (cached for the
// public form; fresh when fresh is set).
func (s *Server) domainNames(ctx context.Context, fresh bool) ([]string, error) {
	_, on, err := s.signupDomain(ctx)
	if err != nil {
		return nil, err
	}
	if !on {
		return nil, nil
	}
	st := s.signup
	st.namesMu.Lock()
	defer st.namesMu.Unlock()
	if !fresh && !st.namesAt.IsZero() && time.Since(st.namesAt) < signupNamesTTL {
		return st.names, nil
	}
	if s.cfg.Priv == nil {
		return nil, errors.New("the root helper isn't available")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var users priv.DomainUsersResult
	if err := s.cfg.Priv.Call(ctx, priv.OpDomainUsers, nil, &users); err != nil {
		return nil, err
	}
	var groups priv.DomainGroupsResult
	if err := s.cfg.Priv.Call(ctx, priv.OpDomainGroups, nil, &groups); err != nil {
		return nil, err
	}
	var out []string
	for _, u := range users.Users {
		out = append(out, u.Username)
	}
	for _, g := range groups.Groups {
		out = append(out, g.Name)
	}
	st.names, st.namesAt = out, time.Now()
	return out, nil
}

// signupDomain reports whether approvals make domain accounts: this server
// runs a domain controller itself (the same check as domain sign-in). Only
// "no domain" (nothing provisioned, or no local KDC) is on == false with no
// error; when the domain's information can't be read err is set, and
// callers fail closed: a server that runs a DC never falls back to local
// accounts because Samba was busy (decision 593).
func (s *Server) signupDomain(ctx context.Context) (netbios string, on bool, err error) {
	netbios, _, on, err = s.signupDomainInfo(ctx)
	return netbios, on, err
}

// signupDomainInfo is signupDomain with the recorded HardyOS Admins SID
// from the same reading of the domain.
func (s *Server) signupDomainInfo(ctx context.Context) (netbios, adminsSID string, on bool, err error) {
	if s.signup.deps != nil && s.signup.deps.DomainOn != nil {
		netbios, on = s.signup.deps.DomainOn(ctx)
		if !on || s.signin == nil || s.signin.Domain == nil {
			return netbios, "", on, nil
		}
		ictx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		info, err := s.signin.Domain.Info(ictx)
		if err != nil {
			return netbios, "", true, err
		}
		if info == nil {
			return netbios, "", true, errors.New("no domain information")
		}
		return netbios, info.AdminsGroupSID, true, nil
	}
	if s.signin == nil || s.signin.Domain == nil {
		return "", "", false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	info, err := s.signin.Domain.Info(ctx)
	if err != nil {
		return "", "", false, fmt.Errorf("the domain's information couldn't be read: %w", err)
	}
	if info == nil || info.LocalKDC == "" {
		return "", "", false, nil
	}
	return info.NetBIOS, info.AdminsGroupSID, true, nil
}

// signupAlert tells administrators (Notifications: the desktop and the
// channels routed for "account"), at most once per signupAlertGap; requests
// in between are counted into one later alert.
func (s *Server) signupAlert(ctx context.Context, req *signup.Request) {
	st := s.signup
	st.alertMu.Lock()
	defer st.alertMu.Unlock()
	now := time.Now()
	if !st.lastAlert.IsZero() && now.Sub(st.lastAlert) < signupAlertGap {
		st.held++
		if st.alertTmr == nil {
			st.alertTmr = time.AfterFunc(signupAlertGap-now.Sub(st.lastAlert), func() {
				st.alertMu.Lock()
				n := st.held
				st.held, st.alertTmr, st.lastAlert = 0, nil, time.Now()
				st.alertMu.Unlock()
				if n > 0 {
					s.signupNotify(context.Background(), "More account requests",
						fmt.Sprintf("%d more people asked for an account. Approve or reject them in Control Panel › Account requests.", n))
				}
			})
		}
		return
	}
	st.lastAlert = now
	s.signupNotify(ctx, "New account request",
		fmt.Sprintf("%s asked for the username %s (from %s). Approve or reject it in Control Panel › Account requests.",
			req.DisplayName, req.Username, req.From))
}

func (s *Server) signupNotify(ctx context.Context, title, body string) {
	ctx = context.WithoutCancel(ctx)
	const link = "control/account-requests"
	if s.cfg.Alerts != nil {
		s.cfg.Alerts.Notify(ctx, notify.Event{Kind: "account.request", Severity: notify.SeverityWarning, Title: title, Body: body, Link: link, Time: time.Now()})
	} else if s.cfg.Notify != nil {
		_ = s.cfg.Notify.Send(ctx, notify.Notification{Level: notify.Warning, Title: title, Body: body, Source: "security", AdminOnly: true, Kind: "account.request", Link: link})
	}
}

// pwdUnix is a password's last-set time as stored in a claim.
func pwdUnix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// claimSignup is SignIn.Claim (decisions 591, 593). A domain account made
// from an approved request is off and has a random password; a sign-in
// with the password its request asked for (the stored Argon2id hash) is
// let in, so the person can set up two-factor sign-in, only while:
//   - the account is still the directory object the request made
//     (objectGUID), and
//   - its domain password is still the one HardlineOS last saw
//     (pwdLastSet): a password set anywhere else ends the claim.
//
// The first such sign-in sets the asked-for password in the domain (the
// root op an administrator's reset uses) and checks the account again
// afterwards. Anything else leaves the sign-in to Kerberos.
func (s *Server) claimSignup(ctx context.Context, name, pw string) (string, bool) {
	if s.signup == nil || s.cfg.Priv == nil || s.signin == nil || s.signin.Domain == nil || !s.signup.store.HasClaim(ctx, name) {
		return "", false
	}
	// One sign-in per account at a time, with the claim read under the
	// lock: a second first sign-in sees what the first recorded.
	defer s.signup.claimLock(name)()
	c, ok := s.signup.store.MatchClaim(ctx, name, pw)
	if !ok {
		return "", false
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	a, err := s.signin.Domain.Account(dctx, c.Account)
	if err != nil {
		return "", false // the directory can't be asked: Kerberos answers as usual
	}
	if !a.Exists || !strings.EqualFold(a.ObjectGUID, c.GUID) {
		s.dropSignupClaimFor(ctx, c.Account, "the account isn't the one the request made")
		return "", false
	}
	if pwdUnix(a.PasswordSetAt) != c.PwdLastSet {
		s.dropSignupClaimFor(ctx, c.Account, "the account's password was set outside this sign-in (Domain › Users or another tool)")
		return "", false
	}
	if a.Enabled {
		// A claim is only for an account that is still off. One that is on
		// (turned on elsewhere, or a claim that outlived its turn-on) is
		// the domain's to check: Kerberos decides, so a disable, lockout
		// or expiry in the directory always counts.
		s.dropSignupClaimFor(ctx, c.Account, "the account is on in the domain; its sign-in goes through Kerberos")
		return "", false
	}
	if c.PasswordSet {
		return c.GUID, true
	}
	var out domain.User
	// Set only on that directory object (the helper refuses the name if
	// another object holds it now).
	if err := s.cfg.Priv.Call(dctx, priv.OpDomainUserPassword, domain.PasswordReset{Username: c.Account, Password: pw, ObjectGUID: c.GUID}, &out); err != nil {
		s.log.Warn("account request: setting the first password failed", "account", c.Account, "err", err)
		s.recordSystem(ctx, "signup.claim", c.Account, "setting the asked-for password failed: "+err.Error())
		s.signupNotify(ctx, "An approved account can't sign in",
			fmt.Sprintf("Setting %s's chosen password in the domain failed (%v). Set a password in Control Panel › Domain › Users.", c.Account, err))
		return "", false
	}
	// Set by name: check the name still is the same object afterwards.
	after, err := s.signin.Domain.Account(dctx, c.Account)
	if err != nil || !after.Exists || !strings.EqualFold(after.ObjectGUID, c.GUID) {
		s.dropSignupClaimFor(ctx, c.Account, "the account changed while its first password was set")
		s.signupNotify(ctx, "Check a domain account's password",
			fmt.Sprintf("%s was replaced in the domain while an approved request's password was being set. Set its password again in Control Panel › Domain › Users.", c.Account))
		return "", false
	}
	if err := s.signup.store.ClaimPasswordSet(ctx, c.Account, pwdUnix(after.PasswordSetAt)); err != nil {
		s.log.Warn("account request: recording the first password", "account", c.Account, "err", err)
		return "", false
	}
	s.recordSystem(ctx, "signup.claim", c.Account, fmt.Sprintf("first sign-in of request %d: the asked-for password is now the domain password; the account stays off until two-factor sign-in is set up", c.RequestID))
	return c.GUID, true
}

// signupFactorConfirmed is MFA.FactorConfirmed: an approved request's
// domain account, still off and claimed, is turned on now that it has a
// second factor, and the claim ends. If turning it on fails the claim
// stays and administrators are told to turn it on themselves.
func (s *Server) signupFactorConfirmed(ctx context.Context, uid int64) {
	if s.signup == nil || s.cfg.Priv == nil || s.signin == nil || s.signin.Domain == nil {
		return
	}
	// Not the request's context: a tab closed while the account is turned
	// on must not lose its audit entry, the claim's end or the notice.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	u, err := s.users.Get(ctx, uid)
	if err != nil || u.Source != auth.SourceDomain {
		return
	}
	sam := u.Username[strings.LastIndexByte(u.Username, '\\')+1:]
	has, err := s.signup.store.HasClaimErr(ctx, sam)
	if err != nil {
		// Fail closed: nothing is turned on when the claim can't be read.
		s.log.Warn("account request: reading a claim after a first second factor", "account", sam, "err", err)
		s.recordSystemOutcome(ctx, "signup.enable", strings.ToLower(sam), audit.Failure, "the account request's claim couldn't be read; the account wasn't turned on: "+err.Error())
		return
	}
	if !has {
		return // nearly every account: no lock is taken
	}
	defer s.signup.claimLock(sam)()
	c, ok := s.signup.store.GetClaim(ctx, sam)
	if !ok || !c.PasswordSet {
		return
	}
	// The account row must be anchored to the request's object.
	var anchor string
	if err := s.cfg.DB.QueryRowContext(ctx, `SELECT guid FROM oidc_subjects WHERE user_id = ?`, uid).Scan(&anchor); err != nil || !strings.EqualFold(anchor, c.GUID) {
		s.dropSignupClaimFor(ctx, c.Account, "the signed-in account isn't anchored to the object the request made; turn it on in Domain › Users if it should be")
		return
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	a, err := s.signin.Domain.Account(dctx, c.Account)
	if err != nil {
		return
	}
	if !a.Exists || !strings.EqualFold(a.ObjectGUID, c.GUID) || pwdUnix(a.PasswordSetAt) != c.PwdLastSet {
		s.dropSignupClaimFor(ctx, c.Account, "the account or its password changed before two-factor sign-in was set up")
		return
	}
	if a.Enabled {
		// Turned on by someone else meanwhile: theirs to manage.
		s.dropSignupClaimFor(ctx, c.Account, "the account was turned on elsewhere before two-factor sign-in was set up")
		return
	}
	var out domain.User
	if err := s.cfg.Priv.Call(dctx, priv.OpDomainUserEnable, priv.DomainUserEnableArgs{Username: c.Account, Enabled: true, ObjectGUID: c.GUID}, &out); err != nil {
		s.log.Warn("account request: turning the account on failed", "account", c.Account, "err", err)
		s.recordSystemOutcome(ctx, "signup.enable", c.Account, audit.Failure,
			fmt.Sprintf("request %d: turning the account on after two-factor sign-in was set up failed: %v", c.RequestID, err))
		s.signupNotify(ctx, "An approved account is still off",
			fmt.Sprintf("%s set up two-factor sign-in, but turning the account on in the domain failed (%v). Turn it on in Control Panel › Domain › Users.", c.Account, err))
		return
	}
	s.recordSystemOutcome(ctx, "signup.enable", c.Account, audit.Success,
		fmt.Sprintf("request %d: turned on in the domain (objectGUID %s) now that two-factor sign-in is set up", c.RequestID, c.GUID))
	if err := s.dropSignupClaimFor(ctx, c.Account, fmt.Sprintf("request %d: two-factor sign-in is set up; the account is on", c.RequestID)); err != nil {
		s.signupNotify(ctx, "An approved account's request couldn't be closed",
			fmt.Sprintf("%s is on now that two-factor sign-in is set up, but its account request couldn't be closed (%v). Set its password in Control Panel › Domain › Users to end it.", c.Account, err))
	}
}

// endSignupClaimFirst ends a waiting account request's claim on a domain
// account before an administrator changes it in Domain › Users (password,
// on/off, delete), holding the claim's lock until the returned func runs:
// a first second factor confirmed meanwhile then finds no claim and can't
// turn the account on over the administrator's choice (decision 593). If
// the claim can't be ended the change isn't made: the answer is written
// and ok is false.
func (s *Server) endSignupClaimFirst(w http.ResponseWriter, r *http.Request, u *auth.User, action, name string) (unlock func(), failNote string, ok bool) {
	if s.signup == nil {
		return func() {}, "", true
	}
	// Always under the lock and always asked (ending is idempotent): a
	// database that can't say whether a claim waits fails closed.
	unlock = s.signup.claimLock(name)
	ended, err := s.signup.store.AdminOverride(r.Context(), name)
	if err != nil {
		unlock()
		s.log.Warn("account request: ending a claim before an administrator's change", "account", name, "err", err)
		s.record(r, u, action, name, audit.Failure, "ending the account request's claim failed: "+err.Error())
		writeError(w, http.StatusInternalServerError, "claim_end_failed",
			"the account's waiting account request couldn't be ended, so nothing was changed; try again")
		return nil, "", false
	}
	if !ended {
		return unlock, "", true
	}
	s.recordSystem(r.Context(), "signup.claim.end", strings.ToLower(name),
		"an administrator is changing it in Domain › Users (password, on/off or delete); ended before the change")
	return unlock, "The account's waiting account request was ended before this change, and stays ended: the password they asked for no longer signs in.", true
}

// recordSystemOutcome is recordSystem with an outcome.
func (s *Server) recordSystemOutcome(ctx context.Context, action, target string, outcome audit.Outcome, detail string) {
	if s.audit == nil {
		return
	}
	if err := s.audit.Record(ctx, audit.Entry{Action: action, Target: target, Outcome: outcome, Detail: detail, Actor: "hardyos"}); err != nil {
		s.log.Error("audit write failed", "action", action, "err", err)
	}
}

// dropSignupClaimFor ends a claim, audited with why.
// It is idempotent and doesn't ask first (a database error then can't
// pass for "no claim"); a failure is logged and audited, and the callers
// never let anything through on the claim afterwards.
func (s *Server) dropSignupClaimFor(ctx context.Context, account, why string) error {
	if s.signup == nil {
		return nil
	}
	ended, err := s.signup.store.EndClaim(ctx, account)
	if err != nil {
		s.log.Warn("account request: dropping a claim", "account", account, "err", err)
		s.recordSystemOutcome(ctx, "signup.claim.end", strings.ToLower(account), audit.Failure, why+"; ending the claim failed: "+err.Error())
		return err
	}
	if ended {
		s.recordSystem(ctx, "signup.claim.end", strings.ToLower(account), why)
	}
	return nil
}

// ---- administrators ----------------------------------------------------------------

// SignupSettingsView is the settings with what the approval dialog needs.
type SignupSettingsView struct {
	signup.Settings
	// Domain: approvals make domain accounts (this server runs a domain
	// controller); otherwise local accounts.
	Domain  bool   `json:"domain"`
	NetBIOS string `json:"netbios"`
	// DomainError: why the domain couldn't be read just now ("" when it
	// could); approvals answer 503 domain_unavailable meanwhile.
	DomainError string `json:"domainError,omitempty"`
	// Homes is "" when approved domain accounts get a home folder, else
	// why not; DefaultQuotaBytes is File Services' default.
	Homes             string `json:"homes"`
	DefaultQuotaBytes uint64 `json:"defaultQuotaBytes"`
	// Mail is "" when they get a mailbox, else why not; Email the same for
	// the decision e-mail.
	Mail  string `json:"mail"`
	Email string `json:"email"`
	// Pending requests now, and the caps.
	Pending           int `json:"pending"`
	MaxPending        int `json:"maxPending"`
	MaxPendingPerAddr int `json:"maxPendingPerAddr"`
}

func (s *Server) handleSignupSettings(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	st, err := s.signup.store.LoadSettings(r.Context())
	if err != nil {
		internalError(s, w, err)
		return
	}
	v := SignupSettingsView{Settings: st, MaxPending: signup.MaxPending, MaxPendingPerAddr: signup.MaxPendingPerAddr}
	var derr error
	v.NetBIOS, v.Domain, derr = s.signupDomain(r.Context())
	if derr != nil {
		s.log.Warn("account requests: the domain couldn't be read", "err", derr)
		v.DomainError = derr.Error()
	}
	d := s.signupBackends(nil)
	v.Homes, v.Mail, v.Email = "local accounts have no home folder", "local accounts have no mailbox", "e-mail isn't set up"
	if v.Domain {
		v.Homes = d.Homes.Available(r.Context())
		if hs, ok := d.Homes.(*privHomes); ok {
			v.DefaultQuotaBytes = hs.defaultQuota(r.Context())
		}
		v.Mail = "the mail server isn't installed"
		if d.Mail != nil {
			v.Mail = d.Mail.Available(r.Context())
		}
	}
	if d.Mailer != nil {
		v.Email = d.Mailer.Available(r.Context())
	}
	list, err := s.signup.store.List(r.Context(), signup.StatePending)
	if err != nil {
		internalError(s, w, err)
		return
	}
	v.Pending = len(list)
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleSignupSaveSettings(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req signup.Settings
	if !decodeJSON(w, r, &req) {
		return
	}
	// A settings switch: quick, synchronous and audited (decision 69's
	// exception, as other on/off switches).
	if err := s.signup.store.SaveSettings(r.Context(), req); err != nil {
		internalError(s, w, err)
		return
	}
	s.record(r, u, "signup.settings", "", audit.Success, fmt.Sprintf("enabled=%t allowPublic=%t", req.Enabled, req.AllowPublic))
	s.handleSignupSettings(w, r, u)
}

func (s *Server) handleSignupRequests(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	state := r.URL.Query().Get("state")
	if state != "" && !slices.Contains([]string{signup.StatePending, signup.StateApproved, signup.StateRejected, signup.StateExpired}, state) {
		writeError(w, http.StatusBadRequest, "invalid", "state is pending, approved, rejected or expired")
		return
	}
	list, err := s.signup.store.List(r.Context(), state)
	if err != nil {
		internalError(s, w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// SignupApproveRequest is what the approving administrator may change.
type SignupApproveRequest struct {
	// Username replaces the one asked for ("" keeps it).
	Username string `json:"username"`
	// Groups are domain groups to put the account in (domain accounts
	// only). Only an administrator chooses them: a request never can.
	Groups []string `json:"groups"`
	// QuotaBytes is the home folder's quota (domain accounts only): nil
	// for File Services' default, 0 for none.
	QuotaBytes *uint64 `json:"quotaBytes"`
	// ConfirmPrivileged must be true when Groups has a group with power
	// over the domain or this server (administrators', operators', policy
	// and certificate groups, HardyOS Admins).
	ConfirmPrivileged bool `json:"confirmPrivileged"`
}

// privilegedGroupNames are built-in groups with power over the domain or
// its computers (by name; their SIDs are checked too).
var privilegedGroupNames = map[string]bool{
	"domain admins": true, "enterprise admins": true, "schema admins": true, "administrators": true,
	"account operators": true, "server operators": true, "backup operators": true, "print operators": true,
	"group policy creator owners": true, "cert publishers": true, "dnsadmins": true, "key admins": true,
	"enterprise key admins": true, "hardyos admins": true, "hardlineos admins": true,
}

// privilegedGroup reports a group with power: by name, by well-known RID
// (498 Enterprise Read-only DCs, 512 Domain Admins, 516 Domain
// Controllers, 517 Cert Publishers, 518 Schema Admins, 519 Enterprise
// Admins, 520 Group Policy Creator Owners, 521 Read-only DCs, 522
// Cloneable DCs, 526/527 Key Admins), any BUILTIN group (S-1-5-32-*), or
// the recorded HardyOS Admins SID. privilegedGroups adds the groups nested
// in those.
func privilegedGroups(groups []domain.Group, adminsSID string) map[string]bool {
	p := map[string]bool{}
	for _, g := range groups {
		if privilegedGroup(g, adminsSID) {
			p[strings.ToLower(g.Name)] = true
		}
	}
	// A group that is a member of a powerful group gives its members that
	// power too: follow nesting to a fixed point, as a walk from the
	// powerful groups (each group and member looked at once: linear).
	byName := make(map[string]int, len(groups))
	for i, g := range groups {
		byName[strings.ToLower(g.Name)] = i
	}
	queue := make([]int, 0, len(p))
	for i, g := range groups {
		if p[strings.ToLower(g.Name)] {
			queue = append(queue, i)
		}
	}
	for len(queue) > 0 {
		g := groups[queue[0]]
		queue = queue[1:]
		for _, m := range g.Members {
			m = strings.ToLower(m[strings.LastIndexByte(m, '\\')+1:])
			if i, ok := byName[m]; ok && !p[m] {
				p[m] = true
				queue = append(queue, i)
			}
		}
	}
	return p
}

func privilegedGroup(g domain.Group, adminsSID string) bool {
	if privilegedGroupNames[strings.ToLower(g.Name)] {
		return true
	}
	sid := strings.ToUpper(g.SID)
	if sid == "" {
		return false
	}
	if adminsSID != "" && strings.EqualFold(sid, adminsSID) || strings.HasPrefix(sid, "S-1-5-32-") {
		return true
	}
	for _, rid := range []string{"-498", "-512", "-516", "-517", "-518", "-519", "-520", "-521", "-522", "-526", "-527"} {
		if strings.HasSuffix(sid, rid) {
			return true
		}
	}
	return false
}

// signupApproval checks an administrator's choices for request id.
func (s *Server) signupApproval(ctx context.Context, id int64, req *signup.Request, a SignupApproveRequest) (signup.Decision, int, string, error) {
	name := req.Username
	if strings.TrimSpace(a.Username) != "" {
		n, err := signup.NormalizeUsername(a.Username)
		if err != nil {
			return signup.Decision{}, http.StatusBadRequest, "invalid", err
		}
		name = n
	}
	if signup.Reserved(name) {
		return signup.Decision{}, http.StatusBadRequest, "name_unavailable", errors.New("that username is reserved; choose another")
	}
	taken, err := s.signupNameTaken(ctx, name, id, true)
	if err != nil {
		return signup.Decision{}, http.StatusServiceUnavailable, "domain_unavailable", fmt.Errorf("the domain's accounts couldn't be checked: %w", err)
	}
	if taken {
		return signup.Decision{}, http.StatusConflict, "name_unavailable", errors.New("an account or another request already has that name (or one that looks like it); choose another")
	}
	d := signup.Decision{Username: name, Source: signup.SourceLocal, Principal: name, QuotaBytes: a.QuotaBytes, Groups: []string{}}
	// Never a local account on a server whose domain couldn't be read,
	// and the recorded HardyOS Admins group comes from the same reading.
	netbios, adminsSID, on, err := s.signupDomainInfo(ctx)
	if err != nil {
		return d, http.StatusServiceUnavailable, "domain_unavailable", fmt.Errorf("%w; try again", err)
	}
	if on {
		d.Source, d.Principal = signup.SourceDomain, strings.ToUpper(netbios)+`\`+name
		groups, err := s.domainGroups(ctx)
		if err != nil {
			return d, http.StatusServiceUnavailable, "domain_unavailable", err
		}
		powerful := privilegedGroups(groups, adminsSID)
		var privileged []string
		seen := map[string]bool{}
		for _, g := range a.Groups {
			g = strings.TrimSpace(g)
			if domain.CheckGroupName(g) != nil {
				return d, http.StatusBadRequest, "invalid", fmt.Errorf("%q isn't a group name", g)
			}
			i := slices.IndexFunc(groups, func(x domain.Group) bool { return strings.EqualFold(x.Name, g) })
			if i < 0 {
				return d, http.StatusBadRequest, "invalid", fmt.Errorf("the domain has no group %q", g)
			}
			if !seen[strings.ToLower(g)] {
				seen[strings.ToLower(g)] = true
				d.Groups = append(d.Groups, groups[i].Name)
				if powerful[strings.ToLower(groups[i].Name)] {
					privileged = append(privileged, groups[i].Name)
				}
			}
		}
		if len(privileged) > 0 && !a.ConfirmPrivileged {
			return d, http.StatusBadRequest, "confirm_required",
				fmt.Errorf("%s give power over the domain or this server; confirm (confirmPrivileged) to approve with them", strings.Join(privileged, ", "))
		}
		if len(d.Groups) > 32 {
			return d, http.StatusBadRequest, "invalid", errors.New("at most 32 groups")
		}
		if q := a.QuotaBytes; q != nil && *q != 0 && (*q < 1<<20 || *q > smb.MaxHomeQuota) {
			return d, http.StatusBadRequest, "invalid", errors.New("the home folder quota is at least 1 MB and at most 1 PB, or 0 for none")
		}
	} else {
		if len(a.Groups) > 0 {
			return d, http.StatusBadRequest, "invalid", errors.New("local accounts have no groups; set up the domain for groups")
		}
		if a.QuotaBytes != nil {
			return d, http.StatusBadRequest, "invalid", errors.New("local accounts have no home folder; set up the domain and File Services for home folders")
		}
	}
	return d, 0, "", nil
}

func (s *Server) domainGroups(ctx context.Context) ([]domain.Group, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var res priv.DomainGroupsResult
	if err := s.cfg.Priv.Call(ctx, priv.OpDomainGroups, nil, &res); err != nil {
		return nil, err
	}
	return res.Groups, nil
}

func (s *Server) handleSignupApprove(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var a SignupApproveRequest
	if !decodeJSON(w, r, &a) {
		return
	}
	if !s.jobsReady(w) {
		return
	}
	req, err := s.signup.store.Get(r.Context(), id)
	if err != nil {
		writeSignupError(w, err)
		return
	}
	if req.State != signup.StatePending {
		if req.State == signup.StateExpired {
			writeSignupError(w, signup.ErrExpired)
		} else {
			writeSignupError(w, signup.ErrNotPending)
		}
		return
	}
	d, status, code, err := s.signupApproval(r.Context(), id, req, a)
	if err != nil {
		s.record(r, u, "signup.approve", req.Username, audit.Failure, err.Error())
		writeError(w, status, code, err.Error())
		return
	}
	d.By = u.Username
	// The decision is taken here, once (a second approval, one after
	// expiry or one racing a rejection gets 409); the job makes the
	// account and the rest.
	if _, err := s.signup.store.Approve(r.Context(), id, d); err != nil {
		s.record(r, u, "signup.approve", req.Username, audit.Failure, err.Error())
		if errors.Is(err, signup.ErrNameUnavailable) {
			writeError(w, http.StatusConflict, "name_unavailable", "another request already has that name (or one that looks like it); choose another")
			return
		}
		writeSignupError(w, err)
		return
	}
	detail := fmt.Sprintf("request %d as %s (%s)", id, d.Principal, d.Source)
	if len(d.Groups) > 0 {
		detail += " groups=" + strings.Join(d.Groups, ",")
	}
	if d.QuotaBytes != nil {
		detail += " quota=" + strconv.FormatUint(*d.QuotaBytes, 10)
	}
	s.submitSignup(w, r, u, JobKindSignupProvision, "Set up "+d.Username+"'s account", signupJobParams{ID: id}, "signup.approve", detail)
}

type signupJobParams struct {
	ID int64 `json:"id"`
	// Mail: tell the person (rejections only; approvals always do when
	// they left an address).
	Mail bool `json:"mail,omitempty"`
}

func (s *Server) submitSignup(w http.ResponseWriter, r *http.Request, u *auth.User, kind, title string, params signupJobParams, action, detail string) {
	id := params.ID
	uid := u.ID
	j, err := s.cfg.Jobs.Submit(r.Context(), kind, title, params, &uid)
	if err != nil {
		s.record(r, u, action, strconv.FormatInt(id, 10), audit.Failure, err.Error())
		internalError(s, w, err)
		return
	}
	warnings := []string{}
	if err := s.signup.store.SetJob(context.WithoutCancel(r.Context()), id, j.ID); err != nil {
		// The job runs anyway (provisioning is one job at a time, lock
		// "signup"), but the request doesn't name it: say so, so "busy"
		// and the request's job link aren't trusted blindly.
		s.log.Warn("account request: recording its job", "request", id, "job", j.ID, "err", err)
		detail += "; recording the job on the request failed: " + err.Error()
		warnings = append(warnings, "The set-up job started, but the request couldn't be linked to it; follow it in the job list.")
	}
	s.record(r, u, action, strconv.FormatInt(id, 10), audit.Success, detail+"; job "+j.ID)
	writeJSON(w, http.StatusAccepted, JobAccepted{Job: j, Warnings: warnings})
}

// SignupRejectRequest gives an optional reason, and whether to e-mail the
// person (when they left an address and e-mail is set up). Notify defaults
// to on for requests from home and off for those from the internet, whose
// address is only the sender's say-so (decision 592).
type SignupRejectRequest struct {
	Reason string `json:"reason"`
	Notify *bool  `json:"notify"`
}

func (s *Server) handleSignupReject(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var a SignupRejectRequest
	if !decodeJSON(w, r, &a) {
		return
	}
	reason, err := signup.CleanNote(a.Reason)
	if err != nil || len([]rune(reason)) > signup.MaxReason {
		writeError(w, http.StatusBadRequest, "invalid", "the reason is at most 500 characters")
		return
	}
	if !s.jobsReady(w) {
		return
	}
	rej, err := s.signup.store.Reject(r.Context(), id, reason, u.Username)
	if err != nil {
		s.record(r, u, "signup.reject", strconv.FormatInt(id, 10), audit.Failure, err.Error())
		writeSignupError(w, err)
		return
	}
	mail := rej.Origin == signup.OriginHome
	if a.Notify != nil {
		mail = *a.Notify
	}
	s.submitSignup(w, r, u, JobKindSignupReject, "Close the account request", signupJobParams{ID: id, Mail: mail}, "signup.reject",
		fmt.Sprintf("reason given: %t, e-mail: %t", reason != "", mail && rej.Email != ""))
}

// SignupRetryRequest may rename the account when its name was taken
// meanwhile (only before the account was made).
type SignupRetryRequest struct {
	Username string `json:"username"`
}

func (s *Server) handleSignupRetry(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var a SignupRetryRequest
	if !decodeJSON(w, r, &a) {
		return
	}
	if !s.jobsReady(w) {
		return
	}
	req, err := s.signup.store.Get(r.Context(), id)
	if err != nil {
		writeSignupError(w, err)
		return
	}
	if req.State != signup.StateApproved {
		writeError(w, http.StatusConflict, "not_approved", "only an approved request's set-up can be run again")
		return
	}
	if req.Provisioned {
		writeError(w, http.StatusConflict, "done", "everything for this account is already set up")
		return
	}
	// "Not busy" and starting the job are one step (two retries at once).
	s.signup.submitMu.Lock()
	defer s.signup.submitMu.Unlock()
	if cur, err := s.signup.store.Get(r.Context(), id); err == nil {
		req = cur
	}
	if s.signupJobActive(r.Context(), req) {
		writeError(w, http.StatusConflict, "busy", "the request's set-up is still running; wait for it to finish")
		return
	}
	detail := fmt.Sprintf("request %d", id)
	if n := strings.TrimSpace(a.Username); n != "" && !strings.EqualFold(n, req.FinalUsername) {
		name, err := signup.NormalizeUsername(n)
		if err == nil && signup.Reserved(name) {
			err = errors.New("that username is reserved; choose another")
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid", err.Error())
			return
		}
		taken, err := s.signupNameTaken(r.Context(), name, id, true)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "domain_unavailable", err.Error())
			return
		}
		if taken {
			writeError(w, http.StatusConflict, "name_unavailable", "an account or another request already has that name (or one that looks like it); choose another")
			return
		}
		principal := name
		if req.AccountSource == signup.SourceDomain {
			principal = req.Principal[:strings.IndexByte(req.Principal, '\\')+1] + name
		}
		if err := s.signup.store.Rename(r.Context(), id, name, principal); err != nil {
			s.record(r, u, "signup.retry", strconv.FormatInt(id, 10), audit.Failure, err.Error())
			writeError(w, http.StatusConflict, "name_unavailable", err.Error())
			return
		}
		detail += " renamed to " + principal
		req.FinalUsername = name
	} else if req.AccountRef() == "" {
		// The account isn't made yet: its name is checked again, strictly,
		// so nothing someone made under it meanwhile is touched.
		taken, err := s.signupNameTaken(r.Context(), req.FinalUsername, id, true)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "domain_unavailable", err.Error())
			return
		}
		if taken {
			writeError(w, http.StatusConflict, "name_unavailable", "another account has this username now; run it again with another name")
			return
		}
	}
	s.submitSignup(w, r, u, JobKindSignupProvision, "Finish setting up "+req.FinalUsername+"'s account", signupJobParams{ID: id}, "signup.retry", detail)
}

// signupJobActive reports whether the request's latest job is still queued
// or running.
func (s *Server) signupJobActive(ctx context.Context, req *signup.Request) bool {
	if req.JobID == "" || s.cfg.Jobs == nil {
		return false
	}
	j, err := s.cfg.Jobs.Get(ctx, req.JobID)
	if err != nil {
		return false
	}
	return j.State == jobs.Queued || j.State == jobs.Running
}

// ---- jobs ----------------------------------------------------------------------

func (s *Server) registerSignupJobs(m *jobs.Manager) {
	// One request's provisioning at a time across the server: two
	// approvals can't race for a name in the directory.
	lock := func(json.RawMessage) string { return "signup" }
	m.Register(jobs.Kind{Name: JobKindSignupProvision, AdminOnly: true, LockKey: lock, Run: func(jc *jobs.Context) (any, error) {
		var p signupJobParams
		if err := jc.Params(&p); err != nil {
			return nil, err
		}
		prov := s.signupProvisioner(jc)
		res, err := prov.Run(jc, p.ID)
		if res != nil && res.Request != nil {
			for _, st := range res.Request.Steps {
				s.recordSystem(jc, "signup.step", strconv.FormatInt(p.ID, 10), st.Name+" "+st.Status+": "+st.Detail)
			}
		}
		if err != nil {
			if errors.Is(err, signup.ErrIncomplete) && res != nil {
				return nil, fmt.Errorf("%v; see the request in Control Panel › Account requests and run it again", err)
			}
			return nil, err
		}
		s.photosNudge()
		return res, nil
	}})
	m.Register(jobs.Kind{Name: JobKindSignupReject, AdminOnly: true, LockKey: lock, Run: func(jc *jobs.Context) (any, error) {
		var p signupJobParams
		if err := jc.Params(&p); err != nil {
			return nil, err
		}
		jc.Progress(50, "Telling the person")
		req, st, err := s.signupProvisioner(jc).Rejected(jc, p.ID, p.Mail)
		if err != nil {
			return nil, err
		}
		if st.Status == signup.StepFailed {
			return nil, errors.New("the request is rejected, but the e-mail wasn't sent: " + st.Detail)
		}
		return req, nil
	}})
}

// signupProvisioner wires the steps to the real (or test) back ends.
func (s *Server) signupProvisioner(jc *jobs.Context) *signup.Provisioner {
	d := s.signupBackends(jc)
	host := ""
	if s.cfg.PublicHost != nil {
		host = s.cfg.PublicHost()
	}
	if host == "" {
		host, _ = os.Hostname()
	}
	p := &signup.Provisioner{Store: s.signup.store, Users: s.users, Domain: d.Directory, Homes: d.Homes, Mail: d.Mail,
		Apps: d.Apps, Mailer: d.Mailer, ServerName: host, Log: s.log, ClaimLock: s.signup.claimLock}
	if s.cfg.Alerts != nil {
		p.SignInURL = s.cfg.Alerts.Settings(context.Background()).ServerURL
	}
	if jc != nil {
		p.Progress = jc.Progress
	}
	return p
}

func (s *Server) signupBackends(jc *jobs.Context) signupDeps {
	if s.signup.deps != nil {
		return *s.signup.deps
	}
	d := signupDeps{}
	if s.cfg.Priv != nil {
		// A domain that can't be read now still gets the directory: the
		// account step then fails (and can be run again) instead of the
		// job going without one.
		if _, on, err := s.signupDomain(context.Background()); on || err != nil {
			d.Directory = &privDirectoryWriter{pc: s.cfg.Priv}
		}
		d.Homes = &privHomes{pc: s.cfg.Priv}
		d.Apps = &signupApps{s: s}
	}
	if s.cfg.Mail != nil {
		d.Mail = &signupMail{svc: s.cfg.Mail, jc: jc}
	}
	if s.cfg.Alerts != nil {
		d.Mailer = dispatcherMailer{s.cfg.Alerts}
	}
	return d
}

// privDirectoryWriter makes domain accounts with the root ops Control
// Panel › Domain › Users uses.
type privDirectoryWriter struct{ pc *priv.Client }

func (d *privDirectoryWriter) Lookup(ctx context.Context, username string) (*signup.DomainAccount, error) {
	var g domain.UserGroups
	if err := d.pc.Call(ctx, priv.OpDomainUserGroups, priv.DomainUserRef{Username: username}, &g); err != nil {
		return nil, err
	}
	if !g.Exists {
		return &signup.DomainAccount{}, nil
	}
	return &signup.DomainAccount{Exists: true, GUID: strings.ToLower(g.ObjectGUID), Enabled: g.Enabled, PwdLastSet: g.PwdLastSet}, nil
}

func (d *privDirectoryWriter) SetEnabled(ctx context.Context, username, guid string, on bool) error {
	var out domain.User
	return d.pc.Call(ctx, priv.OpDomainUserEnable, priv.DomainUserEnableArgs{Username: username, Enabled: on, ObjectGUID: guid}, &out)
}

func (d *privDirectoryWriter) Create(ctx context.Context, username, displayName, password string) (string, error) {
	given, sur, _ := strings.Cut(strings.TrimSpace(displayName), " ")
	var out domain.User
	if err := d.pc.Call(ctx, priv.OpDomainUserCreate, domain.NewUser{Username: username, GivenName: given, Surname: strings.TrimSpace(sur),
		Password: password}, &out); err != nil {
		return "", err
	}
	return out.ObjectGUID, nil
}

func (d *privDirectoryWriter) AddToGroups(ctx context.Context, username string, groups []string) error {
	var res priv.DomainGroupsResult
	if err := d.pc.Call(ctx, priv.OpDomainGroups, nil, &res); err != nil {
		return err
	}
	for _, g := range groups {
		i := slices.IndexFunc(res.Groups, func(x domain.Group) bool { return strings.EqualFold(x.Name, g) })
		if i < 0 {
			return fmt.Errorf("the domain has no group %q any more", g)
		}
		if slices.ContainsFunc(res.Groups[i].Members, func(m string) bool { return strings.EqualFold(m, username) }) {
			continue
		}
		var out domain.Group
		if err := d.pc.Call(ctx, priv.OpDomainGroupUpdate, domain.GroupUpdate{Name: res.Groups[i].Name, Add: []string{username}}, &out); err != nil {
			return fmt.Errorf("adding to %s: %w", res.Groups[i].Name, err)
		}
	}
	return nil
}

// privHomes makes home folders through files.home.ensure.
type privHomes struct{ pc *priv.Client }

func (h *privHomes) status(ctx context.Context) (*smb.Status, error) {
	var st smb.Status
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := h.pc.Call(ctx, priv.OpFilesStatus, nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (h *privHomes) Available(ctx context.Context) string {
	st, err := h.status(ctx)
	switch {
	case err != nil || !st.Available:
		return "file sharing isn't available on this server"
	case !st.Joined:
		return "File Services hasn't joined the domain"
	case !st.Settings.Homes.Enabled:
		return "home folders are off in File Services"
	}
	return ""
}

func (h *privHomes) defaultQuota(ctx context.Context) uint64 {
	if st, err := h.status(ctx); err == nil {
		return st.Settings.Homes.QuotaBytes
	}
	return 0
}

func (h *privHomes) Ensure(ctx context.Context, username string, quota *uint64) (string, error) {
	var res smb.HomeResult
	if err := h.pc.Call(ctx, priv.OpFilesHomeEnsure, smb.HomeArgs{Username: username, QuotaBytes: quota}, &res); err != nil {
		return "", err
	}
	q := "no quota"
	if res.QuotaBytes > 0 {
		q = fmt.Sprintf("quota %d MB", res.QuotaBytes>>20)
	}
	if res.Created {
		return "made " + res.Dataset + ", " + q, nil
	}
	return res.Dataset + " already there, " + q, nil
}

// signupMail gives the account its mailbox now (the mail server's account
// sync, under the mail jobs' lock).
type signupMail struct {
	svc *manage.Service
	jc  *jobs.Context
}

func (m *signupMail) Available(ctx context.Context) string {
	st, err := m.svc.Store.LoadSettings(ctx)
	switch {
	case err != nil:
		return "the mail server's settings couldn't be read"
	case !st.Enabled:
		return "the mail server is off"
	case st.DefaultDomain == "":
		return "the mail server has no family mail domain"
	}
	return ""
}

func (m *signupMail) EnsureMailbox(ctx context.Context, account string) (string, error) {
	if m.jc != nil {
		defer m.jc.Lock("mail")()
	}
	res, err := m.svc.SyncAccounts(ctx)
	if err != nil {
		return "", err
	}
	if res.Changed() {
		actx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		if _, err := m.svc.Apply(actx, func(float64, string) {}); err != nil {
			return "", fmt.Errorf("the mailbox was made but the mail server didn't take it: %w", err)
		}
	}
	mbs, err := m.svc.Store.Mailboxes(ctx)
	if err != nil {
		return "", err
	}
	for _, mb := range mbs {
		if strings.EqualFold(mb.Account, account) && !mb.Deleting {
			return mb.Address, nil
		}
	}
	return "", errors.New("the mail server made no mailbox for the account")
}

// signupApps puts the account on Photos' and Office's "Who can use it"
// lists when those list people (an empty list is everyone already). Notes
// keeps its files in the home folder and needs nothing more.
type signupApps struct{ s *Server }

func (a *signupApps) Grant(ctx context.Context, principal string) ([]string, error) {
	o, err := a.s.appsStatus(ctx)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, app := range []struct{ id, label string }{{photos.AppID, "Photos"}, {office.AppID, "Office"}} {
		if !slices.ContainsFunc(o.Apps, func(x apps.App) bool { return x.ID == app.id }) {
			continue
		}
		st := a.s.appStore()
		list, err := st.Access(ctx, app.id)
		if err != nil {
			return lines, fmt.Errorf("%s: %w", app.label, err)
		}
		switch {
		case len(list) == 0 || slices.ContainsFunc(list, func(p appstore.Principal) bool { return p.Kind == appstore.KindEveryone }):
			lines = append(lines, app.label+": everyone can use it")
			continue
		case slices.ContainsFunc(list, func(p appstore.Principal) bool {
			return p.Kind == appstore.KindUser && strings.EqualFold(p.Name, principal)
		}):
			lines = append(lines, app.label+": already allowed")
			continue
		}
		next, err := appstore.NormalizePrincipals(append(slices.Clone(list), appstore.Principal{Kind: appstore.KindUser, Name: principal}))
		if err != nil {
			return lines, fmt.Errorf("%s: %w", app.label, err)
		}
		if err := st.SetAccess(ctx, app.id, next); err != nil {
			return lines, fmt.Errorf("%s: %w", app.label, err)
		}
		a.s.recordSystem(ctx, "apps.access", app.id, describeAccess(next)+" (approved account request)")
		lines = append(lines, app.label+": allowed")
	}
	if len(lines) > 0 {
		lines = append(lines, "Notes: uses the home folder")
	}
	return lines, nil
}

// dispatcherMailer sends decision e-mails with the first e-mail channel.
type dispatcherMailer struct{ d *notify.Dispatcher }

func (m dispatcherMailer) Available(ctx context.Context) string {
	if m.d.EmailAvailable(ctx) {
		return ""
	}
	return notify.ErrNoEmailChannel.Error()
}

func (m dispatcherMailer) Send(ctx context.Context, to, subject, body string) error {
	return m.d.SendDirect(ctx, to, subject, body)
}
