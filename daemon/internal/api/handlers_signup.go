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

func newSignupState(db *store.DB) *signupState {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return &signupState{
		store:   &signup.Store{DB: db},
		formKey: key,
		perAddr: &auth.LoginLimiter{MaxFailures: signupPerAddr, Window: signupWindow, Lockout: signupWindow},
		global:  &auth.LoginLimiter{MaxFailures: signupGlobal, Window: signupWindow, Lockout: 10 * time.Minute},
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
	}{{s.signup.perAddr, key}, {s.signup.global, "all"}} {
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

// domainNames are the domain's account and group names (cached for the
// public form; fresh when fresh is set).
func (s *Server) domainNames(ctx context.Context, fresh bool) ([]string, error) {
	if _, on := s.signupDomain(ctx); !on {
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
// runs a domain controller itself (the same check as domain sign-in).
func (s *Server) signupDomain(ctx context.Context) (string, bool) {
	if s.signup.deps != nil && s.signup.deps.DomainOn != nil {
		return s.signup.deps.DomainOn(ctx)
	}
	if s.signin == nil || s.signin.Domain == nil {
		return "", false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	info, err := s.signin.Domain.Info(ctx)
	if err != nil || info == nil || info.LocalKDC == "" {
		return "", false
	}
	return info.NetBIOS, true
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

// claimSignup is SignIn.Claim: the first sign-in of a domain account made
// from a request, with the password the person asked for, sets that
// password in the domain (the root op an administrator's reset uses) and
// uses up the claim. Anything else leaves the sign-in to Kerberos.
func (s *Server) claimSignup(ctx context.Context, name, pw string) {
	if s.signup == nil || s.cfg.Priv == nil || !s.signup.store.HasClaim(ctx, name) {
		return
	}
	c, ok := s.signup.store.MatchClaim(ctx, name, pw)
	if !ok {
		return
	}
	// Only the directory object the request made: an account deleted and
	// made again under the name (or anything else) never gets the
	// request's password.
	if s.signin == nil || s.signin.Domain == nil {
		return
	}
	actx, acancel := context.WithTimeout(ctx, 10*time.Second)
	a, err := s.signin.Domain.Account(actx, c.Account)
	acancel()
	if err != nil {
		return // the directory can't be asked: Kerberos answers as usual
	}
	if !a.Exists || !strings.EqualFold(a.ObjectGUID, c.GUID) {
		_ = s.signup.store.DropClaim(ctx, c.Account)
		s.recordSystem(ctx, "signup.claim", c.Account, "dropped: the account isn't the one the request made")
		return
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	var out domain.User
	if err := s.cfg.Priv.Call(cctx, priv.OpDomainUserPassword, domain.PasswordReset{Username: c.Account, Password: pw}, &out); err != nil {
		s.log.Warn("account request: setting the first password failed", "account", c.Account, "err", err)
		s.recordSystem(ctx, "signup.claim", c.Account, "failed: "+err.Error())
		s.signupNotify(ctx, "An approved account can't sign in",
			fmt.Sprintf("Setting %s's chosen password in the domain failed (%v). Set a password in Control Panel › Domain › Users.", c.Account, err))
		return
	}
	if err := s.signup.store.DropClaim(ctx, c.Account); err != nil {
		s.log.Warn("account request: removing a used claim", "account", c.Account, "err", err)
	}
	s.recordSystem(ctx, "signup.claim", c.Account, fmt.Sprintf("first sign-in of request %d: the chosen password is now the domain password", c.RequestID))
}

// dropSignupClaim forgets a waiting claim for a domain account an
// administrator sets a password for or deletes.
func (s *Server) dropSignupClaim(ctx context.Context, account string) {
	if s.signup != nil {
		if err := s.signup.store.DropClaim(ctx, account); err != nil {
			s.log.Warn("account request: dropping a claim", "account", account, "err", err)
		}
	}
}

// ---- administrators ----------------------------------------------------------------

// SignupSettingsView is the settings with what the approval dialog needs.
type SignupSettingsView struct {
	signup.Settings
	// Domain: approvals make domain accounts (this server runs a domain
	// controller); otherwise local accounts.
	Domain  bool   `json:"domain"`
	NetBIOS string `json:"netbios"`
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
	v.NetBIOS, v.Domain = s.signupDomain(r.Context())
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
	netbios, on := s.signupDomain(ctx)
	if on {
		d.Source, d.Principal = signup.SourceDomain, strings.ToUpper(netbios)+`\`+name
		groups, err := s.domainGroupNames(ctx)
		if err != nil {
			return d, http.StatusServiceUnavailable, "domain_unavailable", err
		}
		seen := map[string]bool{}
		for _, g := range a.Groups {
			g = strings.TrimSpace(g)
			if domain.CheckGroupName(g) != nil {
				return d, http.StatusBadRequest, "invalid", fmt.Errorf("%q isn't a group name", g)
			}
			i := slices.IndexFunc(groups, func(x string) bool { return strings.EqualFold(x, g) })
			if i < 0 {
				return d, http.StatusBadRequest, "invalid", fmt.Errorf("the domain has no group %q", g)
			}
			if !seen[strings.ToLower(g)] {
				seen[strings.ToLower(g)] = true
				d.Groups = append(d.Groups, groups[i])
			}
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

func (s *Server) domainGroupNames(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var res priv.DomainGroupsResult
	if err := s.cfg.Priv.Call(ctx, priv.OpDomainGroups, nil, &res); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(res.Groups))
	for _, g := range res.Groups {
		out = append(out, g.Name)
	}
	return out, nil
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
	s.submitSignup(w, r, u, JobKindSignupProvision, "Set up "+d.Username+"'s account", id, "signup.approve", detail)
}

type signupJobParams struct {
	ID int64 `json:"id"`
}

func (s *Server) submitSignup(w http.ResponseWriter, r *http.Request, u *auth.User, kind, title string, id int64, action, detail string) {
	uid := u.ID
	j, err := s.cfg.Jobs.Submit(r.Context(), kind, title, signupJobParams{ID: id}, &uid)
	if err != nil {
		s.record(r, u, action, strconv.FormatInt(id, 10), audit.Failure, err.Error())
		internalError(s, w, err)
		return
	}
	_ = s.signup.store.SetJob(r.Context(), id, j.ID)
	s.record(r, u, action, strconv.FormatInt(id, 10), audit.Success, detail+"; job "+j.ID)
	writeJSON(w, http.StatusAccepted, JobAccepted{Job: j, Warnings: []string{}})
}

// SignupRejectRequest gives an optional reason (sent to the person when
// they left an address and e-mail is set up).
type SignupRejectRequest struct {
	Reason string `json:"reason"`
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
	if _, err := s.signup.store.Reject(r.Context(), id, reason, u.Username); err != nil {
		s.record(r, u, "signup.reject", strconv.FormatInt(id, 10), audit.Failure, err.Error())
		writeSignupError(w, err)
		return
	}
	s.submitSignup(w, r, u, JobKindSignupReject, "Tell the person their request wasn't approved", id, "signup.reject", "reason given: "+strconv.FormatBool(reason != ""))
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
	}
	s.submitSignup(w, r, u, JobKindSignupProvision, "Finish setting up "+req.FinalUsername+"'s account", id, "signup.retry", detail)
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
		req, st, err := s.signupProvisioner(jc).Rejected(jc, p.ID)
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
		Apps: d.Apps, Mailer: d.Mailer, ServerName: host, Log: s.log}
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
		if _, on := s.signupDomain(context.Background()); on {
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
	var res priv.DomainUsersResult
	if err := d.pc.Call(ctx, priv.OpDomainUsers, nil, &res); err != nil {
		return nil, err
	}
	for _, u := range res.Users {
		if strings.EqualFold(u.Username, username) {
			a := &signup.DomainAccount{Exists: true, GUID: u.ObjectGUID}
			if t, err := time.Parse(time.RFC3339, u.Created); err == nil {
				a.Created = t
			}
			return a, nil
		}
	}
	return &signup.DomainAccount{}, nil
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
