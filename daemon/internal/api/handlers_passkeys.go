package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/audit"
	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/cluster"
	"github.com/hardyos/hardyos/daemon/internal/hostnames"
	"github.com/hardyos/hardyos/daemon/internal/notify"
	"github.com/hardyos/hardyos/daemon/internal/passkeysync"
	"github.com/hardyos/hardyos/daemon/internal/publish"
)

// Passkeys and security keys (WebAuthn), decisions 540-549,
// docs/plans/passkeys.md. Like the rest of two-factor sign-in these are
// quick hardyd-only changes: synchronous and audited, no job (decision
// 69's exception, as 449 did for authenticators).

// passkeyRP is the relying party for r, or why passkeys can't work here.
//
// The relying party id is Remote Access's base domain, so one passkey
// works on the desktop's own name (<desktop>.<base>) and on the sign-in
// provider (sso.<base>), at home and through NetBird's reverse proxy.
// Only those two origins are accepted: an app on <app>.<base> could ask
// the browser for an assertion for the same relying party, but its origin
// is refused (decision 542). WebAuthn also needs a trusted certificate:
// at home that is the hostnames' wildcard (Control Panel › Hostnames),
// through the gateway NetBird's proxy's. LAN addresses, plain hostnames
// and the self-signed certificate get the authenticator app and recovery
// codes instead.
func (s *Server) passkeyRP(r *http.Request) (auth.RP, string) {
	if s.passkeys == nil || s.cfg.DB == nil {
		return auth.RP{}, "passkeys aren't available on this server"
	}
	if relayedFrom(r) != nil {
		// A ceremony is answered by the server whose origin the browser is
		// on, never through another member (decision 551).
		return auth.RP{}, "passkeys work only on the server you signed in to"
	}
	base, desk := s.passkeyBase(r.Context())
	if base == "" {
		return auth.RP{}, "passkeys need a base domain (Control Panel › Remote Access or Hostnames) and the server's hostnames; use your authenticator app or a recovery code here"
	}
	desktop := desk + "." + base
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, port = r.Host, ""
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host != desktop && host != "sso."+base {
		return auth.RP{}, "passkeys work at https://" + desktop + "; here, use your authenticator app or a recovery code"
	}
	secure := viaGateway(r)
	if !secure && r.TLS != nil {
		active, hbase, _ := s.hosts.snapshot()
		secure = active && hbase == base
	}
	if !secure {
		return auth.RP{}, "passkeys need the server's hostnames with their certificate (Control Panel › Hostnames); use your authenticator app or a recovery code here"
	}
	origin := "https://" + host
	if port != "" && port != "443" && !viaGateway(r) {
		origin += ":" + port
	}
	return auth.RP{ID: base, Origin: origin, Name: "HardlineOS (" + desk + ")"}, ""
}

// passkeyRPFunc is passkeyRP for the sign-in provider (tests replace it).
func (s *Server) passkeyRPFunc() func(*http.Request) (auth.RP, string) {
	if s.passkeyRPOverride != nil {
		return s.passkeyRPOverride
	}
	return s.passkeyRP
}

func (s *Server) rpFor(r *http.Request) (auth.RP, string) { return s.passkeyRPFunc()(r) }

// passkeyNotify tells administrators and the person about a passkey whose
// counter went backwards (it may have been copied), and audits it.
func (s *Server) passkeyNotify(ctx context.Context, e auth.PasskeyEvent) {
	if e.Kind == "shared_clash" {
		// A shared passkey with the credential id of a passkey of this
		// server's own (someone else's): not copied here, the own one
		// left alone (decision 561).
		name := fmt.Sprint(e.UserID)
		if u, err := s.users.Get(ctx, e.UserID); err == nil {
			name = u.Username
		}
		s.recordSystem(ctx, "auth.passkey.shared_clash", name,
			"a passkey shared by the cluster has the credential id of a passkey of this account here; it wasn't copied and this account's passkey was left as it is (credential "+e.Passkey+")")
		return
	}
	if e.Kind != "clone_warning" {
		return
	}
	name := "an account"
	if u, err := s.users.Get(ctx, e.UserID); err == nil {
		name = u.Username
	}
	title := "A passkey of " + name + " may have been copied"
	body := fmt.Sprintf("The passkey %q signed in with a counter lower than before (from %s). It has been turned off; the person can remove it and add it again.", e.Passkey, e.IP)
	if s.cfg.Alerts != nil {
		s.cfg.Alerts.Notify(ctx, notify.Event{Kind: "security.2fa", Severity: notify.SeverityWarning, Title: title, Body: body, Link: "control/security", Time: time.Now()})
	} else if s.cfg.Notify != nil {
		_ = s.cfg.Notify.Send(ctx, notify.Notification{Level: notify.Warning, Title: title, Body: body, Source: "security", AdminOnly: true, Kind: "security.2fa", Link: "control/security"})
	}
	if s.mfa != nil {
		s.mfa.SetNotice(ctx, e.UserID, fmt.Sprintf("Your passkey %q may have been copied, so it was turned off. Remove it in Security and add it again; if you didn't expect this, change your password.", e.Passkey))
	}
	s.recordSystem(ctx, "auth.passkey.clone_warning", name, body)
}

func (s *Server) passkeyRoutes() {
	m := s.mux
	m.HandleFunc("POST /api/v1/auth/login/passkey/options", s.handleLoginPasskeyOptions)
	m.HandleFunc("POST /api/v1/auth/login/passkey", s.handleLoginPasskey)
	m.HandleFunc("POST /api/v1/auth/login/enroll/passkey", s.handleLoginEnrollPasskey)
	m.HandleFunc("POST /api/v1/auth/login/enroll/passkey/confirm", s.handleLoginEnrollPasskeyConfirm)
	m.HandleFunc("POST /api/v1/auth/passkey/options", s.handlePasswordlessOptions)
	m.HandleFunc("POST /api/v1/auth/passkey/login", s.handlePasswordlessLogin)

	m.Handle("GET /api/v1/auth/passkeys", s.authed(s.handlePasskeys))
	m.Handle("POST /api/v1/auth/passkeys/register", s.authed(s.handlePasskeyRegister))
	m.Handle("POST /api/v1/auth/passkeys/register/confirm", s.authed(s.handlePasskeyRegisterConfirm))
	m.Handle("PATCH /api/v1/auth/passkeys/{id}", s.authed(s.handlePasskeyUpdate))
	m.Handle("POST /api/v1/auth/passkeys/{id}/remove", s.authed(s.handlePasskeyRemove))

	m.Handle("GET /api/v1/users/{id}/passkeys", s.admin(s.handleUserPasskeys))
	m.Handle("GET /api/v1/auth/passkeys/impact", s.admin(s.handlePasskeyImpact))
	m.Handle("POST /api/v1/users/{id}/passkeys/remove", s.admin(s.handleUserPasskeysRemove))
}

// writePasskeyError answers a refused passkey.
func (s *Server) writePasskeyError(w http.ResponseWriter, err error) {
	var rl *auth.CodeRateLimited
	switch {
	case errors.As(err, &rl):
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(rl.Wait.Seconds()))))
		writeError(w, http.StatusTooManyRequests, "rate_limited", rl.Error())
	case errors.Is(err, auth.ErrNoCeremony):
		writeError(w, http.StatusConflict, "passkey_expired", err.Error())
	case errors.Is(err, auth.ErrAnchorUnknown):
		writeError(w, http.StatusUnauthorized, "password_first", err.Error())
	case errors.Is(err, auth.ErrNoPasskey):
		writeError(w, http.StatusConflict, "passkey_unavailable", err.Error())
	case errors.Is(err, auth.ErrPasskeyCloned), errors.Is(err, auth.ErrPasskeyNoUV), errors.Is(err, auth.ErrPasskeyAnchor):
		writeError(w, http.StatusUnauthorized, "passkey_refused", err.Error())
	case errors.Is(err, auth.ErrPasskeyRejected):
		writeError(w, http.StatusUnauthorized, "passkey_refused", "that passkey wasn't accepted; try again or use another way to sign in")
	case errors.Is(err, auth.ErrPasskeyName), errors.Is(err, auth.ErrTooManyPasskeys):
		writeError(w, http.StatusBadRequest, "invalid", err.Error())
	case errors.Is(err, auth.ErrTooManyCeremonies):
		writeError(w, http.StatusServiceUnavailable, "busy", err.Error())
	case errors.Is(err, auth.ErrPasskeyNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, auth.ErrLastFactor):
		writeError(w, http.StatusForbidden, "required", err.Error())
	case errors.Is(err, auth.ErrPasskeyStale):
		// The cluster couldn't confirm the use: the person falls back to
		// the authenticator app, a recovery code or the password
		// (decision 555).
		writeError(w, http.StatusServiceUnavailable, "passkey_cluster_unreachable", err.Error())
	case errors.Is(err, auth.ErrPasskeyClusterDown):
		writeError(w, http.StatusServiceUnavailable, "no_quorum", err.Error())
	case errors.Is(err, auth.ErrPasskeyChurn):
		w.Header().Set("Retry-After", "600")
		writeError(w, http.StatusTooManyRequests, "rate_limited", err.Error())
	default:
		internalError(s, w, err)
	}
}

// pkCtx names the person in the cluster log's entry when a passkey change
// or sign-in is shared with the cluster (decision 559).
func (s *Server) pkCtx(r *http.Request, u *auth.User) context.Context {
	return s.pkActor(r.Context(), u)
}

func (s *Server) pkActor(ctx context.Context, u *auth.User) context.Context {
	if u == nil {
		return ctx
	}
	via := cluster.NodeID("")
	if s.cluster != nil {
		if c := s.cluster.core(); c != nil {
			via = c.ID()
		}
	}
	return passkeysync.WithActor(ctx, actorOf(u, via))
}

// pkActorFor is auth.Passkeys.Actor: a passwordless sign-in's entry names
// the person once the passkey says who it is.
func (s *Server) pkActorFor(ctx context.Context, uid int64) context.Context {
	u, err := s.users.Get(ctx, uid)
	if err != nil {
		return ctx
	}
	return s.pkActor(ctx, u)
}

// PasskeyOptions are what the browser passes to navigator.credentials
// (the publicKey member).
type PasskeyOptions struct {
	Options json.RawMessage `json:"options"`
	// Token names a passwordless sign-in (send it back with the answer).
	Token string `json:"token,omitempty"`
}

// loginPasskeyKey binds a second-factor passkey ceremony to its sign-in
// challenge.
func loginPasskeyKey(challenge string) string { return auth.CeremonyKey("login", challenge) }

// passkeyChallenge adds the passkey part to a second-step challenge: the
// factors the account has, and the options when a passkey works here.
func (s *Server) passkeyChallenge(r *http.Request, u *auth.User, lc *LoginChallenge) {
	if s.passkeys == nil {
		return
	}
	ctx := r.Context()
	st, err := s.mfa.Status(ctx, u)
	if err != nil {
		return
	}
	rp, why := s.rpFor(r)
	switch lc.Step {
	case auth.NeedCode:
		if st.Enabled {
			lc.Factors = append(lc.Factors, "totp")
		}
		if st.Passkeys > 0 {
			lc.Factors = append(lc.Factors, "passkey")
			if why != "" {
				lc.PasskeyNote = why
			} else if opts, err := s.passkeys.BeginLogin(ctx, u, rp, loginPasskeyKey(lc.Challenge)); err == nil {
				lc.Passkey = opts
			} else if errors.Is(err, auth.ErrNoPasskey) {
				lc.PasskeyNote = "none of your passkeys works at this address (made for another domain, or turned off); use your authenticator app or a recovery code"
			}
		}
		lc.Factors = append(lc.Factors, "recovery")
	case auth.NeedEnroll, auth.NeedSetupCode:
		lc.Factors = append(lc.Factors, "totp")
		if why == "" {
			lc.Factors = append(lc.Factors, "passkey")
		} else {
			lc.PasskeyNote = why
		}
	}
}

type challengeRequest struct {
	Challenge string `json:"challenge"`
}

// handleLoginPasskeyOptions starts the passkey ceremony of a second step
// again (the first one expired or the person cancelled it).
func (s *Server) handleLoginPasskeyOptions(w http.ResponseWriter, r *http.Request) {
	var req challengeRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	_, u, ok := s.challengeFor(w, r, req.Challenge, auth.NeedCode)
	if !ok {
		return
	}
	rp, why := s.rpFor(r)
	if why != "" {
		writeError(w, http.StatusConflict, "passkey_unavailable", why)
		return
	}
	opts, err := s.passkeys.BeginLogin(r.Context(), u, rp, loginPasskeyKey(req.Challenge))
	if err != nil {
		s.writePasskeyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, PasskeyOptions{Options: opts})
}

type loginPasskeyRequest struct {
	Challenge  string          `json:"challenge"`
	Credential json.RawMessage `json:"credential"`
}

// handleLoginPasskey finishes a sign-in with a passkey as the second
// factor.
func (s *Server) handleLoginPasskey(w http.ResponseWriter, r *http.Request) {
	var req loginPasskeyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	_, u, ok := s.challengeFor(w, r, req.Challenge, auth.NeedCode)
	if !ok {
		return
	}
	rp, why := s.rpFor(r)
	if why != "" {
		writeError(w, http.StatusConflict, "passkey_unavailable", why)
		return
	}
	pk, err := s.passkeys.FinishLogin(s.pkCtx(r, u), u, rp, loginPasskeyKey(req.Challenge), req.Credential, s.origin(r))
	if err != nil {
		s.record(r, u, "auth.login", u.Username, audit.Failure, "two-factor passkey: "+err.Error())
		s.writePasskeyError(w, err)
		return
	}
	s.challenges.Done(req.Challenge)
	s.record(r, u, "auth.passkey.use", pk.Name, audit.Success, "second factor at sign-in"+outsideNote(s.outside(r)))
	s.record(r, u, "auth.login", u.Username, audit.Success, "two-factor: passkey "+strconv.Quote(pk.Name)+outsideNote(s.outside(r)))
	s.startSession(w, r, u, true)
	writeJSON(w, http.StatusOK, s.withMFA(r.Context(), u))
}

// ---- passwordless ------------------------------------------------------------------

// passwordlessLimit is the per-place address bucket of passwordless
// sign-ins (the password sign-in's buckets: decision 156 from outside).
func (s *Server) passwordlessLimit(r *http.Request) (limiter, string) {
	if s.notHome(r) {
		return s.pubLimiter, "pub-pk-ip:" + s.clientIP(r)
	}
	return s.cfg.Limiter, "pk-ip:" + s.clientIP(r)
}

func (s *Server) passwordlessAllowed(w http.ResponseWriter, r *http.Request, lim limiter, key string) bool {
	if ok, wait := lim.Allowed(key); !ok {
		secs := int(math.Ceil(wait.Seconds()))
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		s.record(r, nil, "auth.login", "", audit.Denied, "passkey: rate limited")
		writeError(w, http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("too many failed sign-ins; try again in %d seconds", secs))
		return false
	}
	return true
}

// handlePasswordlessOptions starts a sign-in with a passkey and no
// password (no account named: the authenticator offers its passkeys).
func (s *Server) handlePasswordlessOptions(w http.ResponseWriter, r *http.Request) {
	lim, key := s.passwordlessLimit(r)
	if !s.passwordlessAllowed(w, r, lim, key) {
		return
	}
	// Starting one costs nothing but memory: at most 30 per address in 5
	// minutes (decision 545).
	if ok, wait := s.pkOpts.Try("opts:" + auth.AddrKey(s.clientIP(r))); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many passkey requests; try again in a few minutes")
		return
	}
	rp, why := s.rpFor(r)
	if why != "" {
		writeError(w, http.StatusConflict, "passkey_unavailable", why)
		return
	}
	tok := randomToken()
	opts, err := s.passkeys.BeginDiscoverable(rp, auth.CeremonyKey("discover", tok), s.clientIP(r))
	if err != nil {
		s.writePasskeyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, PasskeyOptions{Options: opts, Token: tok})
}

type passwordlessRequest struct {
	Token      string          `json:"token"`
	Credential json.RawMessage `json:"credential"`
}

// handlePasswordlessLogin finishes it: a passkey its owner allowed to sign
// in on its own, with user verification now, counts as both factors
// (decision 541).
func (s *Server) handlePasswordlessLogin(w http.ResponseWriter, r *http.Request) {
	var req passwordlessRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	lim, key := s.passwordlessLimit(r)
	if !s.passwordlessAllowed(w, r, lim, key) {
		return
	}
	rp, why := s.rpFor(r)
	if why != "" {
		writeError(w, http.StatusConflict, "passkey_unavailable", why)
		return
	}
	if len(req.Token) < 20 || len(req.Token) > 64 {
		writeError(w, http.StatusConflict, "passkey_expired", auth.ErrNoCeremony.Error())
		return
	}
	ctx := r.Context()
	uid, pk, err := s.passkeys.FinishDiscoverable(ctx, rp, auth.CeremonyKey("discover", req.Token), req.Credential, s.origin(r))
	var u *auth.User
	if err == nil {
		if u, err = s.users.Get(ctx, uid); err == nil && u.Disabled {
			err = auth.ErrDisabledHere
		}
		if err == nil && u.Source == auth.SourceDomain {
			// As a password sign-in would: the directory must still have the
			// account, usable and the same object, and its groups and role
			// are refreshed (no domain controller: refused).
			// A passkey never re-anchors the row to another directory object
			// (review H1): PasskeyDomainAccount checks the anchor first.
			var fresh *auth.User
			if fresh, err = s.signin.PasskeyDomainAccount(ctx, u); err == nil {
				u = fresh
			}
		} else if err == nil {
			s.users.TouchLogin(ctx, u.ID)
		}
	}
	if err != nil {
		// The cluster not confirming a shared passkey isn't a wrong
		// answer (decision 555).
		if !errors.Is(err, auth.ErrNoCeremony) && !errors.Is(err, auth.ErrPasskeyStale) && !errors.Is(err, auth.ErrPasskeyClusterDown) {
			lim.Fail(key)
		}
		s.record(r, u, "auth.login", "", audit.Failure, "passkey without password: "+err.Error()+outsideNote(s.outside(r)))
		if u != nil && errors.Is(err, auth.ErrAnchorUnknown) {
			// A domain account not yet tied to its directory object: one
			// password sign-in does that.
			writeError(w, http.StatusUnauthorized, "password_first", "sign in with your password once; after that this passkey signs you in without it")
			return
		}
		if u != nil {
			// The passkey was right but the account can't sign in.
			writeError(w, http.StatusUnauthorized, "bad_credentials", "this account can't sign in")
			return
		}
		s.writePasskeyError(w, err)
		return
	}
	lim.Succeed(key)
	s.record(r, u, "auth.passkey.use", pk.Name, audit.Success, "passwordless sign-in (verified)"+outsideNote(s.outside(r)))
	s.record(r, u, "auth.login", u.Username, audit.Success, "passkey "+strconv.Quote(pk.Name)+" without password, user verified"+outsideNote(s.outside(r)))
	s.startSession(w, r, u, true)
	writeJSON(w, http.StatusOK, s.withMFA(ctx, u))
}

// ---- adding a passkey at sign-in (forced enrollment) --------------------------------

type loginEnrollPasskeyRequest struct {
	Challenge string `json:"challenge"`
	SetupCode string `json:"setupCode"`
}

func (s *Server) handleLoginEnrollPasskey(w http.ResponseWriter, r *http.Request) {
	var req loginEnrollPasskeyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ch, u, ok := s.challengeFor(w, r, req.Challenge, auth.NeedEnroll, auth.NeedSetupCode)
	if !ok {
		return
	}
	rp, why := s.rpFor(r)
	if why != "" {
		writeError(w, http.StatusConflict, "passkey_unavailable", why)
		return
	}
	if ch.Need == auth.NeedSetupCode && !ch.SetupOK {
		// From outside only with an administrator's setup code (decision
		// 443), used up the moment it's accepted.
		if err := s.mfa.ConsumeSetupCode(r.Context(), u.ID, req.SetupCode, s.origin(r)); err != nil {
			s.record(r, u, "auth.passkey.add", u.Username, audit.Failure, "setup code at sign-in: "+err.Error())
			s.writeCodeError(w, err)
			return
		}
		s.challenges.Update(req.Challenge, func(c *auth.Challenge) { c.SetupOK = true })
		s.record(r, u, "users.2fa.setup_code", u.Username, audit.Success, "setup code used at sign-in from outside")
	}
	opts, err := s.passkeys.BeginRegistration(r.Context(), u, rp, auth.CeremonyKey("reg-challenge", req.Challenge))
	if err != nil {
		s.writePasskeyError(w, err)
		return
	}
	s.challenges.Update(req.Challenge, func(c *auth.Challenge) { c.SetupOK = true })
	s.record(r, u, "auth.2fa.enroll_start", u.Username, audit.Success, "passkey at sign-in"+outsideNote(ch.Outside))
	writeJSON(w, http.StatusOK, PasskeyOptions{Options: opts})
}

type passkeyConfirmRequest struct {
	Challenge    string          `json:"challenge,omitempty"`
	Name         string          `json:"name"`
	Passwordless bool            `json:"passwordless"`
	Credential   json.RawMessage `json:"credential"`
}

func (s *Server) handleLoginEnrollPasskeyConfirm(w http.ResponseWriter, r *http.Request) {
	var req passkeyConfirmRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ch, u, ok := s.challengeFor(w, r, req.Challenge, auth.NeedEnroll, auth.NeedSetupCode)
	if !ok {
		return
	}
	if !ch.SetupOK {
		writeError(w, http.StatusConflict, "passkey_expired", auth.ErrNoCeremony.Error())
		return
	}
	rp, why := s.rpFor(r)
	if why != "" {
		writeError(w, http.StatusConflict, "passkey_unavailable", why)
		return
	}
	ctx := s.pkCtx(r, u)
	pk, err := s.passkeys.FinishRegistration(ctx, u, rp, auth.CeremonyKey("reg-challenge", req.Challenge), req.Credential, req.Name, req.Passwordless)
	if err != nil {
		s.record(r, u, "auth.passkey.add", u.Username, audit.Failure, "at sign-in: "+err.Error())
		s.writePasskeyError(w, err)
		return
	}
	codes, err := s.firstFactor(ctx, u)
	if err != nil {
		internalError(s, w, err)
		return
	}
	s.challenges.Done(req.Challenge)
	where := outsideNote(ch.Outside)
	s.record(r, u, "auth.passkey.add", pk.Name, audit.Success, passkeyDetail(pk)+"; at sign-in"+where)
	s.record(r, u, "auth.2fa.enable", u.Username, audit.Success, "passkey added at sign-in"+where)
	s.record(r, u, "auth.login", u.Username, audit.Success, "two-factor: passkey added at sign-in"+where)
	s.startSession(w, r, u, true)
	writeJSON(w, http.StatusOK, EnrollResult{User: s.withMFA(ctx, u), RecoveryCodes: codes})
}

// firstFactor finishes turning two-factor sign-in on with a first
// passkey: recovery codes (returned once), no grace deadline or setup code
// left, and everything signed in before ends (decision 442).
func (s *Server) firstFactor(ctx context.Context, u *auth.User) ([]string, error) {
	if err := s.mfa.FactorAdded(ctx, u.ID); err != nil {
		return nil, err
	}
	codes, err := s.mfa.IssueRecoveryCodes(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	s.secondFactorSet(ctx, u.ID)
	return codes, nil
}

func passkeyDetail(pk *auth.Passkey) string {
	d := "passkey " + strconv.Quote(pk.Name) + " for " + pk.RPID
	if pk.Passwordless {
		d += ", may sign in without the password"
	}
	if pk.AAGUID != "" {
		d += ", model " + pk.AAGUID
	}
	return d
}

// ---- your own passkeys --------------------------------------------------------------

// PasskeyList is the account menu's Security section.
type PasskeyList struct {
	Passkeys []auth.Passkey `json:"passkeys"`
	// Available: passkeys can be added and used at this address.
	Available bool   `json:"available"`
	RPID      string `json:"rpId,omitempty"`
	// Note says why they can't, or where they work.
	Note string `json:"note,omitempty"`
}

func (s *Server) passkeyList(r *http.Request, uid int64) (*PasskeyList, error) {
	list, err := s.passkeys.List(r.Context(), uid)
	if err != nil {
		return nil, err
	}
	rp, why := s.rpFor(r)
	return &PasskeyList{Passkeys: list, Available: why == "", RPID: rp.ID, Note: why}, nil
}

func (s *Server) handlePasskeys(w http.ResponseWriter, r *http.Request, u *auth.User) {
	l, err := s.passkeyList(r, u.ID)
	if err != nil {
		internalError(s, w, err)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

type passwordRequest struct {
	Password string `json:"password"`
}

func sessionKey(s *Server, r *http.Request) string {
	tok, _ := s.sessionToken(r)
	return auth.CeremonyKey("reg-session", tok)
}

func (s *Server) handlePasskeyRegister(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req passwordRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	rp, why := s.rpFor(r)
	if why != "" {
		writeError(w, http.StatusConflict, "passkey_unavailable", why)
		return
	}
	if !s.reauth(w, r, u, req.Password, "auth.passkey.add") {
		return
	}
	opts, err := s.passkeys.BeginRegistration(r.Context(), u, rp, sessionKey(s, r))
	if err != nil {
		s.writePasskeyError(w, err)
		return
	}
	s.record(r, u, "auth.2fa.enroll_start", u.Username, audit.Success, "passkey"+outsideNote(s.outside(r)))
	writeJSON(w, http.StatusOK, PasskeyOptions{Options: opts})
}

// PasskeyAdded is a new passkey, with recovery codes (shown once) when it
// turned two-factor sign-in on.
type PasskeyAdded struct {
	Passkey       *auth.Passkey `json:"passkey"`
	RecoveryCodes []string      `json:"recoveryCodes,omitempty"`
}

func (s *Server) handlePasskeyRegisterConfirm(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req passkeyConfirmRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	rp, why := s.rpFor(r)
	if why != "" {
		writeError(w, http.StatusConflict, "passkey_unavailable", why)
		return
	}
	ctx := s.pkCtx(r, u)
	was, err := s.mfa.Active(ctx, u.ID)
	if err != nil {
		internalError(s, w, err)
		return
	}
	pk, err := s.passkeys.FinishRegistration(ctx, u, rp, sessionKey(s, r), req.Credential, req.Name, req.Passwordless)
	if err != nil {
		s.record(r, u, "auth.passkey.add", u.Username, audit.Failure, err.Error())
		s.writePasskeyError(w, err)
		return
	}
	out := PasskeyAdded{Passkey: pk}
	if !was {
		// Two-factor sign-in is on now: everything signed in before ends,
		// and this browser gets a fresh two-factor session.
		if out.RecoveryCodes, err = s.firstFactor(ctx, u); err != nil {
			internalError(s, w, err)
			return
		}
		s.startSession(w, r, u, true)
		s.record(r, u, "auth.2fa.enable", u.Username, audit.Success, "first passkey")
	}
	s.record(r, u, "auth.passkey.add", pk.Name, audit.Success, passkeyDetail(pk)+outsideNote(s.outside(r)))
	writeJSON(w, http.StatusCreated, out)
}

type passkeyUpdateRequest struct {
	Name         *string `json:"name,omitempty"`
	Passwordless *bool   `json:"passwordless,omitempty"`
	// Password is needed to let a passkey sign in without the password.
	Password string `json:"password,omitempty"`
}

func passkeyIDParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid id")
		return 0, false
	}
	return id, true
}

func (s *Server) handlePasskeyUpdate(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := passkeyIDParam(w, r)
	if !ok {
		return
	}
	var req passkeyUpdateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := s.pkCtx(r, u)
	before, err := s.passkeys.Get(ctx, u.ID, id)
	if err != nil {
		s.writePasskeyError(w, err)
		return
	}
	if req.Passwordless != nil && *req.Passwordless && !before.Passwordless {
		if !s.reauth(w, r, u, req.Password, "auth.passkey.update") {
			return
		}
	}
	pk, err := s.passkeys.Update(ctx, u.ID, id, req.Name, req.Passwordless)
	if err != nil {
		s.record(r, u, "auth.passkey.update", before.Name, audit.Failure, err.Error())
		if errors.Is(err, auth.ErrPasskeyNoUV) {
			writeError(w, http.StatusBadRequest, "invalid", err.Error())
			return
		}
		s.writePasskeyError(w, err)
		return
	}
	var changes []string
	if pk.Name != before.Name {
		changes = append(changes, "renamed "+strconv.Quote(before.Name)+" → "+strconv.Quote(pk.Name))
	}
	if pk.Passwordless != before.Passwordless {
		changes = append(changes, map[bool]string{true: "may sign in without the password", false: "no longer signs in without the password"}[pk.Passwordless])
	}
	if len(changes) > 0 {
		s.record(r, u, "auth.passkey.update", pk.Name, audit.Success, strings.Join(changes, "; "))
	}
	writeJSON(w, http.StatusOK, pk)
}

func (s *Server) handlePasskeyRemove(w http.ResponseWriter, r *http.Request, u *auth.User) {
	id, ok := passkeyIDParam(w, r)
	if !ok {
		return
	}
	var req passwordRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := s.pkCtx(r, u)
	pk, err := s.passkeys.Get(ctx, u.ID, id)
	if err != nil {
		s.writePasskeyError(w, err)
		return
	}
	if auth.MustKeepFactor(ctx, s.cfg.DB, u) {
		st, err := s.mfa.Status(ctx, u)
		if err != nil {
			internalError(s, w, err)
			return
		}
		// Another passkey that works (this base, not clone-warned) or the
		// authenticator app must be left; checked again atomically below.
		if n, err := s.passkeys.UsableExcept(ctx, u.ID, s.rpIDNow(r), id); err != nil {
			internalError(s, w, err)
			return
		} else if !st.Enabled && n == 0 {
			s.writePasskeyError(w, auth.ErrLastFactor)
			return
		}
	}
	if !s.reauth(w, r, u, req.Password, "auth.passkey.remove") {
		return
	}
	if err := s.passkeys.RemoveKeepingFactor(ctx, u, id, s.rpIDNow(r)); err != nil {
		s.writePasskeyError(w, err)
		return
	}
	if err := s.mfa.FactorRemoved(ctx, u.ID); err != nil {
		internalError(s, w, err)
		return
	}
	// Whatever that passkey signed in ends; this browser stays signed in.
	mfa := false
	if tok, ok := s.sessionToken(r); ok {
		if info, err := s.peekSession(ctx, tok); err == nil {
			mfa = info.MFA
		}
	}
	s.passkeys.Ceremonies.DropUser(u.ID)
	s.secondFactorSet(ctx, u.ID)
	s.startSession(w, r, u, mfa)
	detail := passkeyDetail(pk)
	if on, _ := s.mfa.Active(ctx, u.ID); !on {
		detail += "; two-factor sign-in is now off"
	}
	s.record(r, u, "auth.passkey.remove", pk.Name, audit.Success, detail)
	w.WriteHeader(http.StatusNoContent)
}

// ---- administrators -------------------------------------------------------------------

func (s *Server) handleUserPasskeys(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if _, err := s.users.Get(r.Context(), id); err != nil {
		writeUserError(s, w, err)
		return
	}
	list, err := s.passkeys.List(r.Context(), id)
	if err != nil {
		internalError(s, w, err)
		return
	}
	writeJSON(w, http.StatusOK, list)
}

type removeUserPasskeysRequest struct {
	// Confirm must be the account's username.
	Confirm string `json:"confirm"`
	// PasskeyID removes only that passkey (absent: all of them).
	PasskeyID *int64 `json:"passkeyId,omitempty"`
}

// handleUserPasskeysRemove is an administrator removing someone's passkeys
// (a lost phone or key): typed confirmation, audited, and the person is
// signed out everywhere.
func (s *Server) handleUserPasskeysRemove(w http.ResponseWriter, r *http.Request, admin *auth.User) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req removeUserPasskeysRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := s.pkCtx(r, admin)
	t, err := s.users.Get(ctx, id)
	if err != nil {
		writeUserError(s, w, err)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(req.Confirm), t.Username) {
		writeError(w, http.StatusBadRequest, "confirm_required", "type the account's username ("+t.Username+") to remove its passkeys")
		return
	}
	detail := ""
	if req.PasskeyID != nil {
		pk, err := s.passkeys.Get(ctx, t.ID, *req.PasskeyID)
		if err != nil {
			s.writePasskeyError(w, err)
			return
		}
		if err := s.passkeys.Remove(ctx, t.ID, pk.ID); err != nil {
			s.writePasskeyError(w, err)
			return
		}
		detail = passkeyDetail(pk) + " removed"
	} else {
		n, err := s.passkeys.RemoveAll(ctx, t.ID)
		if err != nil {
			internalError(s, w, err)
			return
		}
		detail = fmt.Sprintf("%d passkeys removed", n)
	}
	if err := s.mfa.FactorRemoved(ctx, t.ID); err != nil {
		internalError(s, w, err)
		return
	}
	// An administrator left without a second factor sets one up at the
	// next sign-in, with no new grace period.
	if err := s.mfa.EnrollNowIfNone(ctx, t); err != nil {
		internalError(s, w, err)
		return
	}
	s.challenges.DropUser(t.ID)
	s.passkeys.Ceremonies.DropUser(t.ID)
	s.secondFactorSet(ctx, t.ID)
	detail += "; signed out everywhere and app sign-ins revoked"
	if on, _ := s.mfa.Active(ctx, t.ID); !on {
		detail += "; two-factor sign-in is now off"
	}
	s.record(r, admin, "users.passkey.remove", t.Username, audit.Success, detail)
	writeJSON(w, http.StatusOK, s.withMFA(ctx, t))
}

// passkeyBase is the relying party ID passkeys use on this server (""
// when there is none) and the desktop's label: Remote Access's base
// domain, or, while Remote Access has none (turned off), the base the
// hostnames are active for (decision 542).
func (s *Server) passkeyBase(ctx context.Context) (base, desk string) {
	if s.cfg.DB == nil {
		return "", ""
	}
	base, _ = s.cfg.DB.GetSetting(ctx, publish.SettingBaseDomain)
	base = normBase(base)
	desk = "nas"
	if v, err := s.cfg.DB.GetSetting(ctx, publish.SettingDesktopName); err == nil && v != "" {
		desk = strings.ToLower(v)
	}
	if base == "" {
		if active, hbase, hdesk := s.hosts.snapshot(); active {
			base = hbase
			if hdesk != "" {
				desk = strings.ToLower(hdesk)
			}
		}
	}
	return base, desk
}

// rpIDNow is the relying party ID passkeys work for on this server now
// (whatever address the request came to): what "a passkey that works" is
// measured against when an administrator must keep a second factor. ""
// (no base domain): no passkey counts (decision 544).
func (s *Server) rpIDNow(r *http.Request) string {
	if s.passkeyRPOverride != nil {
		if rp, why := s.passkeyRPOverride(r); why == "" {
			return rp.ID
		}
		return ""
	}
	base, _ := s.passkeyBase(r.Context())
	return base
}

// passkeyBaseAfter is the relying party ID passkeys would use once Remote
// Access is saved as set: its base while publishing is on, else the base
// the hostnames are active for (they stay active only for the same base).
func (s *Server) passkeyBaseAfter(set publish.Settings) string {
	base := ""
	if set.Enabled {
		base = strings.ToLower(strings.TrimSuffix(set.BaseDomain, "."))
	}
	// A desktop name that is one of HardlineOS's own labels turns the
	// hostnames off.
	if active, hbase, _ := s.hosts.snapshot(); active && !hostnames.Reserved(strings.ToLower(strings.TrimSpace(set.DesktopName))) && (base == "" || base == hbase) {
		return hbase
	}
	return base
}

// PasskeyImpact is what a change of the relying party would do to
// passkeys.
type PasskeyImpact struct {
	Current  string               `json:"current"`
	Next     string               `json:"next"`
	Accounts []auth.LosingAccount `json:"accounts"`
}

func (s *Server) passkeyImpactTo(r *http.Request, next string) (*PasskeyImpact, error) {
	cur, _ := s.passkeyBase(r.Context())
	accts, err := s.passkeys.LosingAccounts(r.Context(), cur, next)
	if err != nil {
		return nil, err
	}
	return &PasskeyImpact{Current: cur, Next: next, Accounts: accts}, nil
}

func (s *Server) passkeyImpact(r *http.Request, set publish.Settings) (*PasskeyImpact, error) {
	return s.passkeyImpactTo(r, s.passkeyBaseAfter(set))
}

// passkeyBaseAfterHostnames is the relying party ID after a hostnames
// change: Remote Access's base when it has one (the hostnames don't
// decide it then), else none once they're off (off true) or newBase.
func (s *Server) passkeyBaseAfterHostnames(r *http.Request, off bool, newBase string) string {
	if rb := normBase(s.settingOr(r, publish.SettingBaseDomain)); rb != "" {
		return rb
	}
	if off {
		return ""
	}
	return normBase(newBase)
}

// passkeysKeepWorking refuses (409 passkeys_would_stop, the accounts in
// details) a Remote Access change that would leave accounts whose only
// working second factors are passkeys without them, unless acknowledged.
// They keep their recovery codes (decision 542).
func (s *Server) passkeysKeepWorking(w http.ResponseWriter, r *http.Request, set publish.Settings, ack bool) bool {
	return s.passkeysKeepWorkingTo(w, r, s.passkeyBaseAfter(set), ack)
}

// passkeysKeepWorkingTo is passkeysKeepWorking for any change that makes
// the relying party next (Remote Access saved or left, the hostnames
// turned off, their token forgotten or moved to another base).
func (s *Server) passkeysKeepWorkingTo(w http.ResponseWriter, r *http.Request, next string, ack bool) bool {
	if s.passkeys == nil || ack {
		return true
	}
	imp, err := s.passkeyImpactTo(r, next)
	if err != nil {
		internalError(s, w, err)
		return false
	}
	if len(imp.Accounts) == 0 {
		return true
	}
	var details []string
	for _, a := range imp.Accounts {
		details = append(details, fmt.Sprintf("%s (%d passkeys, %d recovery codes left)", a.Username, a.Passkeys, a.RecoveryCodesLeft))
	}
	after := "passkeys work nowhere"
	if imp.Next != "" {
		after = "passkeys are for " + imp.Next
	}
	writeJSON(w, http.StatusConflict, ErrorResponse{Code: "passkeys_would_stop",
		Message: fmt.Sprintf("Passkeys are made for %s; after this change %s, and these accounts have no other working second factor (they can still use recovery codes). Confirm to go on anyway.", imp.Current, after),
		Details: details})
	return false
}

// ackNote is what the audit detail says when the warning was acknowledged.
func ackNote(ack bool) string {
	if ack {
		return " acknowledgePasskeys=yes"
	}
	return ""
}

// ackQuery reads ?acknowledgePasskeys=true (the hostnames' endpoints).
func ackQuery(r *http.Request) bool {
	v := r.URL.Query().Get("acknowledgePasskeys")
	return v == "true" || v == "1" || v == "yes"
}

// handlePasskeyImpact previews it (admin): ?base= the base Remote Access
// would have ("" = off).
func (s *Server) handlePasskeyImpact(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	base := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("base")))
	imp, err := s.passkeyImpact(r, publish.Settings{Enabled: base != "", BaseDomain: base})
	if err != nil {
		internalError(s, w, err)
		return
	}
	writeJSON(w, http.StatusOK, imp)
}

// normBase is a base domain as passkeys compare it: no spaces or trailing
// dot, lower case.
func normBase(b string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(b), "."))
}

func (s *Server) settingOr(r *http.Request, key string) string {
	v, _ := s.cfg.DB.GetSetting(r.Context(), key)
	return v
}
