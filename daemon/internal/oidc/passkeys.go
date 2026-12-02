package oidc

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/hardyos/hardyos/daemon/internal/audit"
	"github.com/hardyos/hardyos/daemon/internal/auth"
)

// Passkeys on the provider's pages (decisions 540-549). The pages stay
// forms that post here; a passkey's answer is put into a hidden field by
// one script of the provider's own (assets/passkey.js), allowed only on
// the pages that offer a passkey (script-src 'self', still no inline
// script and nothing fetched).

// pageCSPPasskey is pageCSP with the provider's own script.
const pageCSPPasskey = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// rp is the relying party for r, or why passkeys don't work here.
func (p *Provider) rp(r *http.Request) (auth.RP, string) {
	if p.cfg.Passkeys == nil || p.cfg.PasskeyRP == nil {
		return auth.RP{}, "passkeys aren't available here"
	}
	return p.cfg.PasskeyRP(r)
}

// passkeyBox is what a page needs to offer a passkey.
type passkeyBox struct {
	options string
	note    string
	totp    bool
}

// secondFactorBox starts a passkey ceremony for the code page of
// challenge tok when u has a passkey that works here.
func (p *Provider) secondFactorBox(r *http.Request, u *auth.User, tok string) passkeyBox {
	box := passkeyBox{totp: true}
	if p.cfg.MFA == nil || p.cfg.Passkeys == nil {
		return box
	}
	st, err := p.cfg.MFA.Status(r.Context(), u)
	if err != nil {
		return box
	}
	box.totp = st.Enabled
	if st.Passkeys == 0 {
		return box
	}
	rp, why := p.rp(r)
	if why != "" {
		box.note = sentence(why)
		return box
	}
	opts, err := p.cfg.Passkeys.BeginLogin(r.Context(), u, rp, auth.CeremonyKey("login", tok))
	switch {
	case err == nil:
		box.options = string(opts)
	case errors.Is(err, auth.ErrNoPasskey):
		box.note = "None of your passkeys works at this address. Use your authenticator app or a recovery code."
	}
	return box
}

func (box passkeyBox) apply(pg *page, action string) {
	pg.TOTP = box.totp
	pg.PasskeyNote = box.note
	if box.options != "" {
		pg.PasskeyOptions, pg.PasskeyMode, pg.PasskeyAction = box.options, "get", action
	}
}

// PasswordlessStarts is how many passwordless sign-ins one address (IPv6
// per /64) may start in 5 minutes on the provider's pages.
const PasswordlessStarts = 30

// passkeysHere reports whether passkeys work for r.
func (p *Provider) passkeysHere(r *http.Request) bool {
	_, why := p.rp(r)
	return why == ""
}

// passwordlessStart starts a passwordless ceremony when the person pressed
// the passkey button on the login page (never on a page load, so loading
// pages fills nothing), bounded per address, one at a time per request
// and browser, and shows the page again with the options.
func (p *Provider) passwordlessStart(w http.ResponseWriter, r *http.Request, base string, a *authRequest, c *Client, b string) {
	if !sameOrigin(r) || !p.macOK(r.PostForm.Get("csrf"), "passkey-start", a.ID, b) {
		p.problem(w, base, http.StatusForbidden, "This form has expired", "Go back to the app and sign in again.")
		return
	}
	ip := p.cfg.ClientIP(r)
	if ok, wait := p.pkStarts.Try("start:" + auth.AddrKey(ip)); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		p.loginForm(w, r, http.StatusTooManyRequests, base, a, c, b, "", "Too many passkey sign-ins were started from here. Try again in a few minutes, or use your password.")
		return
	}
	rp, why := p.rp(r)
	if why != "" {
		p.loginForm(w, r, http.StatusConflict, base, a, c, b, "", sentence(why))
		return
	}
	opts, err := p.cfg.Passkeys.BeginDiscoverable(rp, passwordlessKey(a.ID, b), ip)
	if err != nil {
		p.loginForm(w, r, http.StatusServiceUnavailable, base, a, c, b, "", "Can't start a passkey sign-in right now. Use your password.")
		return
	}
	p.loginFormWith(w, r, http.StatusOK, base, a, c, b, "", "", string(opts))
}

func passwordlessKey(id, browser string) string {
	return auth.CeremonyKey("oidc-discover", id+"\x00"+browser)
}

func (p *Provider) passkeyError(err error) string {
	var rl *auth.CodeRateLimited
	switch {
	case errors.As(err, &rl):
		return sentence(rl.Error())
	case errors.Is(err, auth.ErrNoCeremony), errors.Is(err, auth.ErrPasskeyCloned), errors.Is(err, auth.ErrPasskeyNoUV), errors.Is(err, auth.ErrNoPasskey),
		errors.Is(err, auth.ErrPasskeyAnchor), errors.Is(err, auth.ErrAnchorUnknown):
		return sentence(err.Error())
	}
	return "That passkey wasn't accepted. Try again, or use another way to sign in."
}

// passkeyPost handles the passkey forms: "passkey" (second factor),
// "passkey-enroll" (a first passkey at sign-in) and "passkey-signin"
// (passwordless, from the login page).
func (p *Provider) passkeyPost(w http.ResponseWriter, r *http.Request, base, step string) {
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	if err := r.ParseForm(); err != nil {
		p.problem(w, base, http.StatusBadRequest, "Something went wrong", "Go back to the app and sign in again.")
		return
	}
	a, c, b, ok := p.openRequest(w, r, base, r.PostForm.Get("id"))
	if !ok {
		return
	}
	if step == "passkey-signin" {
		p.passwordlessPost(w, r, base, a, c, b)
		return
	}
	if step == "passkey-start" {
		p.passwordlessStart(w, r, base, a, c, b)
		return
	}
	tok := r.PostForm.Get("challenge")
	if !sameOrigin(r) || !p.macOK(r.PostForm.Get("csrf"), step, a.ID, b, tok) {
		p.problem(w, base, http.StatusForbidden, "This form has expired", "Go back to the app and sign in again.")
		return
	}
	expired := func() {
		p.problem(w, base, http.StatusUnauthorized, "This sign-in has expired", "Go back to the app and sign in again.")
	}
	ch, err := p.chal().Get(tok)
	if err != nil || ch.Outside != p.outside(r) || p.cfg.MFA == nil || p.cfg.Passkeys == nil {
		expired()
		return
	}
	ctx := r.Context()
	u, err := p.cfg.LoadUser(ctx, ch.UserID)
	if err != nil || u.Disabled || p.adminRefused(r, u) {
		p.chal().Done(tok)
		expired()
		return
	}
	ip := p.cfg.ClientIP(r)
	note := publicNote(p.outside(r))
	rp, why := p.rp(r)
	credential := []byte(r.PostForm.Get("credential"))
	switch step {
	case "passkey":
		if ch.Need != auth.NeedCode {
			expired()
			return
		}
		if why != "" {
			p.codePage(w, r, http.StatusConflict, base, a, c, b, tok, u, sentence(why))
			return
		}
		pk, err := p.cfg.Passkeys.FinishLogin(ctx, u, rp, auth.CeremonyKey("login", tok), credential, p.origin(r))
		if err != nil {
			p.audit(ctx, ip, u, "oidc.signin", c.Name, audit.Failure, "two-factor passkey: "+err.Error()+note)
			status := http.StatusUnauthorized
			var rl *auth.CodeRateLimited
			if errors.As(err, &rl) {
				status = http.StatusTooManyRequests
			}
			p.codePage(w, r, status, base, a, c, b, tok, u, p.passkeyError(err))
			return
		}
		p.chal().Done(tok)
		p.audit(ctx, ip, u, "auth.passkey.use", pk.Name, audit.Success, "second factor on the sign-in page"+note)
		now := p.now()
		p.startSessionMFA(w, r, u, now, true)
		p.proceed(w, r, base, a, c, u, now, "password and passkey", true, true)
	case "passkey-enroll":
		if (ch.Need != auth.NeedEnroll && ch.Need != auth.NeedSetupCode) || !ch.SetupOK {
			expired()
			return
		}
		if why != "" {
			expired()
			return
		}
		pk, err := p.cfg.Passkeys.FinishRegistration(ctx, u, rp, auth.CeremonyKey("reg-challenge", tok), credential,
			r.PostForm.Get("name"), r.PostForm.Get("passwordless") == "on")
		if err != nil {
			p.audit(ctx, ip, u, "auth.passkey.add", u.Username, audit.Failure, "from the sign-in page: "+err.Error()+note)
			if errors.Is(err, auth.ErrNoCeremony) {
				expired()
				return
			}
			p.passkeyEnrollPage(w, r, http.StatusUnauthorized, base, a, c, b, tok, u, p.passkeyError(err))
			return
		}
		if err := p.cfg.MFA.FactorAdded(ctx, u.ID); err != nil {
			p.problem(w, base, http.StatusInternalServerError, "Something went wrong", "Go back to the app and sign in again.")
			return
		}
		codes, err := p.cfg.MFA.IssueRecoveryCodes(ctx, u.ID)
		if err != nil {
			p.problem(w, base, http.StatusInternalServerError, "Something went wrong", "Go back to the app and sign in again.")
			return
		}
		p.chal().Done(tok)
		p.audit(ctx, ip, u, "auth.passkey.add", pk.Name, audit.Success, "passkey "+strconv.Quote(pk.Name)+" for "+pk.RPID+", from the sign-in page"+note)
		p.audit(ctx, ip, u, "auth.2fa.enable", u.Username, audit.Success, "passkey added on the sign-in page"+note)
		// Everything signed in before ends (decision 442).
		if p.cfg.SecondFactorSet != nil {
			p.cfg.SecondFactorSet(ctx, u.ID)
		} else if p.cfg.EndSessions != nil {
			p.cfg.EndSessions(ctx, u.ID)
		}
		p.EndUser(ctx, u.ID)
		p.startSessionMFA(w, r, u, p.now(), true)
		next := base + "/login?" + url.Values{"id": {a.ID}}.Encode()
		p.render(w, http.StatusOK, &page{Kind: "recovery", Base: base, Title: "Recovery codes", Heading: "Save your recovery codes",
			Lead:  "Two-factor sign-in is on with your passkey. If you lose it, each of these codes signs you in once. Write them down or print this page now: they aren't shown again.",
			Codes: codes, Link: next, LinkText: "Continue to " + c.Name})
	default:
		expired()
	}
}

// passwordlessPost finishes a sign-in with a passkey and no password: it
// counts as both factors only because the authenticator verified the
// person (decision 541). The same rules as a password sign-in apply:
// local accounts only when allowed, administrators not from the internet
// unless allowed, a domain account must still be usable, and failures
// count per address in the same buckets.
func (p *Provider) passwordlessPost(w http.ResponseWriter, r *http.Request, base string, a *authRequest, c *Client, b string) {
	if !sameOrigin(r) || !p.macOK(r.PostForm.Get("csrf"), "passkey-signin", a.ID, b) {
		p.problem(w, base, http.StatusForbidden, "This form has expired", "Go back to the app and sign in again.")
		return
	}
	ctx := r.Context()
	ip := p.cfg.ClientIP(r)
	public := p.cfg.PublicOrigin(r)
	var lim limiter = p.cfg.Limiter
	key := "pk-ip:" + ip
	if p.notHome(r) {
		lim, key = p.cfg.PublicLimiter, "pub-pk-ip:"+ip
	}
	if ok, wait := lim.Allowed(key); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		p.audit(ctx, ip, nil, "oidc.signin", c.Name, audit.Denied, "passkey: rate limited"+publicNote(public))
		p.loginForm(w, r, http.StatusTooManyRequests, base, a, c, b, "", fmt.Sprintf("Too many failed sign-ins. Try again in %d seconds.", int(math.Ceil(wait.Seconds()))))
		return
	}
	rp, why := p.rp(r)
	if why != "" {
		p.loginForm(w, r, http.StatusConflict, base, a, c, b, "", sentence(why))
		return
	}
	uid, pk, err := p.cfg.Passkeys.FinishDiscoverable(ctx, rp, passwordlessKey(a.ID, b), []byte(r.PostForm.Get("credential")), p.origin(r))
	var u *auth.User
	if err == nil {
		u, err = p.cfg.LoadUser(ctx, uid)
		switch {
		case err != nil:
		case u.Disabled:
			err = auth.ErrDisabledHere
		case u.IdentitySource() != auth.SourceDomain && !p.loadSettings(ctx).localAccounts:
			err = auth.ErrLocalAccount
		case p.adminRefused(r, u):
			err = errAdminPublic
		case u.IdentitySource() == auth.SourceDomain:
			// The directory object must still be the one the row (and so the
			// passkey) belongs to: never re-anchored by a passkey. Then the
			// account must be usable, and its groups and role are refreshed.
			// No domain controller to ask: refused.
			if p.cfg.SignIn == nil || p.cfg.SignIn.Domain == nil {
				err = auth.ErrNoLocalDC
				break
			}
			var fresh *auth.User
			if fresh, err = p.cfg.SignIn.PasskeyDomainAccount(ctx, u); err == nil {
				u = fresh
				if p.adminRefused(r, u) {
					// The refreshed role made it an administrator's.
					err = errAdminPublic
				}
			}
		default:
			if p.cfg.SignIn != nil && p.cfg.SignIn.Users != nil {
				p.cfg.SignIn.Users.TouchLogin(ctx, u.ID)
			}
		}
	}
	if err != nil {
		if !errors.Is(err, auth.ErrNoCeremony) {
			lim.Fail(key)
		}
		p.audit(ctx, ip, u, "oidc.signin", c.Name, audit.Failure, "passkey without password: "+err.Error()+publicNote(public))
		msg := p.passkeyError(err)
		if u != nil && !errors.Is(err, auth.ErrAnchorUnknown) {
			msg = uniformFailure
		}
		p.loginForm(w, r, http.StatusUnauthorized, base, a, c, b, "", msg)
		return
	}
	lim.Succeed(key)
	p.audit(ctx, ip, u, "auth.passkey.use", pk.Name, audit.Success, "passwordless sign-in (verified) on the sign-in page"+publicNote(public))
	now := p.now()
	p.startSessionMFA(w, r, u, now, true)
	p.proceed(w, r, base, a, c, u, now, "passkey without password (verified)", true, true)
}

var errAdminPublic = errors.New("an administrator from a public address")

// passkeyEnrollPage asks for a name and makes the passkey (a first
// passkey during sign-in).
func (p *Provider) passkeyEnrollPage(w http.ResponseWriter, r *http.Request, status int, base string, a *authRequest, c *Client, b, tok string, u *auth.User, msg string) {
	rp, why := p.rp(r)
	if why != "" {
		p.problem(w, base, http.StatusConflict, "Passkeys don't work here", sentence(why))
		return
	}
	opts, err := p.cfg.Passkeys.BeginRegistration(r.Context(), u, rp, auth.CeremonyKey("reg-challenge", tok))
	if err != nil {
		p.problem(w, base, http.StatusServiceUnavailable, "Can't add a passkey right now", sentence(err.Error()))
		return
	}
	p.render(w, status, &page{Kind: "passkey-enroll", Base: base, Title: "Add a passkey", Heading: "Add a passkey",
		Lead:   "Your phone, computer or security key will ask you to confirm. Give the passkey a name so you can tell it apart later.",
		Client: c.Name, ID: a.ID, Challenge: tok, PasskeyCSRF: p.mac("passkey-enroll", a.ID, b, tok), Error: msg,
		PasskeyOptions: string(opts), PasskeyMode: "create", PasskeyAction: "/login/passkey-enroll"})
}

// amrFor is the amr of a sign-in described by how (RFC 8176): a passkey
// is proof of a key ("hwk"); passwordless with user verification also
// "user", never "pwd".
func amrFor(how string, mfa bool) []string {
	switch {
	case strings.HasPrefix(how, "passkey without password"):
		return []string{"hwk", "user", "mfa"}
	case strings.Contains(how, "passkey"):
		return []string{"pwd", "hwk", "mfa"}
	case mfa:
		return []string{"pwd", "otp", "mfa"}
	}
	return []string{"pwd"}
}
