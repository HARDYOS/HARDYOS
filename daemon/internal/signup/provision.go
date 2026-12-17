package signup

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"strconv"
	"strings"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

// Step names, in the order they run.
const (
	StepAccount   = "account"
	StepGroups    = "groups"
	StepHome      = "home"
	StepMailbox   = "mailbox"
	StepApps      = "apps"
	StepTwoFactor = "twofactor"
	StepEmail     = "email"
)

var stepOrder = []string{StepAccount, StepGroups, StepHome, StepMailbox, StepApps, StepTwoFactor, StepEmail}

// DomainAccount is what the directory says about one account.
type DomainAccount struct {
	Exists  bool
	GUID    string
	Enabled bool
	// PwdLastSet is when its password was last set (unix seconds, 0:
	// never or unknown).
	PwdLastSet int64
}

// Directory makes domain accounts through the same root operations as
// Control Panel › Domain › Users (domain.user.create, domain.group.update).
type Directory interface {
	Lookup(ctx context.Context, username string) (*DomainAccount, error)
	// Create makes the account with a password and returns its objectGUID.
	// The request's contact address never becomes the account's e-mail
	// (it isn't checked, and another account may use it).
	Create(ctx context.Context, username, displayName, password string) (string, error)
	// AddToGroups puts the account in groups it isn't in yet.
	AddToGroups(ctx context.Context, username string, groups []string) error
	// SetEnabled turns the account on or off (domain.user.enabled), only
	// while the name is still held by the directory object guid.
	SetEnabled(ctx context.Context, username, guid string, on bool) error
}

// Homes makes a domain account's home folder (File Services › Home
// folders) and sets its quota (nil: the default).
type Homes interface {
	// Available is "" when home folders are on, otherwise why not.
	Available(ctx context.Context) string
	Ensure(ctx context.Context, username string, quotaBytes *uint64) (string, error)
}

// Mail gives a domain account its mailbox on the family mail domain.
type Mail interface {
	// Available is "" when the mail server is set up and on, otherwise why
	// not.
	Available(ctx context.Context) string
	// EnsureMailbox returns the account's address once it has a mailbox.
	EnsureMailbox(ctx context.Context, account string) (string, error)
}

// Apps lets the account use the family apps (Photos, Office) through their
// "Who can use it" lists; it returns one line per app.
type Apps interface {
	Grant(ctx context.Context, principal string) ([]string, error)
}

// Mailer sends the person their decision. Only Provisioner and Reject call
// it, after an administrator acted, and only to the request's own contact
// address (decision 592).
type Mailer interface {
	// Available is "" when an e-mail channel is set up, otherwise why not.
	Available(ctx context.Context) string
	Send(ctx context.Context, to, subject, body string) error
}

// Provisioner gives an approved request everything an administrator-made
// account gets. Every step is idempotent and recorded on the request, so
// running it again after a failure carries on where it stopped.
type Provisioner struct {
	Store  *Store
	Users  *auth.Users
	Domain Directory // nil: no domain controller
	Homes  Homes     // nil: home folders aren't available
	Mail   Mail      // nil: no mail server
	Apps   Apps      // nil: no apps to grant
	Mailer Mailer    // nil: no e-mail
	// ServerName and SignInURL go into the e-mail.
	ServerName string
	SignInURL  string
	Log        *slog.Logger
	// Progress reports to the job (nil: nowhere).
	Progress func(pct float64, msg string)
	// RandomPassword replaces the domain account's first password (tests).
	RandomPassword func() string
	// ClaimLock locks an account's claim (hardyd's per-account lock, the
	// one administrators' changes in Domain › Users hold): recording the
	// claim runs under it. nil: no lock.
	ClaimLock func(account string) (unlock func())
}

func (p *Provisioner) progress(pct float64, msg string) {
	if p.Progress != nil {
		p.Progress(pct, msg)
	}
}

func (p *Provisioner) log() *slog.Logger {
	if p.Log != nil {
		return p.Log
	}
	return slog.Default()
}

// Result is how a run went.
type Result struct {
	Request *Request `json:"request"`
	Failed  []string `json:"failed"`
}

// ErrIncomplete is returned when a step failed; the request says which.
var ErrIncomplete = errors.New("some steps failed")

// Run provisions request id, which must be approved.
func (p *Provisioner) Run(ctx context.Context, id int64) (*Result, error) {
	req, err := p.Store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if req.State != StateApproved {
		return nil, ErrNotPending
	}
	steps := map[string]Step{}
	for _, s := range req.Steps {
		steps[s.Name] = s
	}
	save := func(s Step) {
		s.At = p.Store.now()
		steps[s.Name] = s
		if err := p.Store.saveSteps(ctx, id, ordered(steps), false); err != nil {
			p.log().Warn("account request: recording a step", "request", id, "err", err)
		}
	}
	var failed []string
	for i, name := range stepOrder {
		if prev, ok := steps[name]; ok && (prev.Status == StepOK || prev.Status == StepSkipped) {
			continue
		}
		p.progress(float64(10+i*12), stepLabel(name))
		// What an earlier run recorded (a run that stopped while making the
		// account left it "running", with when it started).
		prior := steps[name]
		if name == StepAccount && prior.Status != StepRunning {
			save(Step{Name: name, Status: StepRunning, Detail: "making the account"})
		}
		st := p.step(ctx, name, req, prior)
		save(st)
		if st.Status == StepFailed {
			failed = append(failed, name)
			p.progress(float64(10+i*12), stepLabel(name)+": "+st.Detail)
			if name == StepAccount {
				break // everything else needs the account
			}
		}
		// Later steps see what earlier ones recorded (the account's id).
		if req, err = p.Store.Get(ctx, id); err != nil {
			return nil, err
		}
	}
	done := len(failed) == 0
	if err := p.Store.saveSteps(ctx, id, ordered(steps), done); err != nil {
		return nil, err
	}
	req, err = p.Store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	res := &Result{Request: req, Failed: nonNil(failed)}
	if !done {
		return res, fmt.Errorf("%w: %s", ErrIncomplete, strings.Join(failed, ", "))
	}
	p.progress(100, "The account is ready")
	return res, nil
}

func ordered(m map[string]Step) []Step {
	out := []Step{}
	for _, n := range stepOrder {
		if s, ok := m[n]; ok {
			out = append(out, s)
		}
	}
	return out
}

func stepLabel(name string) string {
	return map[string]string{
		StepAccount: "Making the account", StepGroups: "Adding it to its groups", StepHome: "Making its home folder",
		StepMailbox: "Giving it a mailbox", StepApps: "Letting it use Photos and Office",
		StepTwoFactor: "Requiring two-factor sign-in", StepEmail: "Telling the person",
	}[name]
}

func ok(name, detail string) Step      { return Step{Name: name, Status: StepOK, Detail: detail} }
func skipped(name, detail string) Step { return Step{Name: name, Status: StepSkipped, Detail: detail} }
func failed(name string, err error) Step {
	return Step{Name: name, Status: StepFailed, Detail: oneLine(err.Error())}
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 300 {
		s = string(r[:299]) + "…"
	}
	return s
}

func (p *Provisioner) step(ctx context.Context, name string, req *Request, prior Step) Step {
	domainAcct := req.AccountSource == SourceDomain
	switch name {
	case StepAccount:
		if domainAcct {
			return p.domainAccount(ctx, req, prior)
		}
		return p.localAccount(ctx, req)
	case StepGroups:
		if !domainAcct {
			return skipped(name, "local accounts have no groups")
		}
		if len(req.Groups) == 0 {
			return skipped(name, "no groups chosen (Domain Users only)")
		}
		if err := p.Domain.AddToGroups(ctx, req.FinalUsername, req.Groups); err != nil {
			return failed(name, err)
		}
		return ok(name, "in "+strings.Join(req.Groups, ", "))
	case StepHome:
		if !domainAcct {
			return skipped(name, "home folders are for domain accounts (File Services › Home folders)")
		}
		if p.Homes == nil {
			return skipped(name, "home folders aren't available on this server")
		}
		if why := p.Homes.Available(ctx); why != "" {
			return skipped(name, why)
		}
		detail, err := p.Homes.Ensure(ctx, req.FinalUsername, req.QuotaBytes)
		if err != nil {
			return failed(name, err)
		}
		return ok(name, detail)
	case StepMailbox:
		if !domainAcct {
			return skipped(name, "mailboxes are for domain accounts")
		}
		if p.Mail == nil {
			return skipped(name, "the mail server isn't installed")
		}
		if why := p.Mail.Available(ctx); why != "" {
			return skipped(name, why)
		}
		addr, err := p.Mail.EnsureMailbox(ctx, req.FinalUsername)
		if err != nil {
			return failed(name, err)
		}
		return ok(name, addr)
	case StepApps:
		if p.Apps == nil {
			return skipped(name, "no apps to set up")
		}
		lines, err := p.Apps.Grant(ctx, req.Principal)
		if err != nil {
			return failed(name, err)
		}
		if len(lines) == 0 {
			return skipped(name, "Photos and Office aren't installed")
		}
		return ok(name, strings.Join(lines, "; "))
	case StepTwoFactor:
		// Recorded with the account; written again here if it went missing.
		var err error
		if domainAcct {
			err = auth.RequireMFAForAnchor(ctx, p.Store.DB, req.AccountRef(), reqReason(req))
		} else {
			uid, _ := strconv.ParseInt(req.AccountRef(), 10, 64)
			err = auth.RequireMFAForUser(ctx, p.Store.DB, uid, reqReason(req))
		}
		if err != nil {
			return failed(name, err)
		}
		return ok(name, "set up at the first sign-in (authenticator app or passkey), and kept")
	case StepEmail:
		return p.mailDecision(ctx, req, true, "")
	}
	return failed(name, errors.New("unknown step"))
}

func (p *Provisioner) localAccount(ctx context.Context, req *Request) Step {
	if ref := req.AccountRef(); ref != "" {
		uid, _ := strconv.ParseInt(ref, 10, 64)
		u, err := p.Users.Get(ctx, uid)
		if err != nil || !strings.EqualFold(u.Username, req.FinalUsername) {
			return failed(StepAccount, errors.New("the account made for this request is gone; reject the request and ask for a new one"))
		}
		return ok(StepAccount, "local account "+u.Username)
	}
	hash, err := p.Store.passwordHash(ctx, req.ID)
	if err != nil {
		return failed(StepAccount, err)
	}
	if hash == "" {
		return failed(StepAccount, errors.New("the request's password is gone; ask for a new request"))
	}
	if u, err := p.Users.GetByName(ctx, req.FinalUsername); err == nil {
		// Made by an earlier run that stopped before recording it: it
		// carries this request's own hash. Anything else is someone else's.
		if u.Source == auth.SourceLocal && p.Users.HashIs(ctx, u.ID, hash) {
			if err := p.Store.accountMadeLocal(ctx, req.ID, u.ID); err != nil {
				return failed(StepAccount, err)
			}
			return ok(StepAccount, "local account "+u.Username)
		}
		return failed(StepAccount, ErrNameTaken)
	} else if !errors.Is(err, store.ErrNotFound) {
		return failed(StepAccount, err)
	}
	// Always a user: the role, like a domain account's groups, is only ever
	// raised by an administrator afterwards. The contact address isn't the
	// account's e-mail (decision 591).
	// Made with its two-factor requirement in one transaction: it never
	// exists without it (decision 593).
	u, err := p.Users.CreateHashedRequiringMFA(ctx, auth.NewUser{Username: req.FinalUsername, DisplayName: req.DisplayName, Role: auth.RoleUser}, hash, reqReason(req))
	if err != nil {
		if errors.Is(err, auth.ErrUserExists) {
			return failed(StepAccount, ErrNameTaken)
		}
		return failed(StepAccount, err)
	}
	if err := p.Store.accountMadeLocal(ctx, req.ID, u.ID); err != nil {
		return failed(StepAccount, err)
	}
	return ok(StepAccount, "local account "+u.Username)
}

// ErrNameTaken: the chosen name belongs to an account this request didn't
// make. Retrying with another name is the way on.
var ErrNameTaken = errors.New("another account has this username now (if an earlier run of this request was interrupted while making it, check it in Control Panel › Domain › Users and delete it); retry with another name")

func reqReason(req *Request) string { return fmt.Sprintf("account request %d", req.ID) }

// domainAccount makes the domain account. Its objectGUID is recorded the
// moment it exists, with its two-factor requirement, and only an account
// with that recorded objectGUID is ever this request's: an account found
// under the name without it is someone else's, however recent (decision
// 594). The account is then turned off and the request's password hash
// becomes the claim its first sign-in uses; it is turned on once the
// first second factor is confirmed (decision 593).
func (p *Provisioner) domainAccount(ctx context.Context, req *Request, _ Step) Step {
	if p.Domain == nil {
		return failed(StepAccount, errors.New("this server has no domain controller now; reject the request or set the domain up again"))
	}
	name := req.FinalUsername
	ref := req.AccountRef()
	if ref == "" {
		a, err := p.Domain.Lookup(ctx, name)
		if err != nil {
			return failed(StepAccount, err)
		}
		if a.Exists {
			return failed(StepAccount, ErrNameTaken)
		}
		if h, err := p.Store.passwordHash(ctx, req.ID); err != nil || h == "" {
			return failed(StepAccount, errors.New("the request's password is gone; ask for a new request"))
		}
		guid, err := p.Domain.Create(ctx, name, req.DisplayName, p.randomPassword())
		if err != nil {
			return failed(StepAccount, err)
		}
		if guid == "" {
			if a, err := p.Domain.Lookup(ctx, name); err == nil && a.Exists {
				guid = a.GUID
			}
		}
		if guid == "" {
			return failed(StepAccount, errors.New("the domain account was made but its identity (objectGUID) couldn't be read; delete it in Control Panel › Domain › Users and run this again"))
		}
		if err := p.Store.accountRefDomain(ctx, req.ID, guid, reqReason(req)); err != nil {
			return failed(StepAccount, err)
		}
		ref = guid
	}
	a, err := p.Domain.Lookup(ctx, name)
	if err != nil {
		return failed(StepAccount, err)
	}
	if !a.Exists || !strings.EqualFold(a.GUID, ref) {
		return failed(StepAccount, errors.New("the domain account made for this request is gone or was replaced; reject the request and ask for a new one"))
	}
	// Under the claim lock (an administrator's change in Domain › Users
	// holds it too, and clears the hash first): whether to turn the
	// account off and record the claim is decided on the hash read here,
	// so an administrator's turn-on or Keep off is never undone.
	if p.ClaimLock != nil {
		unlock := p.ClaimLock(name)
		defer unlock()
	}
	hash, err := p.Store.passwordHash(ctx, req.ID)
	if err != nil {
		return failed(StepAccount, err)
	}
	hasClaim, err := p.Store.HasClaimErr(ctx, name)
	if err != nil {
		return failed(StepAccount, err)
	}
	if hash != "" || hasClaim {
		// Off until the first second factor (its first sign-in comes in
		// through the claim).
		if err := p.Domain.SetEnabled(ctx, name, ref, false); err != nil {
			return failed(StepAccount, fmt.Errorf("turning the new account off until two-factor sign-in is set up: %w", err))
		}
	}
	if hash != "" {
		a, err := p.Domain.Lookup(ctx, name)
		if err != nil || !a.Exists || !strings.EqualFold(a.GUID, ref) {
			return failed(StepAccount, errors.New("the domain account changed while it was being set up; reject the request"))
		}
		if err := p.Store.claimDomain(ctx, req.ID, name, ref, a.PwdLastSet); err != nil {
			return failed(StepAccount, err)
		}
	}
	if hash == "" && !hasClaim {
		// An administrator acted in Domain › Users after it was made (which
		// ended the claim and forgot the hash): it's as they set it, and
		// this step didn't turn it off.
		return ok(StepAccount, "domain account "+req.Principal+" made; an administrator changed it in Domain › Users, so it's as they set it")
	}
	return ok(StepAccount, "domain account "+req.Principal+", off until two-factor sign-in is set up at the first sign-in with the password asked for")
}

func (p *Provisioner) randomPassword() string {
	if p.RandomPassword != nil {
		return p.RandomPassword()
	}
	return RandomPassword()
}

// RandomPassword is a 32-character password with every character class
// (the domain's complexity rules), never shown or stored.
func RandomPassword() string {
	const (
		lower  = "abcdefghijkmnopqrstuvwxyz"
		upper  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		digits = "23456789"
		syms   = "-_.+=!@#%"
	)
	all := lower + upper + digits + syms
	pick := func(set string) byte {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			panic(err)
		}
		return set[n.Int64()]
	}
	b := []byte{pick(lower), pick(upper), pick(digits), pick(syms)}
	for len(b) < 32 {
		b = append(b, pick(all))
	}
	return string(b)
}

// mailDecision sends the person the decision once, if they gave an
// address and e-mail is set up.
func (p *Provisioner) mailDecision(ctx context.Context, req *Request, approved bool, reason string) Step {
	if req.Email == "" {
		return skipped(StepEmail, "no contact address given")
	}
	if req.Mailed {
		return ok(StepEmail, "sent")
	}
	if p.Mailer == nil {
		return skipped(StepEmail, "e-mail isn't set up (Control Panel › Notifications)")
	}
	if why := p.Mailer.Available(ctx); why != "" {
		return skipped(StepEmail, why)
	}
	subject, body := DecisionMail(req, approved, reason, p.ServerName, p.SignInURL)
	if err := p.Mailer.Send(ctx, req.Email, subject, body); err != nil {
		return failed(StepEmail, err)
	}
	if err := p.Store.markMailed(ctx, req.ID); err != nil {
		return failed(StepEmail, err)
	}
	return ok(StepEmail, "sent to "+req.Email)
}

// DecisionMail is the short note a person gets. It holds no secret: the
// password is the one they chose.
func DecisionMail(req *Request, approved bool, reason, server, url string) (subject, body string) {
	// No display name: it was typed by whoever sent the request.
	if server == "" {
		server = "HardlineOS"
	}
	if approved {
		subject = "Your account is ready"
		body = fmt.Sprintf("Hello,\n\nYour account on %s is ready. Your username is %s and your password is the one you chose.", server, req.FinalUsername)
		if url != "" {
			body += "\n\nSign in at " + url
		}
		body += "\n\nWhen you first sign in you'll set up two-factor sign-in (an authenticator app or a passkey)."
		return subject, body
	}
	subject = "Your account request"
	body = fmt.Sprintf("Hello,\n\nYour request for an account on %s wasn't approved.", server)
	if reason = strings.TrimSpace(reason); reason != "" {
		body += "\n\n" + reason
	}
	return subject, body
}

// Rejected tells the person their request (rejected by Store.Reject) wasn't
// approved, once, and records how that went.
// Nothing is sent unless sendMail: for a request from the internet the
// address is no one's but the sender's say-so (decision 592).
func (p *Provisioner) Rejected(ctx context.Context, id int64, sendMail bool) (*Request, Step, error) {
	req, err := p.Store.Get(ctx, id)
	if err != nil {
		return nil, Step{}, err
	}
	if req.State != StateRejected {
		return nil, Step{}, ErrNotPending
	}
	st := skipped(StepEmail, "not sent (the administrator chose not to tell them)")
	if sendMail {
		st = p.mailDecision(ctx, req, false, req.RejectReason)
	}
	st.At = p.Store.now()
	if err := p.Store.saveSteps(ctx, id, []Step{st}, false); err != nil {
		return req, st, err
	}
	req, err = p.Store.Get(ctx, id)
	return req, st, err
}
