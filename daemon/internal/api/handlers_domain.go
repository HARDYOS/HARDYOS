package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/audit"
	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/domain"
	"github.com/hardyos/hardyos/daemon/internal/jobs"
	"github.com/hardyos/hardyos/daemon/internal/priv"
)

// Domain job kinds.
const (
	JobKindDomainProvision = "domain.provision"
	JobKindDomainDestroy   = "domain.destroy"
	JobKindDomainJoin      = "domain.join"
	JobKindDomainLeave     = "domain.leave"
	JobKindDomainRemove    = "domain.remove_dead"
	JobKindDomainAdmins    = "domain.admins_group"
)

// jobSecrets hands a password from a request to the job it starts without
// putting it in the job's parameters (those are kept in the job history).
// A secret lives only in memory, is read once, and expires.
var jobSecrets = &secretBox{m: map[string]secret{}}

type secret struct {
	value   string
	expires time.Time
}

type secretBox struct {
	mu sync.Mutex
	m  map[string]secret
}

func (b *secretBox) put(v string) string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	ref := hex.EncodeToString(buf)
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	for k, s := range b.m {
		if now.After(s.expires) {
			delete(b.m, k)
		}
	}
	b.m[ref] = secret{value: v, expires: now.Add(10 * time.Minute)}
	return ref
}

func (b *secretBox) take(ref string) (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.m[ref]
	delete(b.m, ref)
	if !ok || time.Now().After(s.expires) {
		return "", false
	}
	return s.value, true
}

// domainProvisionParams are the provision job's parameters: the request
// without its password, which waits in jobSecrets.
type domainProvisionParams struct {
	domain.ProvisionArgs
	PasswordRef string `json:"passwordRef"`
}

type domainDestroyParams struct {
	Domain string `json:"domain"`
}

// domainJoinParams: the join request without its password.
type domainJoinParams struct {
	domain.JoinArgs
	PasswordRef string `json:"passwordRef"`
}

type domainLeaveParams struct {
	Domain      string `json:"domain"`
	PasswordRef string `json:"passwordRef"`
}

func registerDomainJobs(m *jobs.Manager, pc *priv.Client) {
	m.Register(jobs.Kind{
		Name:      JobKindDomainProvision,
		AdminOnly: true,
		LockKey:   func(json.RawMessage) string { return "domain" },
		Run: func(jc *jobs.Context) (any, error) {
			var p domainProvisionParams
			if err := jc.Params(&p); err != nil {
				return nil, err
			}
			pw, ok := jobSecrets.take(p.PasswordRef)
			if !ok {
				return nil, errors.New("the Administrator password was lost (HardlineOS restarted); start the setup again")
			}
			args := p.ProvisionArgs
			args.AdminPassword = pw
			jc.Progress(10, "Creating the domain database (this takes about half a minute)")
			ctx, cancel := context.WithTimeout(jc, 8*time.Minute)
			defer cancel()
			var c domain.Config
			if err := pc.Call(ctx, priv.OpDomainProvision, args, &c); err != nil {
				return nil, err
			}
			joinFileServer(jc, pc, pw)
			jc.Progress(100, "The domain controller is running")
			return c, nil
		},
	})
	m.Register(jobs.Kind{
		Name:      JobKindDomainDestroy,
		AdminOnly: true,
		LockKey:   func(json.RawMessage) string { return "domain" },
		Run: func(jc *jobs.Context) (any, error) {
			var p domainDestroyParams
			if err := jc.Params(&p); err != nil {
				return nil, err
			}
			jc.Progress(20, "Stopping the domain controller and deleting the domain")
			ctx, cancel := context.WithTimeout(jc, 3*time.Minute)
			defer cancel()
			if err := pc.Call(ctx, priv.OpDomainDestroy, priv.DomainDestroyArgs{Confirm: p.Domain}, nil); err != nil {
				return nil, err
			}
			leaveFileServer(jc, pc, p.Domain)
			return map[string]string{"deleted": p.Domain}, nil
		},
	})
}

func registerDomainMoreJobs(m *jobs.Manager, pc *priv.Client) {
	lost := errors.New("the Administrator password was lost (HardlineOS restarted); try again")
	m.Register(jobs.Kind{
		Name:      JobKindDomainJoin,
		AdminOnly: true,
		LockKey:   func(json.RawMessage) string { return "domain" },
		Run: func(jc *jobs.Context) (any, error) {
			var p domainJoinParams
			if err := jc.Params(&p); err != nil {
				return nil, err
			}
			pw, ok := jobSecrets.take(p.PasswordRef)
			if !ok {
				return nil, lost
			}
			args := p.JoinArgs
			args.AdminPassword = pw
			jc.Progress(10, "Copying the domain from "+args.Existing+" (about a minute)")
			ctx, cancel := context.WithTimeout(jc, 15*time.Minute)
			defer cancel()
			var c domain.Config
			if err := pc.Call(ctx, priv.OpDomainJoin, args, &c); err != nil {
				return nil, err
			}
			joinFileServer(jc, pc, pw)
			jc.Progress(100, c.DCName+" is running")
			return c, nil
		},
	})
	m.Register(jobs.Kind{
		Name:      JobKindDomainLeave,
		AdminOnly: true,
		LockKey:   func(json.RawMessage) string { return "domain" },
		Run: func(jc *jobs.Context) (any, error) {
			var p domainLeaveParams
			if err := jc.Params(&p); err != nil {
				return nil, err
			}
			pw, ok := jobSecrets.take(p.PasswordRef)
			if !ok {
				return nil, lost
			}
			jc.Progress(20, "Handing over to the other domain controllers")
			ctx, cancel := context.WithTimeout(jc, 10*time.Minute)
			defer cancel()
			if err := pc.Call(ctx, priv.OpDomainLeave, priv.DomainLeaveArgs{AdminPassword: pw}, nil); err != nil {
				return nil, err
			}
			return map[string]string{"left": p.Domain}, nil
		},
	})
	m.Register(jobs.Kind{
		Name:      JobKindDomainRemove,
		AdminOnly: true,
		LockKey:   func(json.RawMessage) string { return "domain" },
		Run: func(jc *jobs.Context) (any, error) {
			var p priv.DomainRemoveDeadArgs
			if err := jc.Params(&p); err != nil {
				return nil, err
			}
			jc.Progress(20, "Taking over from "+p.Name)
			ctx, cancel := context.WithTimeout(jc, 10*time.Minute)
			defer cancel()
			if err := pc.Call(ctx, priv.OpDomainRemoveDead, p, nil); err != nil {
				return nil, err
			}
			return map[string]string{"removed": p.Name}, nil
		},
	})
}

// registerDomainAdminsJob adds the HardyOS Admins job. Sign-in sees the
// recorded SID within DomainInfoTTL (30 s) of it finishing.
func registerDomainAdminsJob(m *jobs.Manager, pc *priv.Client) {
	m.Register(jobs.Kind{
		Name:      JobKindDomainAdmins,
		AdminOnly: true,
		LockKey:   func(json.RawMessage) string { return "domain" },
		Run: func(jc *jobs.Context) (any, error) {
			var p domain.AdminsGroupArgs
			if err := jc.Params(&p); err != nil {
				return nil, err
			}
			jc.Progress(20, "Setting up "+domain.AdminsGroupName)
			ctx, cancel := context.WithTimeout(jc, 2*time.Minute)
			defer cancel()
			var g domain.AdminsGroup
			if err := pc.Call(ctx, priv.OpDomainAdminsGroupCreate, p, &g); err != nil {
				return nil, err
			}
			jc.Progress(100, g.Name+" makes its members HardlineOS administrators")
			return g, nil
		},
	})
}

func (s *Server) domainRoutes() {
	m := s.mux
	m.Handle("GET /api/v1/domain", s.admin(s.handleDomainStatus))
	m.Handle("GET /api/v1/domain/suggest", s.admin(s.handleDomainSuggest))
	m.Handle("POST /api/v1/domain", s.admin(s.handleDomainProvision))
	m.Handle("DELETE /api/v1/domain", s.admin(s.handleDomainDestroy))
	m.Handle("PUT /api/v1/domain/enabled", s.admin(s.handleDomainEnable))
	m.Handle("POST /api/v1/domain/join", s.admin(s.handleDomainJoin))
	m.Handle("POST /api/v1/domain/leave", s.admin(s.handleDomainLeave))
	m.Handle("POST /api/v1/domain/controllers/remove", s.admin(s.handleDomainRemoveDead))
	m.Handle("PUT /api/v1/domain/forwarders", s.admin(s.handleDomainForwarders))

	m.Handle("GET /api/v1/domain/users", s.admin(s.handleDomainUsers))
	m.Handle("POST /api/v1/domain/users", s.admin(s.handleDomainUserCreate))
	m.Handle("PATCH /api/v1/domain/users/{username}", s.admin(s.handleDomainUserUpdate))
	m.Handle("POST /api/v1/domain/users/{username}/password", s.admin(s.handleDomainUserPassword))
	m.Handle("PUT /api/v1/domain/users/{username}/enabled", s.admin(s.handleDomainUserEnable))
	m.Handle("DELETE /api/v1/domain/users/{username}", s.admin(s.handleDomainUserDelete))

	m.Handle("GET /api/v1/domain/groups", s.admin(s.handleDomainGroups))
	m.Handle("POST /api/v1/domain/groups", s.admin(s.handleDomainGroupCreate))
	m.Handle("PATCH /api/v1/domain/groups/{name}", s.admin(s.handleDomainGroupUpdate))
	m.Handle("DELETE /api/v1/domain/groups/{name}", s.admin(s.handleDomainGroupDelete))
	m.Handle("POST /api/v1/domain/admins-group", s.admin(s.handleDomainAdminsGroup))
}

func (s *Server) handleDomainStatus(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	var st domain.Status
	if err := s.cfg.Priv.Call(r.Context(), priv.OpDomainStatus, nil, &st); err != nil {
		s.writePrivError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleDomainSuggest(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var sg domain.Suggestion
	if err := s.cfg.Priv.Call(ctx, priv.OpDomainSuggest, nil, &sg); err != nil {
		s.writePrivError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sg)
}

func (s *Server) handleDomainProvision(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var a domain.ProvisionArgs
	if !decodeJSON(w, r, &a) {
		return
	}
	// Catch the quick mistakes before a long job.
	d, err := domain.NormalizeDomain(a.Domain)
	if err == nil && a.NetBIOS != "" {
		_, err = domain.NormalizeNetBIOS(a.NetBIOS)
	}
	if err == nil {
		err = domain.CheckPassword(a.AdminPassword, "Administrator")
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	var st domain.Status
	if err := s.cfg.Priv.Call(r.Context(), priv.OpDomainStatus, nil, &st); err != nil {
		s.writePrivError(w, err)
		return
	}
	if !st.Available {
		writeError(w, http.StatusConflict, "unavailable", "this HardlineOS build doesn't include the domain controller")
		return
	}
	if st.Provisioned {
		writeError(w, http.StatusConflict, "exists", "a domain ("+st.Config.Domain+") already exists")
		return
	}
	p := domainProvisionParams{ProvisionArgs: a, PasswordRef: jobSecrets.put(a.AdminPassword)}
	p.AdminPassword = ""
	p.Domain = d
	s.submit(w, r, u, JobKindDomainProvision, "Create the domain "+d, p, "domain.provision", d, nil)
}

type domainDestroyRequest struct {
	Confirm string `json:"confirm"`
}

func (s *Server) handleDomainDestroy(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req domainDestroyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	var st domain.Status
	if err := s.cfg.Priv.Call(r.Context(), priv.OpDomainStatus, nil, &st); err != nil {
		s.writePrivError(w, err)
		return
	}
	if !st.Provisioned {
		writeError(w, http.StatusNotFound, "not_found", domain.ErrNotProvisioned.Error())
		return
	}
	if req.Confirm == "" || !strings.EqualFold(strings.TrimSpace(req.Confirm), st.Config.Domain) {
		writeError(w, http.StatusBadRequest, "confirm_required", "type the domain name ("+st.Config.Domain+") to confirm: every account, group and joined computer is deleted")
		return
	}
	s.submit(w, r, u, JobKindDomainDestroy, "Delete the domain "+st.Config.Domain,
		domainDestroyParams{Domain: st.Config.Domain}, "domain.destroy", st.Config.Domain, nil)
}

func (s *Server) handleDomainEnable(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req priv.DomainEnableArgs
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	var st domain.Status
	action := "domain.stop"
	if req.Enabled {
		action = "domain.start"
	}
	if err := s.cfg.Priv.Call(ctx, priv.OpDomainEnable, req, &st); err != nil {
		s.record(r, u, action, "", audit.Failure, err.Error())
		s.writePrivError(w, err)
		return
	}
	s.record(r, u, action, domainName(&st), audit.Success, "")
	writeJSON(w, http.StatusOK, st)
}

func domainName(st *domain.Status) string {
	if st != nil && st.Config != nil {
		return st.Config.Domain
	}
	return ""
}

// domainCall runs a directory change and records it (never the password);
// it reports whether the change worked.
func (s *Server) domainCall(w http.ResponseWriter, r *http.Request, u *auth.User, op, action, target string, args, out any, status int) bool {
	return s.domainCallNote(w, r, u, op, action, target, args, out, status, "")
}

// domainCallNote is domainCall whose error answer ends with failNote (what
// was already done before the root op failed).
func (s *Server) domainCallNote(w http.ResponseWriter, r *http.Request, u *auth.User, op, action, target string, args, out any, status int, failNote string) bool {
	if err := s.cfg.Priv.Call(r.Context(), op, args, out); err != nil {
		if failNote != "" {
			s.record(r, u, action, target, audit.Failure, err.Error()+"; "+failNote)
			var pe *priv.Error
			if errors.As(err, &pe) {
				noted := *pe
				noted.Message = strings.TrimRight(pe.Message, ". ") + ". " + failNote
				s.writePrivError(w, &noted)
			} else {
				writeError(w, http.StatusInternalServerError, "operation_failed", "The change failed. "+failNote)
			}
			return false
		}
		s.record(r, u, action, target, audit.Failure, err.Error())
		s.writePrivError(w, err)
		return false
	}
	s.record(r, u, action, target, audit.Success, "")
	if out == nil {
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	writeJSON(w, status, out)
	return true
}

func (s *Server) handleDomainUsers(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	var res priv.DomainUsersResult
	if err := s.cfg.Priv.Call(r.Context(), priv.OpDomainUsers, nil, &res); err != nil {
		s.writePrivError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDomainUserCreate(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req domain.NewUser
	if !decodeJSON(w, r, &req) {
		return
	}
	var out domain.User
	s.domainCall(w, r, u, priv.OpDomainUserCreate, "domain.user.create", req.Username, req, &out, http.StatusCreated)
}

func (s *Server) handleDomainUserUpdate(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req domain.UserUpdate
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Username = r.PathValue("username")
	var out domain.User
	s.domainCall(w, r, u, priv.OpDomainUserUpdate, "domain.user.update", req.Username, req, &out, http.StatusOK)
}

type domainPasswordRequest struct {
	Password           string `json:"password"`
	MustChangePassword bool   `json:"mustChangePassword"`
}

func (s *Server) handleDomainUserPassword(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req domainPasswordRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name := r.PathValue("username")
	// An administrator's password wins over a waiting account request's
	// (decision 591): the claim ends first, under its lock.
	unlock, note, ok := s.endSignupClaimFirst(w, r, u, "domain.user.password", name)
	if !ok {
		return
	}
	defer unlock()
	var out domain.User
	s.domainCallNote(w, r, u, priv.OpDomainUserPassword, "domain.user.password", name,
		domain.PasswordReset{Username: name, Password: req.Password, MustChangePassword: req.MustChangePassword}, &out, http.StatusOK, note)
}

type enabledRequest struct {
	Enabled bool `json:"enabled"`
}

func (s *Server) handleDomainUserEnable(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req enabledRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name := r.PathValue("username")
	// The administrator's on or off wins (decision 593): the claim ends
	// before the change, so a first second factor can't turn it back on.
	unlock, note, ok := s.endSignupClaimFirst(w, r, u, "domain.user.enabled", name)
	if !ok {
		return
	}
	defer unlock()
	var out domain.User
	s.domainCallNote(w, r, u, priv.OpDomainUserEnable, "domain.user.enabled", name,
		priv.DomainUserEnableArgs{Username: name, Enabled: req.Enabled}, &out, http.StatusOK, note)
}

func (s *Server) handleDomainUserDelete(w http.ResponseWriter, r *http.Request, u *auth.User) {
	name := r.PathValue("username")
	unlock, note, ok := s.endSignupClaimFirst(w, r, u, "domain.user.delete", name)
	if !ok {
		return
	}
	defer unlock()
	s.domainCallNote(w, r, u, priv.OpDomainUserDelete, "domain.user.delete", name, priv.DomainUserRef{Username: name}, nil, 0, note)
}

func (s *Server) handleDomainGroups(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	var res priv.DomainGroupsResult
	if err := s.cfg.Priv.Call(r.Context(), priv.OpDomainGroups, nil, &res); err != nil {
		s.writePrivError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDomainGroupCreate(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req domain.NewGroup
	if !decodeJSON(w, r, &req) {
		return
	}
	var out domain.Group
	s.domainCall(w, r, u, priv.OpDomainGroupCreate, "domain.group.create", req.Name, req, &out, http.StatusCreated)
}

func (s *Server) handleDomainGroupUpdate(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req domain.GroupUpdate
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Name = r.PathValue("name")
	var out domain.Group
	s.domainCall(w, r, u, priv.OpDomainGroupUpdate, "domain.group.update", req.Name, req, &out, http.StatusOK)
}

func (s *Server) handleDomainGroupDelete(w http.ResponseWriter, r *http.Request, u *auth.User) {
	name := r.PathValue("name")
	s.domainCall(w, r, u, priv.OpDomainGroupDelete, "domain.group.delete", name, priv.DomainGroupRef{Name: name}, nil, 0)
}

type adminsGroupRequest struct {
	Adopt bool `json:"adopt"`
}

// handleDomainAdminsGroup creates the HardyOS Admins group and records its
// SID (a job, audited). A group that already has the name but wasn't made
// by HardlineOS is refused (409 admins_group_exists, with its members) unless
// the request says adopt: true.
func (s *Server) handleDomainAdminsGroup(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req adminsGroupRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	st, ok := s.domainStatus(w, r)
	if !ok {
		return
	}
	if !st.Provisioned || st.Config == nil {
		writeError(w, http.StatusNotFound, "not_found", domain.ErrNotProvisioned.Error())
		return
	}
	var res priv.DomainGroupsResult
	if err := s.cfg.Priv.Call(r.Context(), priv.OpDomainGroups, nil, &res); err != nil {
		s.writePrivError(w, err)
		return
	}
	recorded, named := domain.FindAdminsGroup(st.Config, res.Groups)
	if recorded != nil {
		writeError(w, http.StatusConflict, "admins_group_recorded", recorded.Name+" is already the HardyOS Admins group")
		return
	}
	if named != nil && !req.Adopt {
		s.record(r, u, "domain.admins_group.create", named.Name, audit.Failure, "a group with the name exists; not confirmed")
		writeError(w, http.StatusConflict, "admins_group_exists", (&domain.AdminsGroupExistsError{Members: named.Members}).Error())
		return
	}
	title, target := "Create "+domain.AdminsGroupName, domain.AdminsGroupName
	if named != nil {
		title = "Use the existing " + named.Name + " group for HardlineOS administrators"
		target = named.Name + " " + named.SID + " (adopted)"
	}
	s.submit(w, r, u, JobKindDomainAdmins, title, domain.AdminsGroupArgs{Adopt: req.Adopt}, "domain.admins_group.create", target, nil)
}

func (s *Server) domainStatus(w http.ResponseWriter, r *http.Request) (*domain.Status, bool) {
	var st domain.Status
	if err := s.cfg.Priv.Call(r.Context(), priv.OpDomainStatus, nil, &st); err != nil {
		s.writePrivError(w, err)
		return nil, false
	}
	return &st, true
}

func (s *Server) handleDomainJoin(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var a domain.JoinArgs
	if !decodeJSON(w, r, &a) {
		return
	}
	d, err := domain.NormalizeDomain(a.Domain)
	if err == nil && a.AdminPassword == "" {
		err = errors.New("enter the domain's Administrator password")
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	st, ok := s.domainStatus(w, r)
	if !ok {
		return
	}
	if !st.Available {
		writeError(w, http.StatusConflict, "unavailable", "this HardlineOS build doesn't include the domain controller")
		return
	}
	if st.Provisioned {
		writeError(w, http.StatusConflict, "exists", "this server already has the domain "+st.Config.Domain)
		return
	}
	p := domainJoinParams{JoinArgs: a, PasswordRef: jobSecrets.put(a.AdminPassword)}
	p.AdminPassword = ""
	p.Domain = d
	s.submit(w, r, u, JobKindDomainJoin, "Join the domain "+d, p, "domain.join", d+" via "+a.Existing, nil)
}

type domainLeaveRequest struct {
	AdminPassword string `json:"adminPassword"`
}

func (s *Server) handleDomainLeave(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req domainLeaveRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	st, ok := s.domainStatus(w, r)
	if !ok {
		return
	}
	if !st.Provisioned {
		writeError(w, http.StatusNotFound, "not_found", domain.ErrNotProvisioned.Error())
		return
	}
	if len(st.Config.Others) == 0 {
		writeError(w, http.StatusConflict, "only_dc", "this is the domain's only domain controller: delete the domain instead")
		return
	}
	if req.AdminPassword == "" {
		writeError(w, http.StatusBadRequest, "invalid", "enter the domain's Administrator password")
		return
	}
	s.submit(w, r, u, JobKindDomainLeave, "Remove "+st.Config.DCName+" from the domain",
		domainLeaveParams{Domain: st.Config.Domain, PasswordRef: jobSecrets.put(req.AdminPassword)}, "domain.leave", st.Config.DCName, nil)
}

func (s *Server) handleDomainRemoveDead(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req priv.DomainRemoveDeadArgs
	if !decodeJSON(w, r, &req) {
		return
	}
	st, ok := s.domainStatus(w, r)
	if !ok {
		return
	}
	if !st.Provisioned {
		writeError(w, http.StatusNotFound, "not_found", domain.ErrNotProvisioned.Error())
		return
	}
	known := false
	for _, o := range st.Config.Others {
		known = known || (o.Name != "" && strings.EqualFold(o.Name, req.Name))
	}
	if !known {
		writeError(w, http.StatusBadRequest, "invalid", req.Name+" isn't one of the domain's other domain controllers")
		return
	}
	if !strings.EqualFold(strings.TrimSpace(req.Confirm), req.Name) {
		writeError(w, http.StatusBadRequest, "confirm_required", "type "+req.Name+" to confirm")
		return
	}
	s.submit(w, r, u, JobKindDomainRemove, "Remove "+req.Name+" (gone for good)", req, "domain.remove_dead", req.Name, nil)
}

func (s *Server) handleDomainForwarders(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req priv.DomainForwardersArgs
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	var st domain.Status
	target := strings.Join(req.Forwarders, " ")
	if err := s.cfg.Priv.Call(ctx, priv.OpDomainForwarders, req, &st); err != nil {
		s.record(r, u, "domain.forwarders", target, audit.Failure, err.Error())
		s.writePrivError(w, err)
		return
	}
	s.record(r, u, "domain.forwarders", target, audit.Success, "")
	writeJSON(w, http.StatusOK, st)
}
