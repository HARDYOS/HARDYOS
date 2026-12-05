package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/jobs"
	"github.com/hardyos/hardyos/daemon/internal/priv"
)

// Boot disk job kinds.
const (
	JobKindBootReplace = "storage.boot.replace"
	JobKindBootAttach  = "storage.boot.attach"
	JobKindBootDetach  = "storage.boot.detach"
)

// registerBootJobs adds the boot disk jobs. Their result is the boot pool's
// status plus warnings: problems that didn't stop the operation, such as
// the firmware's boot entries (decision 571). Warnings also go in the job's
// last message and the audit log.
func (s *Server) registerBootJobs(m *jobs.Manager, pc *priv.Client) {
	lock := func(json.RawMessage) string { return "boot-disks" }
	run := func(op, msg string, args func(*jobs.Context) (any, error)) func(*jobs.Context) (any, error) {
		return func(jc *jobs.Context) (any, error) {
			a, err := args(jc)
			if err != nil {
				return nil, err
			}
			jc.Progress(10, msg)
			ctx, cancel := context.WithTimeout(jc, 15*time.Minute)
			defer cancel()
			var res priv.BootResult
			if err := pc.Call(ctx, op, a, &res); err != nil {
				return nil, err
			}
			if res.Warnings == nil {
				res.Warnings = []string{}
			}
			if len(res.Warnings) > 0 {
				w := strings.Join(res.Warnings, "; ")
				jc.Progress(100, "Done, with a warning: "+w)
				s.recordSystem(context.WithoutCancel(jc), "storage.boot.warning", op+" (job "+jc.ID()+")", w)
			}
			return res, nil
		}
	}
	m.Register(jobs.Kind{Name: JobKindBootReplace, AdminOnly: true, LockKey: lock, Run: run(priv.OpBootReplace,
		"Partitioning the new disk and installing the boot loader",
		func(jc *jobs.Context) (any, error) {
			var a priv.BootReplaceArgs
			return a, jc.Params(&a)
		})})
	m.Register(jobs.Kind{Name: JobKindBootAttach, AdminOnly: true, LockKey: lock, Run: run(priv.OpBootAttach,
		"Partitioning the new disk and installing the boot loader",
		func(jc *jobs.Context) (any, error) {
			var a priv.BootAttachArgs
			return a, jc.Params(&a)
		})})
	m.Register(jobs.Kind{Name: JobKindBootDetach, AdminOnly: true, LockKey: lock, Run: run(priv.OpBootDetach,
		"Removing the disk from the boot mirror",
		func(jc *jobs.Context) (any, error) {
			var a priv.BootDetachArgs
			return a, jc.Params(&a)
		})})
}

func (s *Server) bootRoutes() {
	if s.cfg.Jobs != nil && s.cfg.Priv != nil {
		s.registerBootJobs(s.cfg.Jobs, s.cfg.Priv)
	}
	m := s.mux
	m.Handle("GET /api/v1/storage/boot", s.admin(s.handleBootDisks))
	m.Handle("POST /api/v1/storage/boot/replace", s.admin(s.handleBootReplace))
	m.Handle("POST /api/v1/storage/boot/attach", s.admin(s.handleBootAttach))
	m.Handle("POST /api/v1/storage/boot/detach", s.admin(s.handleBootDetach))
}

func (s *Server) handleBootDisks(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	var res priv.BootDisksResult
	if err := s.cfg.Priv.Call(r.Context(), priv.OpBootDisks, nil, &res); err != nil {
		s.writePrivError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBootReplace(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var a priv.BootReplaceArgs
	if !decodeJSON(w, r, &a) {
		return
	}
	if !a.ConfirmWipe {
		writeError(w, http.StatusBadRequest, "invalid", "confirmWipe must be true: the new disk will be erased")
		return
	}
	s.submit(w, r, u, JobKindBootReplace, "Replace a boot disk", a, "storage.boot.replace", a.Old+" -> "+a.Disk, nil)
}

func (s *Server) handleBootAttach(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var a priv.BootAttachArgs
	if !decodeJSON(w, r, &a) {
		return
	}
	if !a.ConfirmWipe {
		writeError(w, http.StatusBadRequest, "invalid", "confirmWipe must be true: the new disk will be erased")
		return
	}
	s.submit(w, r, u, JobKindBootAttach, "Add a boot disk", a, "storage.boot.attach", a.Disk, nil)
}

func (s *Server) handleBootDetach(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var a priv.BootDetachArgs
	if !decodeJSON(w, r, &a) {
		return
	}
	s.submit(w, r, u, JobKindBootDetach, "Remove a boot disk", a, "storage.boot.detach", a.Device, nil)
}
