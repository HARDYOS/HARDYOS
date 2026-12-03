package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/hardyos/hardyos/daemon/internal/audit"
	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/cluster"
	"github.com/hardyos/hardyos/daemon/internal/cluster/state"
	"github.com/hardyos/hardyos/daemon/internal/passkeysync"
)

// Passkeys shared across the cluster (decisions 550-559,
// docs/plans/cluster-passkeys.md): the shared base domain, set by an
// administrator in Cluster › Passkeys, and the service that keeps this
// server's copies, registration and migration in step.

func (c *clusterAPI) attachPasskeys() {
	s := c.s
	if s.passkeys == nil {
		return
	}
	c.pks = &passkeysync.Service{M: c.svc.Live(), Passkeys: s.passkeys, Base: s.passkeyBase, Log: s.log,
		Audit: func(ctx context.Context, action, target, detail string) { s.recordSystem(ctx, action, target, detail) },
		// A passkey removed or purged on another server: whatever it
		// signed in here ends too.
		Gone: func(ctx context.Context, uid int64) {
			s.challenges.DropUser(uid)
			s.passkeys.Ceremonies.DropUser(uid)
			// Left without a second factor here: as for a removal made here
			// (544, 546): recovery codes go, an administrator sets one up at
			// the next sign-in.
			name := fmt.Sprint(uid)
			if u, err := s.users.Get(ctx, uid); err == nil {
				name = u.Username
				if s.mfa != nil {
					_ = s.mfa.FactorRemoved(ctx, uid)
					_ = s.mfa.EnrollNowIfNone(ctx, u)
				}
			}
			s.secondFactorSet(ctx, uid)
			s.recordSystem(ctx, "auth.passkey.remove", name, "a shared passkey was removed on another server of the cluster; this account's sessions here ended")
		},
	}
	s.passkeys.Cluster = c.pks
	c.svc.Leaving = append(c.svc.Leaving, c.pks)
	s.mux.Handle("GET /api/v1/cluster/passkeys", s.admin(c.handlePasskeys))
	s.mux.Handle("PUT /api/v1/cluster/passkeys", s.admin(c.handlePasskeysSet))
}

// RunPasskeys keeps shared passkeys in step until ctx ends (hardyd).
func (c *ClusterAPI) RunPasskeys(ctx context.Context) {
	if c != nil && c.c.pks != nil {
		go c.c.pks.Run(ctx)
	}
}

// ClusterPasskeyMember is a server taking part in shared passkeys.
type ClusterPasskeyMember struct {
	Node cluster.NodeID `json:"node"`
	Name string         `json:"name"`
	// Host is the desktop's address passkeys work at on that server.
	Host string `json:"host"`
}

// ClusterPasskeys is GET /cluster/passkeys.
type ClusterPasskeys struct {
	InCluster bool `json:"inCluster"`
	// Base is the shared base ("": passkeys aren't shared).
	Base string `json:"base"`
	// OwnBase is this server's own passkey base (Remote Access or the
	// hostnames); it takes part when it is Base.
	OwnBase string `json:"ownBase"`
	Taking  bool   `json:"taking"`
	Quorate bool   `json:"quorate"`
	// Members take part (each at <desktop>.<base> and sso.<base>).
	Members []ClusterPasskeyMember `json:"members"`
	// Passkeys and Accounts: how many shared passkeys, of how many
	// directory accounts.
	Passkeys int `json:"passkeys"`
	Accounts int `json:"accounts"`
}

func (c *clusterAPI) passkeysView(r *http.Request) ClusterPasskeys {
	st := c.pks.Status(r.Context())
	out := ClusterPasskeys{InCluster: st.InCluster, Base: st.Base, OwnBase: st.OwnBase, Taking: st.Taking, Members: []ClusterPasskeyMember{}}
	out.Quorate = c.pks.Fresh()
	core := c.core()
	if core == nil || core.Info() == nil {
		return out
	}
	snap := core.Machine().Snapshot()
	if snap.Passkeys == nil {
		return out
	}
	accts := map[string]bool{}
	for _, p := range snap.Passkeys.Creds {
		accts[p.Anchor] = true
	}
	out.Passkeys, out.Accounts = len(snap.Passkeys.Creds), len(accts)
	for id, m := range snap.Passkeys.Members {
		name := string(id)
		if n := snap.Nodes[id]; n != nil && n.Name != "" {
			name = n.Name
		}
		out.Members = append(out.Members, ClusterPasskeyMember{Node: id, Name: name, Host: m.Desktop + "." + snap.Passkeys.Base})
	}
	sort.Slice(out.Members, func(i, j int) bool { return out.Members[i].Node < out.Members[j].Node })
	return out
}

func (c *clusterAPI) handlePasskeys(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	writeJSON(w, http.StatusOK, c.passkeysView(r))
}

type clusterPasskeysRequest struct {
	// Base is the shared base ("" stops sharing).
	Base string `json:"base"`
	// Confirm must be the current base when shared passkeys would go
	// (another base, or sharing off).
	Confirm string `json:"confirm,omitempty"`
}

// handlePasskeysSet sets the shared base (decision 551). Synchronous and
// audited like the other passkey changes (decision 548): one entry.
// Changing it or turning sharing off removes every shared passkey from
// the cluster (each server keeps none: they'd stop working anyway under
// another base), so with passkeys shared the current base must be typed.
func (c *clusterAPI) handlePasskeysSet(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req clusterPasskeysRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	core := c.core()
	if core == nil || core.Info() == nil {
		c.err(w, cluster.ErrNotMember)
		return
	}
	base := normBase(req.Base)
	if base != "" {
		if err := state.ValidPasskeyBase(base); err != nil {
			writeError(w, http.StatusBadRequest, "invalid", err.Error())
			return
		}
	}
	cur := c.passkeysView(r)
	if base == cur.Base {
		writeJSON(w, http.StatusOK, cur)
		return
	}
	if cur.Passkeys > 0 && normBase(req.Confirm) != cur.Base {
		writeError(w, http.StatusBadRequest, "confirm_required",
			fmt.Sprintf("%d shared passkeys of %d accounts stop working on every server: type %s to confirm", cur.Passkeys, cur.Accounts, cur.Base))
		return
	}
	// The entry carries what this server saw and the confirmation: the
	// cluster refuses it when the base moved meanwhile or shared passkeys
	// exist that weren't confirmed (a lagging server, two changes at
	// once; decision 562).
	body := state.PasskeyBaseBody{Base: base, From: cur.Base, Confirm: normBase(req.Confirm)}
	if _, err := core.Propose(r.Context(), cluster.CmdPasskeyBase, body, actorOf(u, core.ID())); err != nil {
		c.s.record(r, u, "cluster.passkeys.base", base, audit.Failure, err.Error())
		var re *cluster.ErrRefused
		switch {
		case errors.As(err, &re) && strings.Contains(re.Reason, state.ErrPasskeyBaseMoved.Error()):
			writeError(w, http.StatusConflict, "base_changed", re.Reason+": look again and retry")
		case errors.As(err, &re) && strings.Contains(re.Reason, state.ErrPasskeyBaseConfirm.Error()):
			writeError(w, http.StatusConflict, "confirm_required", re.Reason)
		default:
			c.err(w, err)
		}
		return
	}
	detail := "passkeys of domain accounts are shared under " + base
	if base == "" {
		detail = "passkeys are no longer shared"
	}
	if cur.Passkeys > 0 {
		detail += fmt.Sprintf("; %d shared passkeys under %s removed", cur.Passkeys, cur.Base)
	}
	c.s.record(r, u, "cluster.passkeys.base", strings.TrimSpace(base), audit.Success, detail)
	c.pks.Tick(r.Context())
	writeJSON(w, http.StatusOK, c.passkeysView(r))
}
