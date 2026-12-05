// Package ha is the cluster's high-availability coordinator
// (docs/plans/cluster.md section 7): it runs on the Raft leader when that is
// a HardlineOS node, notices compute nodes that died, lost the storage network
// or the LAN, declares them dead or isolated in the log, waits for the
// storage node to confirm it has cut them off, and only then places their
// HA workloads elsewhere. It never recovers anything before a confirmed
// storage fence, never removes a voter and never forces quorum.
package ha

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/cluster"
	"github.com/hardyos/hardyos/daemon/internal/cluster/placement"
	"github.com/hardyos/hardyos/daemon/internal/cluster/state"
)

// Cluster is what the coordinator uses of part A's Membership.
type Cluster interface {
	Self() (cluster.Node, error)
	State() cluster.State
	Leader() (cluster.NodeID, bool)
	Quorate() (bool, time.Time)
	Health(ctx context.Context) ([]cluster.Health, error)
	Propose(ctx context.Context, t cluster.CommandType, body any, actor cluster.Actor) (uint64, error)
}

// Actions runs each of the coordinator's changes as an audited system job
// (kind, title, target) on this node.
type Actions interface {
	Run(ctx context.Context, kind, title, target string, fn func(ctx context.Context) error) error
}

// LiveMover moves a VM live (LAN isolation, fail back).
type LiveMover interface {
	Move(ctx context.Context, r cluster.MoveRequest, actor cluster.Actor) (*cluster.MoveResult, error)
}

// MigrationResolver ends a live migration whose two-node grant stood too
// long, after asking root on both nodes what runs (moves.Mover).
type MigrationResolver interface {
	ResolveMigration(ctx context.Context, w cluster.WorkloadRef, gen uint64, from, to cluster.NodeID, actor cluster.Actor, reason string) (cluster.NodeID, error)
}

// Job kinds of the coordinator's actions.
const (
	JobDead     = "cluster.ha.dead"
	JobIsolate  = "cluster.ha.isolate"
	JobRecover  = "cluster.ha.recover"
	JobRelocate = "cluster.ha.relocate"
	JobPending  = "cluster.ha.pending"
	JobCollapse = "cluster.ha.migration"
	JobEvacuate = "cluster.ha.evacuate"
	JobFailBack = "cluster.ha.failback"
)

// Status is the coordinator's view, for the HA page.
type Status struct {
	Active      bool                      `json:"active"` // this node coordinates (it is the leader)
	LeaderSince time.Time                 `json:"leaderSince,omitzero"`
	StorageLost bool                      `json:"storageLost"`
	Suspect     []cluster.NodeID          `json:"suspect"`
	LastHeard   map[cluster.NodeID]string `json:"lastHeard"` // ago, for display
	Recent      []Event                   `json:"recent"`
}

// Event is one thing the coordinator did or saw.
type Event struct {
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"`
	Target   string    `json:"target"`
	Message  string    `json:"message"`
	Problem  string    `json:"problem,omitempty"`
	Workload string    `json:"workload,omitempty"`
}

// Coordinator is the leader's HA loop.
type Coordinator struct {
	Cluster   Cluster
	Scheduler *placement.Scheduler
	Actions   Actions
	// Requirements is what a workload needs (cached from its owner; nil
	// or a nil answer: nothing known beyond the state).
	Requirements func(w cluster.WorkloadRef) *cluster.Requirements
	// Power powers dead nodes off before they are declared dead (IPMI /
	// Redfish, later); nil or fence.NoPower: storage fencing only.
	Power cluster.PowerFencer
	// Mover moves VMs live off LAN-isolated nodes and for fail back
	// (optional).
	Mover LiveMover
	// Migrations ends live migrations whose grant stood longer than the
	// source's send limit and a margin (state.MigrationGrantTimeout).
	Migrations MigrationResolver
	// EvacuateLANIsolated: live-migrate HA VMs off a node whose LAN alone
	// failed (default on; section 7.4).
	EvacuateLANIsolated *bool
	Now                 func() time.Time
	Log                 *slog.Logger
	// OnFailover hears about every recovery decision (a workload placed on
	// a new server, or nowhere to run): history and alerts (decision 484).
	OnFailover func(Failover)
	// LiveOK is the network check of a live move between two servers
	// (decision 487: every live move, the coordinator's own evacuations
	// too; restarts and failovers never wait for it). nil: no check yet
	// (the cluster's netcheck supplies the pair-scoped one).
	LiveOK func(ctx context.Context, from, to cluster.NodeID) (bool, string)

	mu           sync.Mutex
	leader       bool
	leaderSince  time.Time
	lastHeard    map[cluster.NodeID]time.Time
	storageBad   map[cluster.NodeID]time.Time
	lanBad       map[cluster.NodeID]time.Time
	evacuated    map[cluster.NodeID]bool
	evacRetry    map[cluster.NodeID]time.Time // an evacuation that failed is tried again after
	fenceSeen    map[cluster.NodeID]time.Time // first time this leader saw a node's current fence
	relocations  map[cluster.WorkloadRef][]time.Time
	pendingTry   map[cluster.WorkloadRef]time.Time
	failBackTry  map[cluster.WorkloadRef]time.Time
	storageLost  bool
	suspect      []cluster.NodeID
	recent       []Event
	moving       map[cluster.WorkloadRef]bool
	movesRunning sync.WaitGroup
	// leadCtx ends this leader's background moves when it loses the lead.
	leadCtx    context.Context
	leadCancel context.CancelFunc
	// migSeen: when this leader first saw each live migration's grant
	// (restarts at its election, like lastHeard).
	migSeen map[cluster.WorkloadRef]seenGen
	migTry  map[cluster.WorkloadRef]time.Time
	// timings change: the old dead time stays in force for one old F.
	deadPrev    time.Duration
	deadChanged time.Time
	deadCur     time.Duration
}

type seenGen struct {
	gen uint64
	at  time.Time
}

func (c *Coordinator) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Coordinator) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

// Status reports the coordinator's view.
func (c *Coordinator) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := Status{Active: c.leader, LeaderSince: c.leaderSince, StorageLost: c.storageLost,
		Suspect: slices.Clone(c.suspect), LastHeard: map[cluster.NodeID]string{}, Recent: slices.Clone(c.recent)}
	now := c.now()
	for n, t := range c.lastHeard {
		st.LastHeard[n] = now.Sub(t).Round(time.Second).String()
	}
	if st.Suspect == nil {
		st.Suspect = []cluster.NodeID{}
	}
	if st.Recent == nil {
		st.Recent = []Event{}
	}
	return st
}

// Run ticks every second until ctx ends.
func (c *Coordinator) Run(ctx context.Context) error {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		c.Tick(ctx)
		select {
		case <-ctx.Done():
			c.movesRunning.Wait()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// Wait waits for background moves (tests).
func (c *Coordinator) Wait() { c.movesRunning.Wait() }

func (c *Coordinator) record(e Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e.At = c.now()
	c.recent = append(c.recent, e)
	if len(c.recent) > 100 {
		c.recent = c.recent[len(c.recent)-100:]
	}
}

func (c *Coordinator) actor(self cluster.NodeID) cluster.Actor {
	return cluster.Actor{Kind: "system", Name: "HA", Via: self}
}

func (c *Coordinator) act(ctx context.Context, kind, title, target string, fn func(ctx context.Context) error) error {
	var err error
	if c.Actions != nil {
		err = c.Actions.Run(ctx, kind, title, target, fn)
	} else {
		err = fn(ctx)
	}
	e := Event{Kind: kind, Target: target, Message: title}
	if err != nil {
		e.Problem = err.Error()
		c.log().Warn("ha: action failed", "kind", kind, "target", target, "err", err)
	} else {
		c.log().Info("ha: "+title, "kind", kind, "target", target)
	}
	c.record(e)
	return err
}

func (c *Coordinator) timings(s *cluster.Snapshot) cluster.Timings {
	if s.Timings.Dead == 0 {
		return cluster.DefaultTimings
	}
	return s.Timings
}

// Tick runs one round (the leader only).
func (c *Coordinator) Tick(ctx context.Context) {
	self, err := c.Cluster.Self()
	if err != nil || self.Role == cluster.RoleWitness {
		c.setLeader(false, time.Time{})
		return
	}
	leader, ok := c.Cluster.Leader()
	quorate, _ := c.Cluster.Quorate()
	if !ok || leader != self.ID || !quorate {
		c.setLeader(false, time.Time{})
		return
	}
	now := c.now()
	s := c.Cluster.State().Snapshot()
	if c.setLeader(true, now) {
		// A new coordinator starts every node's clock at its election, so
		// a leader change never shortens the time to "dead".
		c.mu.Lock()
		c.migSeen = map[cluster.WorkloadRef]seenGen{}
		c.migTry = map[cluster.WorkloadRef]time.Time{}
		c.deadPrev, c.deadChanged, c.deadCur = 0, time.Time{}, 0
		c.lastHeard = map[cluster.NodeID]time.Time{}
		c.storageBad = map[cluster.NodeID]time.Time{}
		c.lanBad = map[cluster.NodeID]time.Time{}
		c.evacuated = map[cluster.NodeID]bool{}
		c.evacRetry = map[cluster.NodeID]time.Time{}
		c.fenceSeen = map[cluster.NodeID]time.Time{}
		for id := range s.Nodes {
			c.lastHeard[id] = now
		}
		c.mu.Unlock()
	}
	health, err := c.Cluster.Health(ctx)
	if err != nil {
		c.log().Warn("ha: reading health", "err", err)
		return
	}
	t := c.timings(s)
	hv := map[cluster.NodeID]cluster.Health{}
	c.mu.Lock()
	for _, h := range health {
		hv[h.Node] = h
		if h.LastHeard.After(c.lastHeard[h.Node]) {
			c.lastHeard[h.Node] = h.LastHeard
		}
	}
	c.mu.Unlock()

	c.detectDead(ctx, self.ID, s, t, now)
	s = c.Cluster.State().Snapshot()
	c.detectIsolation(ctx, self.ID, s, hv, t, now)
	s = c.Cluster.State().Snapshot()
	c.collapseMigrations(ctx, self.ID, s, hv)
	s = c.Cluster.State().Snapshot()
	c.timeoutMigrations(ctx, self.ID, s, now)
	s = c.Cluster.State().Snapshot()
	c.recover(ctx, self.ID, s, health, t, now)
	s = c.Cluster.State().Snapshot()
	c.failBack(ctx, self.ID, s, health, now)
}

// setLeader records leadership; it reports whether this node just became
// the coordinator.
func (c *Coordinator) setLeader(on bool, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if on == c.leader {
		return false
	}
	c.leader = on
	if !on && c.leadCancel != nil {
		// A former leader's background moves stop: the new leader decides.
		c.leadCancel()
		c.leadCtx, c.leadCancel = nil, nil
	}
	if on {
		c.leadCtx, c.leadCancel = context.WithCancel(context.Background())
		c.leaderSince = now
		c.relocations = map[cluster.WorkloadRef][]time.Time{}
		c.pendingTry = map[cluster.WorkloadRef]time.Time{}
		c.failBackTry = map[cluster.WorkloadRef]time.Time{}
		c.moving = map[cluster.WorkloadRef]bool{}
	}
	return on
}

// computeNodes are the compute members in a stable order.
func computeNodes(s *cluster.Snapshot) []*cluster.Node {
	var out []*cluster.Node
	for _, n := range s.Nodes {
		if n.Role == cluster.RoleCompute {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func watched(n *cluster.Node) bool {
	switch n.State {
	case cluster.NodeActive, cluster.NodeMaintenance, cluster.NodeRejoining, cluster.NodeJoining:
		return true
	}
	return false
}

// deadAfter is the time to "dead" in force: after the timings change, the
// longer of the old and the new one for one old F, since nodes may still
// run with the old quorum lease and watchdog timeout (decision 392).
func (c *Coordinator) deadAfter(t cluster.Timings, now time.Time) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deadCur == 0 {
		c.deadCur = t.Dead
	}
	if t.Dead != c.deadCur {
		c.deadPrev, c.deadChanged, c.deadCur = c.deadCur, now, t.Dead
	}
	if c.deadPrev > 0 && now.Sub(c.deadChanged) < c.deadPrev {
		return max(c.deadPrev, t.Dead)
	}
	return t.Dead
}

// detectDead declares compute nodes not heard from for F dead.
func (c *Coordinator) detectDead(ctx context.Context, self cluster.NodeID, s *cluster.Snapshot, t cluster.Timings, now time.Time) {
	t.Dead = c.deadAfter(t, now)
	var suspect []cluster.NodeID
	for _, n := range computeNodes(s) {
		if !watched(n) || n.ID == self {
			continue
		}
		c.mu.Lock()
		age := now.Sub(c.lastHeard[n.ID])
		c.mu.Unlock()
		if age >= t.Suspect {
			suspect = append(suspect, n.ID)
		}
		if age < t.Dead {
			continue
		}
		n := n
		if c.Power != nil {
			// Out-of-band power off first when configured; never instead
			// of the storage fence (decision 327).
			if err := c.Power.PowerOff(ctx, n.ID); err != nil {
				c.log().Debug("ha: power fencing", "node", n.ID, "err", err)
			}
		}
		body := state.NodeDeadBody{Node: n.ID, Epoch: n.FenceEpoch + 1, Reason: "dead"}
		_ = c.act(ctx, JobDead, fmt.Sprintf("Declare %s dead (not heard for %s)", n.ID, age.Round(time.Second)), string(n.ID), func(ctx context.Context) error {
			_, err := c.Cluster.Propose(ctx, cluster.CmdNodeDead, body, c.actor(self))
			return err
		})
	}
	c.mu.Lock()
	c.suspect = suspect
	c.mu.Unlock()
}

// detectIsolation handles nodes that lost the storage network or the LAN
// while the others didn't, and the storage node being lost.
func (c *Coordinator) detectIsolation(ctx context.Context, self cluster.NodeID, s *cluster.Snapshot, hv map[cluster.NodeID]cluster.Health, t cluster.Timings, now time.Time) {
	var live []cluster.NodeID
	storageOK, lanOK := 0, 0
	for _, n := range computeNodes(s) {
		h, ok := hv[n.ID]
		if !ok || !watched(n) || h.Suspect {
			continue
		}
		live = append(live, n.ID)
		if h.StorageOK {
			storageOK++
		}
		if h.LANOK {
			lanOK++
		}
	}
	c.mu.Lock()
	lost := len(live) > 0 && storageOK == 0
	changed := lost != c.storageLost
	c.storageLost = lost
	c.mu.Unlock()
	if changed && lost {
		// Nowhere to fail over to: placements stay as they are (VMs pause
		// on I/O errors, apps block) until the storage server is back.
		c.record(Event{Kind: "cluster.ha.storage", Target: "storage", Message: "No compute server can reach cluster storage; failover is held"})
	}
	for _, id := range live {
		h := hv[id]
		c.mu.Lock()
		if h.StorageOK || lost {
			delete(c.storageBad, id)
		} else if _, ok := c.storageBad[id]; !ok {
			c.storageBad[id] = now
		}
		since, bad := c.storageBad[id]
		if h.LANOK || lanOK == 0 {
			delete(c.lanBad, id)
			delete(c.evacuated, id)
			delete(c.evacRetry, id)
		} else if _, ok := c.lanBad[id]; !ok {
			c.lanBad[id] = now
		}
		lanSince, lanIsBad := c.lanBad[id]
		evac := c.evacuated[id] || now.Before(c.evacRetry[id])
		c.mu.Unlock()
		n := s.Nodes[id]
		if bad && now.Sub(since) >= t.StorageIsolated && n.State == cluster.NodeActive && id != self {
			body := state.NodeDeadBody{Node: id, Epoch: n.FenceEpoch + 1, Reason: "isolated"}
			_ = c.act(ctx, JobIsolate, fmt.Sprintf("Isolate %s (it lost cluster storage for %s)", id, now.Sub(since).Round(time.Second)), string(id), func(ctx context.Context) error {
				_, err := c.Cluster.Propose(ctx, cluster.CmdNodeIsolated, body, c.actor(self))
				return err
			})
		}
		evacOn := c.EvacuateLANIsolated == nil || *c.EvacuateLANIsolated
		if lanIsBad && !evac && evacOn && now.Sub(lanSince) >= t.LANIsolated && c.Mover != nil {
			c.mu.Lock()
			c.evacuated[id] = true
			c.mu.Unlock()
			c.evacuate(ctx, self, s, id)
		}
	}
}

// evacuate live-migrates a LAN-isolated node's running HA VMs away.
func (c *Coordinator) evacuate(ctx context.Context, self cluster.NodeID, s *cluster.Snapshot, node cluster.NodeID) {
	c.record(Event{Kind: JobEvacuate, Target: string(node), Message: fmt.Sprintf("%s lost the LAN; moving its HA VMs away", node)})
	for _, p := range byPriority(s) {
		if p.Owner != node || !p.HA.Enabled || p.Workload.Kind != cluster.KindVM || p.Pinned || p.State != cluster.PlacementRunning {
			continue
		}
		c.background(ctx, self, p, JobEvacuate, "Move "+p.Name+" off "+string(node)+" (LAN isolated)", "")
	}
}

// background starts a live move of p (to, or the scheduler's choice).
func (c *Coordinator) background(ctx context.Context, self cluster.NodeID, p *cluster.Placement, kind, title string, to cluster.NodeID) {
	c.mu.Lock()
	if c.moving[p.Workload] {
		c.mu.Unlock()
		return
	}
	c.moving[p.Workload] = true
	lead := c.leadCtx
	c.mu.Unlock()
	if lead == nil {
		c.mu.Lock()
		delete(c.moving, p.Workload)
		c.mu.Unlock()
		return
	}
	c.movesRunning.Add(1)
	req := cluster.MoveRequest{Workload: p.Workload, To: to, Mode: cluster.MoveLive, Generation: p.Generation}
	go func() {
		defer c.movesRunning.Done()
		defer func() {
			c.mu.Lock()
			delete(c.moving, p.Workload)
			c.mu.Unlock()
		}()
		err := c.act(lead, kind, title, string(p.Workload.Kind)+":"+p.Workload.ID, func(ctx context.Context) error {
			if kind == JobEvacuate {
				// Off a server that lost its LAN: the LAN can't be asked
				// of it; the Mover checks the storage network with each
				// destination it chooses (decision 487).
				if ev, ok := c.Mover.(Evacuator); ok {
					_, err := ev.Evacuate(ctx, req, c.actor(self))
					return err
				}
			} else if c.LiveOK != nil {
				if ok, why := c.LiveOK(ctx, p.Owner, to); !ok {
					return fmt.Errorf("not moved live: the network check fails (%s)", why)
				}
			}
			_, err := c.Mover.Move(ctx, req, c.actor(self))
			return err
		})
		if err != nil && kind == JobEvacuate {
			// Not marked evacuated: tried again later while its LAN stays
			// down; meanwhile it keeps running where it is (decision 359:
			// a LAN-isolated server still has cluster storage).
			c.mu.Lock()
			if c.evacuated != nil {
				delete(c.evacuated, p.Owner)
				c.evacRetry[p.Owner] = c.now().Add(EvacuateRetry)
			}
			c.mu.Unlock()
		}
	}()
}

// Evacuator moves a VM live off a LAN-isolated server, checking only the
// storage network with the destination it chooses (moves.Mover).
type Evacuator interface {
	Evacuate(ctx context.Context, r cluster.MoveRequest, actor cluster.Actor) (*cluster.MoveResult, error)
}

// EvacuateRetry is how soon a failed evacuation is tried again.
var EvacuateRetry = 30 * time.Second

// fenceHolds: n's current fence is confirmed by the storage node, and for
// an isolated node (which may still be running, stuck in I/O) the
// watchdog has had time to reset it.
func (c *Coordinator) fenceHolds(s *cluster.Snapshot, n cluster.NodeID, t cluster.Timings, now time.Time) bool {
	node, ok := s.Nodes[n]
	if !ok || node.State == cluster.NodeRemoved {
		return true
	}
	f := s.Fences[n]
	if f == nil || !f.Confirmed || f.Epoch != node.FenceEpoch || f.Epoch == 0 {
		return false
	}
	if node.State != cluster.NodeFenced && node.State != cluster.NodeDead && node.State != cluster.NodeRejoining {
		return false
	}
	c.mu.Lock()
	seen, ok := c.fenceSeen[n]
	if !ok {
		seen = now
		c.fenceSeen[n] = now
	}
	c.mu.Unlock()
	if f.Reason == "isolated" {
		return now.Sub(seen) >= t.Watchdog+state.DeadMargin
	}
	return true
}

// collapseMigrations ends live migrations one of whose nodes was fenced:
// the grant collapses onto the node that is still up.
func (c *Coordinator) collapseMigrations(ctx context.Context, self cluster.NodeID, s *cluster.Snapshot, hv map[cluster.NodeID]cluster.Health) {
	t := c.timings(s)
	now := c.now()
	for _, p := range byPriority(s) {
		g := s.Grants[p.Workload]
		if g == nil || g.Mode != cluster.GrantMigration || len(g.Nodes) != 2 {
			continue
		}
		var alive, gone []cluster.NodeID
		for _, n := range g.Nodes {
			if state.MayRun(s, n, p.Workload, p.Generation) == cluster.ErrFenced {
				if c.fenceHolds(s, n, t, now) {
					gone = append(gone, n)
				}
				continue
			}
			alive = append(alive, n)
		}
		if len(gone) == 0 {
			continue
		}
		body := state.PlacementSet{Workload: p.Workload, Expected: p.Generation, Reason: "migration-failed"}
		switch len(alive) {
		case 1:
			body.Owner = alive[0]
			body.State = cluster.PlacementStopped
			if runs(hv[alive[0]], p.Workload, p.Generation) {
				body.State = cluster.PlacementRunning
			} else if p.Requested == cluster.RequestRunning && p.HA.Enabled {
				body.State = cluster.PlacementStarting
			}
		default:
			// Both nodes are fenced: an HA VM waits for a server (the next
			// round places it); any other is left to the person.
			if !p.HA.Enabled {
				continue
			}
			body.Owner, body.State, body.Reason = "", cluster.PlacementPending, "pending"
			body.Problem = "both servers of its live migration are down"
		}
		_ = c.act(ctx, JobCollapse, "End the live migration of "+p.Name+" on "+string(body.Owner), ref(p.Workload), func(ctx context.Context) error {
			_, err := c.Cluster.Propose(ctx, cluster.CmdPlacementSet, body, c.actor(self))
			return err
		})
	}
}

func runs(h cluster.Health, w cluster.WorkloadRef, gen uint64) bool {
	for _, r := range h.Running {
		if r.Workload == w && r.Generation == gen {
			return true
		}
	}
	return false
}

func ref(w cluster.WorkloadRef) string { return string(w.Kind) + ":" + w.ID }

func byPriority(s *cluster.Snapshot) []*cluster.Placement {
	l := state.SortedPlacements(s)
	sort.SliceStable(l, func(i, j int) bool { return l[i].HA.Priority > l[j].HA.Priority })
	return l
}

func (c *Coordinator) req(w cluster.WorkloadRef) cluster.Requirements {
	if c.Requirements != nil {
		if r := c.Requirements(w); r != nil {
			return *r
		}
	}
	return cluster.Requirements{}
}

// recover re-places HA workloads whose owner's fence holds, relocates HA
// workloads in error, and retries pending ones every 30 s.
func (c *Coordinator) recover(ctx context.Context, self cluster.NodeID, s *cluster.Snapshot, health []cluster.Health, t cluster.Timings, now time.Time) {
	c.mu.Lock()
	lost := c.storageLost
	c.mu.Unlock()
	if lost {
		return
	}
	for _, p := range byPriority(s) {
		if !p.HA.Enabled || p.Requested != cluster.RequestRunning {
			continue
		}
		if g := s.Grants[p.Workload]; g != nil && g.Mode == cluster.GrantMigration {
			continue // collapseMigrations handles it
		}
		var kind, title string
		var exclude []cluster.NodeID
		switch p.State {
		case cluster.PlacementRecovering:
			if !c.fenceHolds(s, p.Owner, t, now) {
				continue // never before the storage node confirms the fence
			}
			kind, title = JobRecover, "Recover "+p.Name+" from "+string(p.Owner)
			exclude = []cluster.NodeID{p.Owner}
		case cluster.PlacementError:
			if !c.relocationAllowed(p, now) {
				continue
			}
			kind, title = JobRelocate, "Move "+p.Name+" off "+string(p.Owner)+" (it keeps failing there)"
			exclude = []cluster.NodeID{p.Owner}
		case cluster.PlacementPending:
			c.mu.Lock()
			last := c.pendingTry[p.Workload]
			c.mu.Unlock()
			if now.Sub(last) < 30*time.Second {
				continue
			}
			kind, title = JobRecover, "Start "+p.Name+" (waiting for a server)"
		default:
			continue
		}
		// Placement sees this round's state (an earlier recovery in the
		// same round already committed memory on its node).
		s2 := c.Cluster.State().Snapshot()
		p2 := s2.Placements[p.Workload]
		if p2 == nil || p2.Generation != p.Generation {
			continue
		}
		to, skipped, err := c.Scheduler.Place(s2, health, p.Workload, c.req(p.Workload), exclude)
		body := state.PlacementSet{Workload: p.Workload, Expected: p.Generation, Owner: to, State: cluster.PlacementStarting, Reason: "recover"}
		if kind == JobRelocate {
			body.Reason = "relocate"
		}
		if errors.Is(err, cluster.ErrNoFit) {
			c.mu.Lock()
			c.pendingTry[p.Workload] = now
			c.mu.Unlock()
			if p.State == cluster.PlacementPending {
				continue // still nothing; checked again later
			}
			body.Owner, body.State, body.Reason = "", cluster.PlacementPending, "pending"
			body.Problem = "no server can run it now: " + summarize(skipped)
			kind, title = JobPending, "No server can take "+p.Name+" now"
		} else if err != nil {
			continue
		}
		if kind == JobRelocate {
			c.mu.Lock()
			c.relocations[p.Workload] = append(c.relocations[p.Workload], now)
			c.mu.Unlock()
		}
		err = c.act(ctx, kind, title, ref(p.Workload), func(ctx context.Context) error {
			_, err := c.Cluster.Propose(ctx, cluster.CmdPlacementSet, body, c.actor(self))
			return err
		})
		if c.OnFailover != nil {
			f := Failover{At: now, Workload: p.Workload, Name: p.Name, From: p.Owner, To: body.Owner, Priority: p.HA.Priority,
				Coordinator: self, Outcome: FailoverRestarted, Problem: body.Problem}
			switch {
			case err != nil:
				f.Outcome, f.Problem = FailoverFailed, err.Error()
			case body.State == cluster.PlacementPending:
				f.Outcome = FailoverPending
			}
			c.OnFailover(f)
		}
	}
}

// Failover outcomes.
const (
	FailoverRestarted = "restarted" // placed on a new server, which starts it
	FailoverPending   = "pending"   // no server can run it now
	FailoverFailed    = "failed"    // the cluster didn't take the decision
)

// Failover is one recovery decision of the coordinator.
type Failover struct {
	At          time.Time           `json:"at"`
	Workload    cluster.WorkloadRef `json:"workload"`
	Name        string              `json:"name"`
	From        cluster.NodeID      `json:"from,omitempty"`
	To          cluster.NodeID      `json:"to,omitempty"`
	Outcome     string              `json:"outcome"`
	Problem     string              `json:"problem,omitempty"`
	Priority    int                 `json:"priority"`
	Coordinator cluster.NodeID      `json:"coordinator"`
}

func summarize(skipped map[cluster.NodeID]string) string {
	ids := make([]cluster.NodeID, 0, len(skipped))
	for id := range skipped {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := ""
	for i, id := range ids {
		if i > 0 {
			out += "; "
		}
		out += string(id) + ": " + skipped[id]
	}
	return out
}

// relocationAllowed counts the relocations of the last hour recorded in
// the log (Placement.Relocated), so a new leader counts the same, plus
// this leader's own still being committed.
func (c *Coordinator) relocationAllowed(p *cluster.Placement, now time.Time) bool {
	n := 0
	for _, t := range p.Relocated {
		if now.Sub(t) < time.Hour {
			n++
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	mine := 0
	var keep []time.Time
	for _, t := range c.relocations[p.Workload] {
		if now.Sub(t) < time.Hour {
			keep = append(keep, t)
			mine++
		}
	}
	c.relocations[p.Workload] = keep
	return max(n, mine) < p.HA.MaxRelocations
}

// timeoutMigrations ends live migrations whose two-node grant this leader
// has seen for longer than the source's send limit and a margin, with
// both nodes up: it asks both nodes' root what runs and collapses the
// grant onto the one that has the VM (the other's copy destroyed first).
// Without an answer from both it tries again every 30 s; a node that is
// gone is handled by collapseMigrations once its fence holds.
func (c *Coordinator) timeoutMigrations(ctx context.Context, self cluster.NodeID, s *cluster.Snapshot, now time.Time) {
	c.mu.Lock()
	if c.migSeen == nil {
		c.migSeen = map[cluster.WorkloadRef]seenGen{}
		c.migTry = map[cluster.WorkloadRef]time.Time{}
	}
	for w, sg := range c.migSeen {
		if g := s.Grants[w]; g == nil || g.Mode != cluster.GrantMigration || g.Generation != sg.gen {
			delete(c.migSeen, w)
		}
	}
	c.mu.Unlock()
	for _, p := range byPriority(s) {
		g := s.Grants[p.Workload]
		if g == nil || g.Mode != cluster.GrantMigration || len(g.Nodes) != 2 || p.Target == "" {
			continue
		}
		c.mu.Lock()
		sg, ok := c.migSeen[p.Workload]
		if !ok || sg.gen != p.Generation {
			sg = seenGen{gen: p.Generation, at: now}
			c.migSeen[p.Workload] = sg
		}
		last := c.migTry[p.Workload]
		c.mu.Unlock()
		if now.Sub(sg.at) < state.MigrationGrantTimeout || now.Sub(last) < 30*time.Second || c.Migrations == nil {
			continue
		}
		fenced := false
		for _, n := range g.Nodes {
			fenced = fenced || state.MayRun(s, n, p.Workload, p.Generation) == cluster.ErrFenced
		}
		if fenced {
			continue // collapseMigrations, once the fence holds
		}
		c.mu.Lock()
		c.migTry[p.Workload] = now
		c.mu.Unlock()
		p := p
		_ = c.act(ctx, JobCollapse, "End the stalled live migration of "+p.Name, ref(p.Workload), func(ctx context.Context) error {
			_, err := c.Migrations.ResolveMigration(ctx, p.Workload, p.Generation, p.Owner, p.Target, c.actor(self), "migration-timeout")
			return err
		})
	}
}

// failBack moves an HA VM back to its first preferred node once that node
// is active and fits, live, at most every 10 minutes per workload.
func (c *Coordinator) failBack(ctx context.Context, self cluster.NodeID, s *cluster.Snapshot, health []cluster.Health, now time.Time) {
	if c.Mover == nil {
		return
	}
	for _, p := range byPriority(s) {
		if !p.HA.Enabled || !p.HA.FailBack || len(p.HA.Preferred) == 0 || p.Workload.Kind != cluster.KindVM ||
			p.State != cluster.PlacementRunning || p.Target != "" || p.Pinned {
			continue
		}
		home := p.HA.Preferred[0]
		if home == p.Owner {
			continue
		}
		c.mu.Lock()
		last := c.failBackTry[p.Workload]
		c.mu.Unlock()
		if now.Sub(last) < 10*time.Minute {
			continue
		}
		if why := c.Scheduler.Fits(s, health, p.Workload, c.req(p.Workload), home); why != "" {
			continue
		}
		c.mu.Lock()
		c.failBackTry[p.Workload] = now
		c.mu.Unlock()
		c.background(ctx, self, p, JobFailBack, "Move "+p.Name+" back to "+string(home), home)
	}
}
