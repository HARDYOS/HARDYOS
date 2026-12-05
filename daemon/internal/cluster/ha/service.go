package ha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/audit"
	"github.com/hardyos/hardyos/daemon/internal/cluster"
	"github.com/hardyos/hardyos/daemon/internal/cluster/fence"
	"github.com/hardyos/hardyos/daemon/internal/cluster/moves"
	"github.com/hardyos/hardyos/daemon/internal/cluster/netcheck"
	"github.com/hardyos/hardyos/daemon/internal/cluster/placement"
	"github.com/hardyos/hardyos/daemon/internal/cluster/runtime"
	"github.com/hardyos/hardyos/daemon/internal/cluster/state"
	"github.com/hardyos/hardyos/daemon/internal/jobs"
	"github.com/hardyos/hardyos/daemon/internal/notify"
	"github.com/hardyos/hardyos/daemon/internal/priv"
	"github.com/hardyos/hardyos/daemon/internal/store"
	"github.com/hardyos/hardyos/daemon/internal/vms"
)

// Parts are what parts A and B provide on this node. Any may be nil until
// those parts land (or outside a cluster): the service then answers "not
// a member" and runs nothing.
type Parts struct {
	Membership cluster.Membership
	Peers      cluster.PeerClient
	Mux        cluster.PeerMux
	Attacher   cluster.StorageAttacher
	// Stream dials the hardyos-migrate/1 relay (part A's stream layer);
	// nil: a streamed peer request (moves.PeerStream).
	Stream moves.StreamDialer
	Power  cluster.PowerFencer
	// Migrations opens this node's live-migration ports to one source for
	// one migration (part B's storagesvc.Service; decision 384).
	Migrations moves.MigrationFirewall
}

// Service is part C on one node (hardyd): it registers the appliers, runs
// the reconciler, the fence agent, the pre-puller and (on the leader) the
// HA coordinator, serves the move steps, and backs the cluster HA API.
type Service struct {
	Parts   Parts
	Priv    *priv.Client
	Jobs    *jobs.Manager
	DB      *store.DB
	Audit   *audit.Log
	Publish moves.PublishHandoff
	Log     *slog.Logger
	// BootID is this boot's id (default /proc/sys/kernel/random/boot_id).
	BootID func() string
	// Notify raises failover alerts (decision 484); nil: none.
	Notify notify.Notifier
	// NetCheck is the cluster's local-network check (decision 492): live
	// moves and turning HA on need it OK. Nil: not checked (tests).
	NetCheck func(ctx context.Context, members ...cluster.NodeID) netcheck.Result

	Scheduler   *placement.Scheduler
	Mover       *moves.Mover
	Coordinator *Coordinator
	Agent       *fence.Agent
	Reconciler  *runtime.Reconciler
	Prepuller   *runtime.Prepuller
	Node        *moves.Node
	Announcer   *Announcer

	reqMu         sync.Mutex
	reqs          map[cluster.WorkloadRef]*cluster.Requirements
	polkitProblem string
}

// ErrNotMember: this server isn't in a cluster (or part A isn't there).
var ErrNotMember = cluster.ErrNotMember

func (s *Service) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Member reports whether this server is in a cluster.
func (s *Service) Member() bool {
	if s == nil || s.Parts.Membership == nil {
		return false
	}
	_, err := s.Parts.Membership.Self()
	return err == nil
}

// Init builds the parts and registers the appliers and job kinds. Call
// before the FSM replays the log and before jobs start.
func (s *Service) Init() {
	s.reqs = map[cluster.WorkloadRef]*cluster.Requirements{}
	s.Scheduler = &placement.Scheduler{Requirements: s.cachedRequirements}
	s.registerJobs()
	m := s.Parts.Membership
	if m == nil {
		return
	}
	m.Register(state.Placements{})
	m.Register(state.Fences{})
	// Root starts a workload only with the settings an administrator
	// approved: the hash in the replicated placement (decision 386).
	specHash := func(w cluster.WorkloadRef) string {
		if p, ok := m.State().Placement(w); ok && p != nil {
			return p.SpecHash
		}
		return ""
	}
	vmRT := &runtime.VMRuntime{Priv: s.Priv, SpecHash: specHash, HostModel: func() string {
		if n, err := m.Self(); err == nil && n.Compute != nil {
			return n.Compute.CPUModel
		}
		return ""
	}}
	appRT := &runtime.AppRuntime{Priv: s.Priv, SpecHash: specHash}
	rts := []cluster.Runtime{vmRT, appRT}
	boot := s.BootID
	if boot == nil {
		boot = bootID
	}
	s.Reconciler = &runtime.Reconciler{Cluster: m, Attacher: s.Parts.Attacher, Runtimes: rts, BootID: boot, Log: s.Log}
	s.Agent = &fence.Agent{Cluster: m, Watchdog: runtime.PrivWatchdog{Priv: s.Priv},
		Fencer: runtime.SelfFencer{Priv: s.Priv, Attacher: s.Parts.Attacher, Log: s.Log}, Running: s.Reconciler.Local, Log: s.Log,
		OnChange: func(st fence.AgentStatus) {
			action := "cluster.fence." + string(st.State)
			if st.RootRestarted {
				action = "cluster.fence.privrestart"
			}
			s.audit(action, "this server", st.Problem)
		}}
	// HA workloads start only once the watchdog is armed; a rejoin says
	// "clean" only when the agent itself obeyed the fence.
	s.Reconciler.FenceReady = s.Agent.Ready
	s.Reconciler.CleanFence = s.Agent.CleanFence
	images := runtime.PrivImages{Priv: s.Priv}
	if s.Parts.Peers != nil {
		s.Mover = &moves.Mover{Cluster: m, Peers: s.Parts.Peers, Scheduler: s.Scheduler, Log: s.Log, LocalNetwork: func(ctx context.Context, from, to cluster.NodeID) (bool, string) {
			return s.localNetwork(ctx, from, to)
		}, StorageNetwork: s.storagePath}
		s.Prepuller = &runtime.Prepuller{Cluster: m, Images: images, Log: s.Log,
			Source: moves.PeerImages{Peers: s.Parts.Peers, Priv: s.Priv, Self: func() cluster.NodeID {
				n, _ := m.Self()
				return n.ID
			}}}
	}
	// Live migration only over the cluster port's own stream (LAN or the
	// storage network); there is no fallback through the peer API, which
	// may run over NetBird (decision 332).
	s.Node = &moves.Node{Cluster: m, Reconciler: s.Reconciler, Attacher: s.Parts.Attacher, Runtimes: rts, Priv: s.Priv,
		Images: images, Publish: s.Publish, Stream: s.Parts.Stream, Firewall: s.Parts.Migrations, Peers: s.Parts.Peers, Log: s.Log,
		FenceReady: s.Agent.Ready, SpecHash: specHash, Actions: s}
	if s.Parts.Mux != nil {
		s.Node.Caller = s.Parts.Mux.Caller
		s.Node.Register(s.Parts.Mux)
	}
	s.Coordinator = &Coordinator{Cluster: m, Scheduler: s.Scheduler, Actions: s, Requirements: s.cachedRequirements,
		Power: s.Parts.Power, Log: s.Log, OnFailover: s.recordFailover,
		// Its evacuations are live moves: the same pair check as the
		// Mover's (decision 487/492), asked before it starts one.
		LiveOK: func(ctx context.Context, from, to cluster.NodeID) (bool, string) {
			return s.localNetwork(ctx, from, to)
		}}
	if s.Parts.Mux != nil {
		s.registerFailovers(s.Parts.Mux)
	}
	if s.Priv != nil {
		s.Announcer = &Announcer{Cluster: m, Priv: s.Priv, BootID: boot}
	}
	if s.Mover != nil {
		s.Coordinator.Mover = s.Mover
		s.Coordinator.Migrations = s.Mover
	}
}

// Start runs the node's loops until ctx ends.
func (s *Service) Start(ctx context.Context) {
	m := s.Parts.Membership
	if m == nil {
		return
	}
	var wg sync.WaitGroup
	run := func(f func(context.Context)) {
		wg.Add(1)
		go func() { defer wg.Done(); f(ctx) }()
	}
	run(func(ctx context.Context) { _ = s.Agent.Run(ctx) })
	run(func(ctx context.Context) { _ = s.Reconciler.Run(ctx, m.Subscribe(ctx)) })
	run(func(ctx context.Context) { _ = s.Coordinator.Run(ctx) })
	if s.Prepuller != nil {
		run(func(ctx context.Context) { _ = s.Prepuller.Run(ctx, m.Subscribe(ctx)) })
	}
	run(s.refreshRequirements)
	if s.Announcer != nil {
		run(s.Announcer.Run)
	}
	if s.Priv != nil {
		run(s.watchPolkit)
		run(s.setupMigration)
		run(s.approveInstalls)
	}
	wg.Wait()
}

// watchPolkit alerts when polkitd stops on a compute node set up for live
// migration: with libvirt's polkit access driver every libvirt call then
// fails, root's own included (a forced stop falls back to killing QEMU).
func (s *Service) watchPolkit(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if s.Member() {
			if self, err := s.Parts.Membership.Self(); err == nil && self.Role == cluster.RoleCompute {
				var res struct {
					OK      bool   `json:"ok"`
					Problem string `json:"problem"`
				}
				cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				err := s.Priv.Call(cctx, priv.OpVMsMigrateHealth, nil, &res)
				cancel()
				problem := ""
				if err == nil && !res.OK {
					problem = res.Problem
				}
				s.setPolkitProblem(problem)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// MigrationSetupInterval is how often a compute server checks that live
// migration is set up for its current storage address.
var MigrationSetupInterval = time.Minute

// setupMigration sets a compute server up to receive live migrations
// (vms.migrate.setup: the migration user, polkit rules, libvirt's access
// driver and QEMU's migration_address on the storage address) once it is
// in the cluster with a storage address, and again whenever that address
// changes. Root's setup is idempotent; a failure is retried.
func (s *Service) setupMigration(ctx context.Context) {
	t := time.NewTicker(MigrationSetupInterval)
	defer t.Stop()
	// Applied changes (joining, a new storage address) are checked at
	// once; failures are retried on the ticker.
	changes := s.Parts.Membership.Subscribe(ctx)
	done, failed := "", ""
	for {
		if s.Member() {
			if self, err := s.Parts.Membership.Self(); err == nil && self.Role == cluster.RoleCompute && self.Addresses.Storage.IsValid() {
				addr := self.Addresses.Storage.String()
				if addr != done {
					cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
					err := s.Priv.Call(cctx, priv.OpVMsMigrateSetup, vms.MigrateSetupArgs{StorageAddress: addr}, nil)
					cancel()
					switch {
					case err == nil:
						done, failed = addr, ""
						s.audit("cluster.migration.setup", "this server", "live migration accepted on "+addr)
					case err.Error() != failed && ctx.Err() == nil:
						failed = err.Error()
						s.log().Warn("cluster: setting up live migration", "storage", addr, "err", err)
						s.auditOutcome("cluster.migration.setup", "this server", "live migration on "+addr, err)
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case _, ok := <-changes:
			if !ok {
				changes = nil
			}
		}
	}
}

func (s *Service) setPolkitProblem(p string) {
	s.reqMu.Lock()
	changed := s.polkitProblem != p
	s.polkitProblem = p
	s.reqMu.Unlock()
	if !changed {
		return
	}
	if p != "" {
		s.log().Error("cluster: polkit is down; libvirt refuses every call", "problem", p)
		s.auditOutcome("cluster.polkit.down", "this server", p, errors.New(p))
	} else {
		s.audit("cluster.polkit.up", "this server", "polkit runs again")
	}
}

// SpecHash asks root for the hash of a workload's settings as they are on
// the cluster storage attached here (after an administrator approved
// them: before workload.add, and for ApproveSpec).
func (s *Service) SpecHash(ctx context.Context, w cluster.WorkloadRef) (string, error) {
	if s.Priv == nil {
		return "", ErrNotMember
	}
	op := priv.OpVMsClusterHash
	var args any = priv.VMRef{ID: w.ID}
	if w.Kind == cluster.KindApp {
		op, args = priv.OpAppsClusterHash, priv.AppRef{ID: w.ID}
	}
	var res priv.SpecHashResult
	if err := s.Priv.Call(ctx, op, args, &res); err != nil {
		return "", err
	}
	return res.Hash, state.ValidSpecHash(res.Hash)
}

// ApproveSpec records the settings of a workload placed here, as they are
// now on its storage, as the approved ones (workload.spec). The flows that
// change a cluster workload's settings for an administrator (VM settings,
// app updates and reconfiguration) call it on the owner afterwards.
func (s *Service) ApproveSpec(ctx context.Context, w cluster.WorkloadRef, actor cluster.Actor) error {
	if !s.Member() {
		return ErrNotMember
	}
	snap := s.Parts.Membership.State().Snapshot()
	p := snap.Placements[w]
	self, _ := s.Parts.Membership.Self()
	if p == nil || p.Owner != self.ID {
		return fmt.Errorf("%s isn't placed on this server", w.ID)
	}
	h, err := s.SpecHash(ctx, w)
	if err != nil {
		return err
	}
	if h == p.SpecHash {
		return nil
	}
	if err := s.propose(ctx, cluster.CmdWorkloadSpec, state.WorkloadSpecSet{Workload: w, Generation: p.Generation, SpecHash: h}, actor); err != nil {
		return err
	}
	s.audit("cluster.spec.approved", string(w.Kind)+":"+w.ID, h)
	return nil
}

// ApprovedHere says whether a workload is placed on this server with its
// stored settings the approved ones (nil), so a change root makes to them
// now can be approved exactly (decision 538); otherwise why not.
func (s *Service) ApprovedHere(ctx context.Context, w cluster.WorkloadRef) error {
	if !s.Member() {
		return ErrNotMember
	}
	p, ok := s.Parts.Membership.State().Placement(w)
	self, _ := s.Parts.Membership.Self()
	if !ok || p == nil || p.Owner != self.ID {
		return fmt.Errorf("%s isn't placed on this server", w.ID)
	}
	h, err := s.SpecHash(ctx, w)
	if err != nil {
		return err
	}
	if h != p.SpecHash {
		return errors.New("its stored settings aren't the approved ones (save its settings first)")
	}
	return nil
}

// ApproveTransition records exactly one change of a workload's settings
// that root made itself (a game streaming port set moved after a
// failover, decision 536): only when it is placed here, its approved
// settings are still before and its stored ones hash to after; anything
// else isn't approved (save the settings again).
func (s *Service) ApproveTransition(ctx context.Context, w cluster.WorkloadRef, before, after string, actor cluster.Actor) error {
	if !s.Member() {
		return ErrNotMember
	}
	p, ok := s.Parts.Membership.State().Placement(w)
	self, _ := s.Parts.Membership.Self()
	if !ok || p == nil || p.Owner != self.ID {
		return fmt.Errorf("%s isn't placed on this server", w.ID)
	}
	if p.SpecHash == after {
		return nil
	}
	if p.SpecHash != before {
		return errors.New("its approved settings changed meanwhile; save its settings again")
	}
	h, err := s.SpecHash(ctx, w)
	if err != nil {
		return err
	}
	if h != after {
		return errors.New("its stored settings aren't root's own change; save its settings again")
	}
	if err := s.propose(ctx, cluster.CmdWorkloadSpec, state.WorkloadSpecSet{Workload: w, Generation: p.Generation, SpecHash: h}, actor); err != nil {
		return err
	}
	s.audit("cluster.spec.approved", string(w.Kind)+":"+w.ID, h)
	return nil
}

func bootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// ---- requirements cache -----------------------------------------------------------

func (s *Service) cachedRequirements(w cluster.WorkloadRef) *cluster.Requirements {
	s.reqMu.Lock()
	defer s.reqMu.Unlock()
	return s.reqs[w]
}

// refreshRequirements asks each workload's owner what it needs, every two
// minutes, so recovery can place it after the owner is gone.
func (s *Service) refreshRequirements(ctx context.Context) {
	t := time.NewTicker(2 * time.Minute)
	defer t.Stop()
	for {
		if s.Parts.Peers != nil && s.Member() {
			snap := s.Parts.Membership.State().Snapshot()
			for w, p := range snap.Placements {
				if p.Owner == "" || ownerGone(snap, p.Owner) {
					continue
				}
				var res struct {
					Requirements cluster.Requirements `json:"requirements"`
				}
				q := url.Values{"kind": {string(w.Kind)}, "id": {w.ID}}
				cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
				err := s.Parts.Peers.Call(cctx, p.Owner, http.MethodGet, cluster.PeerPathPrefix+moves.PathRequirements+"?"+q.Encode(), nil, &res)
				cancel()
				if err == nil {
					r := res.Requirements
					s.reqMu.Lock()
					s.reqs[w] = &r
					s.reqMu.Unlock()
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func ownerGone(s *cluster.Snapshot, n cluster.NodeID) bool {
	node := s.Nodes[n]
	return node == nil || node.State == cluster.NodeDead || node.State == cluster.NodeFenced || node.State == cluster.NodeRemoved
}

// ---- jobs and audit -----------------------------------------------------------------

// Job kinds a person starts.
const (
	JobMove     = "cluster.move"
	JobDrain    = "cluster.drain"
	JobPolicy   = "cluster.ha.policy"
	JobRequest  = "cluster.request"
	JobWatchdog = "cluster.ha.watchdog"
	JobTimings  = "cluster.ha.timings"
)

// systemKinds are the coordinator's actions: run at once by the
// coordinator (failover can't wait behind other jobs) and recorded as
// finished jobs.
var systemKinds = []string{JobDead, JobIsolate, JobRecover, JobRelocate, JobPending, JobCollapse, JobEvacuate, JobFailBack, moves.StepKind}

// systemOutcome is a coordinator action's recorded outcome.
type systemOutcome struct {
	Target string `json:"target"`
	Error  string `json:"error,omitempty"`
}

func (s *Service) registerJobs() {
	if s.Jobs == nil {
		return
	}
	for _, k := range systemKinds {
		s.Jobs.Register(jobs.Kind{Name: k, AdminOnly: true, Run: func(jc *jobs.Context) (any, error) {
			var o systemOutcome
			if err := jc.Params(&o); err != nil {
				return nil, err
			}
			if o.Error != "" {
				return nil, errors.New(o.Error)
			}
			return o, nil
		}})
	}
	lockW := func(raw json.RawMessage) string {
		var p struct {
			Workload cluster.WorkloadRef `json:"workload"`
		}
		_ = json.Unmarshal(raw, &p)
		return "cluster:" + string(p.Workload.Kind) + ":" + p.Workload.ID
	}
	reg := func(name string, lock func(json.RawMessage) string, run jobs.RunFunc) {
		s.Jobs.Register(jobs.Kind{Name: name, AdminOnly: true, LockKey: lock, Run: run})
	}
	reg(JobMove, lockW, s.runMove)
	reg(JobDrain, func(raw json.RawMessage) string {
		var p DrainParams
		_ = json.Unmarshal(raw, &p)
		return "cluster:drain:" + string(p.Node)
	}, s.runDrain)
	reg(JobPolicy, lockW, s.runPolicy)
	reg(JobRequest, lockW, s.runRequest)
	reg(JobWatchdog, nil, s.runWatchdog)
	reg(JobTimings, func(json.RawMessage) string { return "cluster:timings" }, s.runTimings)
}

// Run implements Actions: the coordinator's change runs now; the job and
// the audit entry record it.
func (s *Service) Run(ctx context.Context, kind, title, target string, fn func(ctx context.Context) error) error {
	err := fn(ctx)
	o := systemOutcome{Target: target}
	if err != nil {
		o.Error = err.Error()
	}
	if s.Jobs != nil {
		if _, jerr := s.Jobs.Submit(context.WithoutCancel(ctx), kind, title, o, nil); jerr != nil {
			s.log().Warn("ha: recording the action as a job", "kind", kind, "err", jerr)
		}
	}
	detail := title
	if err != nil {
		detail += ": " + err.Error()
	}
	s.auditOutcome(kind, target, detail, err)
	return err
}

func (s *Service) audit(action, target, detail string) { s.auditOutcome(action, target, detail, nil) }

func (s *Service) auditOutcome(action, target, detail string, err error) {
	if s.Audit == nil {
		return
	}
	out := audit.Success
	if err != nil {
		out = audit.Failure
	}
	via := ""
	if s.Parts.Membership != nil {
		if n, e := s.Parts.Membership.Self(); e == nil {
			via = " (via " + string(n.ID) + ")"
		}
	}
	_ = s.Audit.Record(context.Background(), audit.Entry{Actor: "HardlineOS HA" + via, Action: action, Target: target, Outcome: out, Detail: detail})
}

// ActorFor is the cluster actor for a person using this node.
func (s *Service) ActorFor(name string, domain bool) cluster.Actor {
	a := cluster.Actor{Kind: "local", Name: name}
	if domain {
		a.Kind = "domain"
	}
	if s.Parts.Membership != nil {
		if n, err := s.Parts.Membership.Self(); err == nil {
			a.Via = n.ID
		}
	}
	return a
}

// MoveParams are a move job's parameters.
type MoveParams struct {
	Workload   cluster.WorkloadRef `json:"workload"`
	To         cluster.NodeID      `json:"to,omitempty"`
	Mode       cluster.MoveMode    `json:"mode"`
	Generation uint64              `json:"generation"`
	Confirm    string              `json:"confirm,omitempty"`
	Actor      cluster.Actor       `json:"actor"`
}

func (s *Service) runMove(jc *jobs.Context) (any, error) {
	var p MoveParams
	if err := jc.Params(&p); err != nil {
		return nil, err
	}
	if s.Mover == nil {
		return nil, ErrNotMember
	}
	// A live move's network check is the Mover's (LocalNetwork, below).
	started := time.Now()
	res, err := s.Mover.MoveWith(jc, cluster.MoveRequest{Workload: p.Workload, To: p.To, Mode: p.Mode, Generation: p.Generation}, p.Actor,
		moves.Options{Confirm: p.Confirm, Progress: jc.Progress})
	s.recordMove(jc.ID(), p, res, err, started)
	return res, err
}

// DrainParams are a drain job's parameters.
type DrainParams struct {
	Node       cluster.NodeID `json:"node"`
	StopOthers bool           `json:"stopOthers"`
	// Offline: move offline what the local-network check keeps from moving
	// live (the administrator agreed; decision 496).
	Offline bool          `json:"offline,omitempty"`
	Actor   cluster.Actor `json:"actor"`
}

func (s *Service) runDrain(jc *jobs.Context) (any, error) {
	var p DrainParams
	if err := jc.Params(&p); err != nil {
		return nil, err
	}
	if s.Mover == nil {
		return nil, ErrNotMember
	}
	res, err := s.Mover.DrainWith(jc, p.Node, moves.DrainOptions{StopOthers: p.StopOthers, Offline: p.Offline}, p.Actor, jc.Progress)
	if err != nil {
		return nil, &jobs.FailedWith{Err: err, Result: res}
	}
	return res, nil
}

// PolicyParams set a workload's HA policy.
type PolicyParams struct {
	Workload cluster.WorkloadRef `json:"workload"`
	Policy   cluster.HAPolicy    `json:"policy"`
	Actor    cluster.Actor       `json:"actor"`
}

func (s *Service) propose(ctx context.Context, t cluster.CommandType, body any, actor cluster.Actor) error {
	m := s.Parts.Membership
	if m == nil {
		return ErrNotMember
	}
	idx, err := m.Propose(ctx, t, body, actor)
	if err != nil {
		return err
	}
	return m.WaitApplied(ctx, idx)
}

// applied checks a proposal took effect (an applier that refused it makes
// it a no-op in the log).
func (s *Service) applied(check func(*cluster.Snapshot) error) error {
	return check(s.Parts.Membership.State().Snapshot())
}

// localNetwork reports whether the given servers and the storage server
// share the LAN and the storage network (decision 496; OK when the check
// isn't wired).
func (s *Service) localNetwork(ctx context.Context, members ...cluster.NodeID) (bool, string) {
	if s.NetCheck == nil {
		return true, ""
	}
	r := s.NetCheck(ctx, members...)
	return r.OK, r.Reason
}

// storagePath reports whether two servers reach each other over the
// storage network, both ways (an evacuation's check, decision 487: the
// owner lost its LAN, so the LAN rule can't apply; a live migration then
// runs over the storage network). OK when the check isn't wired.
func (s *Service) storagePath(ctx context.Context, from, to cluster.NodeID) (bool, string) {
	if s.NetCheck == nil {
		return true, ""
	}
	return StoragePathOK(s.NetCheck(ctx, from, to), from, to)
}

// StoragePathOK judges only the storage-network paths between a and b in
// a check's result: each must have probed the other there, successfully.
func StoragePathOK(r netcheck.Result, a, b cluster.NodeID) (bool, string) {
	seen := map[cluster.NodeID]bool{}
	for _, m := range r.PerMember {
		if m.Node != a && m.Node != b {
			continue
		}
		peer := b
		if m.Node == b {
			peer = a
		}
		for _, p := range m.Paths {
			if p.Peer != peer || p.Path != cluster.PathStorage {
				continue
			}
			if !p.OK {
				why := p.Reason
				if why == "" {
					why = "not reachable"
				}
				return false, fmt.Sprintf("%s → %s on the storage network: %s", m.Node, peer, why)
			}
			seen[m.Node] = true
		}
	}
	for _, n := range []cluster.NodeID{a, b} {
		if !seen[n] {
			return false, fmt.Sprintf("%s hasn't checked the storage network to the other server", n)
		}
	}
	return true, ""
}

// ErrNetwork: the servers don't share a local network (HA refused).
var ErrNetwork = errors.New("the servers don't share a local network")

// FailoverMembers are the compute servers a workload with pol could run on
// (its owner, and its preferred servers when restricted to them, else every
// active compute server): the members CheckHA judges, with the storage
// server.
func FailoverMembers(snap *cluster.Snapshot, owner cluster.NodeID, pol cluster.HAPolicy) []cluster.NodeID {
	active := func(id cluster.NodeID) bool {
		n := snap.Nodes[id]
		return n != nil && n.Role == cluster.RoleCompute && n.State == cluster.NodeActive
	}
	seen := map[cluster.NodeID]bool{}
	var out []cluster.NodeID
	add := func(id cluster.NodeID) {
		if id != "" && !seen[id] && active(id) {
			seen[id] = true
			out = append(out, id)
		}
	}
	add(owner)
	if pol.Restricted && len(pol.Preferred) > 0 {
		for _, id := range pol.Preferred {
			add(id)
		}
		return out
	}
	for _, n := range computeNodes(snap) {
		add(n.ID)
	}
	return out
}

// CheckHA refuses turning high availability on for w while the servers it
// could fail over between (FailoverMembers) and the storage server don't
// share a local network ("warn, block HA only": a policy already on may be
// changed or turned off, and HA workloads keep failing over).
func (s *Service) CheckHA(ctx context.Context, w cluster.WorkloadRef, pol cluster.HAPolicy) error {
	if !pol.Enabled || s.Parts.Membership == nil {
		return nil
	}
	snap := s.Parts.Membership.State().Snapshot()
	p := snap.Placements[w]
	if p != nil && p.HA.Enabled {
		return nil
	}
	owner := cluster.NodeID("")
	if p != nil {
		owner = p.Owner
	}
	if ok, why := s.localNetwork(ctx, FailoverMembers(snap, owner, pol)...); !ok {
		return fmt.Errorf("%w yet, so high availability can't be turned on: %s", ErrNetwork, why)
	}
	return nil
}

func (s *Service) runPolicy(jc *jobs.Context) (any, error) {
	var p PolicyParams
	if err := jc.Params(&p); err != nil {
		return nil, err
	}
	if err := s.CheckHA(jc, p.Workload, p.Policy); err != nil {
		return nil, err
	}
	if err := s.propose(jc, cluster.CmdHAPolicy, state.HAPolicySet{Workload: p.Workload, Policy: p.Policy}, p.Actor); err != nil {
		return nil, err
	}
	return nil, s.applied(func(snap *cluster.Snapshot) error {
		pl := snap.Placements[p.Workload]
		if pl == nil || pl.HA.Enabled != p.Policy.Enabled {
			return errors.New("the cluster refused the policy (see the server's log)")
		}
		return nil
	})
}

// RequestParams start or stop a cluster workload.
type RequestParams struct {
	Workload   cluster.WorkloadRef `json:"workload"`
	Generation uint64              `json:"generation"`
	Requested  cluster.Requested   `json:"requested"`
	Actor      cluster.Actor       `json:"actor"`
}

func (s *Service) runRequest(jc *jobs.Context) (any, error) {
	var p RequestParams
	if err := jc.Params(&p); err != nil {
		return nil, err
	}
	if err := s.propose(jc, cluster.CmdRequested, state.RequestedSet{Workload: p.Workload, Generation: p.Generation, Requested: p.Requested}, p.Actor); err != nil {
		return nil, err
	}
	return nil, s.applied(func(snap *cluster.Snapshot) error {
		pl := snap.Placements[p.Workload]
		if pl == nil || pl.Requested != p.Requested {
			return cluster.ErrStaleGeneration
		}
		return nil
	})
}

// WatchdogParams allow or stop allowing HA without a hardware watchdog.
type WatchdogParams struct {
	Node    cluster.NodeID `json:"node"`
	Allow   bool           `json:"allow"`
	Confirm string         `json:"confirm"`
	Actor   cluster.Actor  `json:"actor"`
}

func (s *Service) runWatchdog(jc *jobs.Context) (any, error) {
	var p WatchdogParams
	if err := jc.Params(&p); err != nil {
		return nil, err
	}
	if err := s.propose(jc, cluster.CmdHAWatchdog, state.WatchdogOverrideBody{Node: p.Node, Allow: p.Allow, Confirm: p.Confirm}, p.Actor); err != nil {
		return nil, err
	}
	return nil, s.applied(func(snap *cluster.Snapshot) error {
		if _, ok := snap.HAOverrides[p.Node]; ok != p.Allow {
			return errors.New("the cluster refused the change (see the server's log)")
		}
		return nil
	})
}

// TimingsParams change the cluster's timings.
type TimingsParams struct {
	Timings cluster.Timings `json:"timings"`
	Actor   cluster.Actor   `json:"actor"`
}

func (s *Service) runTimings(jc *jobs.Context) (any, error) {
	var p TimingsParams
	if err := jc.Params(&p); err != nil {
		return nil, err
	}
	if err := state.ValidateTimings(p.Timings); err != nil {
		return nil, err
	}
	if err := s.propose(jc, cluster.CmdTimings, p.Timings, p.Actor); err != nil {
		return nil, err
	}
	return nil, s.applied(func(snap *cluster.Snapshot) error {
		if snap.Timings != p.Timings {
			return errors.New("the cluster refused the timings (see the server's log)")
		}
		return nil
	})
}

// ---- move history -----------------------------------------------------------------

// MoveRecord is one move in the history.
type MoveRecord struct {
	JobID      string    `json:"jobId"`
	Kind       string    `json:"kind"`
	Workload   string    `json:"workload"`
	From       string    `json:"from"`
	To         string    `json:"to"`
	Mode       string    `json:"mode"`
	Started    time.Time `json:"started"`
	Finished   time.Time `json:"finished"`
	DowntimeMs int64     `json:"downtimeMs"`
	OK         bool      `json:"ok"`
	Problem    string    `json:"problem,omitempty"`
	Actor      string    `json:"actor"`
}

func (s *Service) recordMove(jobID string, p MoveParams, res *cluster.MoveResult, err error, started time.Time) {
	if s.DB == nil {
		return
	}
	rec := MoveRecord{JobID: jobID, Kind: string(p.Workload.Kind), Workload: p.Workload.ID, To: string(p.To), Mode: string(p.Mode),
		Started: started.UTC(), Finished: time.Now().UTC(), OK: err == nil, Actor: p.Actor.Name}
	if res != nil {
		rec.From, rec.To, rec.DowntimeMs = string(res.From), string(res.To), res.Downtime.Milliseconds()
	}
	if err != nil {
		rec.Problem = err.Error()
	}
	if _, e := s.DB.ExecContext(context.Background(), `INSERT INTO cluster_moves (job_id, kind, workload, from_node, to_node, mode, started_at, finished_at, downtime_ms, ok, problem, actor)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, rec.JobID, rec.Kind, rec.Workload, rec.From, rec.To, rec.Mode,
		store.FormatTime(rec.Started), store.FormatTime(rec.Finished), rec.DowntimeMs, boolInt(rec.OK), rec.Problem, rec.Actor); e != nil {
		s.log().Warn("ha: recording a move", "err", e)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Moves lists the latest moves started on this server.
func (s *Service) Moves(ctx context.Context, limit int) ([]MoveRecord, error) {
	out := []MoveRecord{}
	if s.DB == nil {
		return out, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT job_id, kind, workload, from_node, to_node, mode, started_at, finished_at, downtime_ms, ok, problem, actor
		FROM cluster_moves ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r MoveRecord
		var st, fi string
		var ok int
		if err := rows.Scan(&r.JobID, &r.Kind, &r.Workload, &r.From, &r.To, &r.Mode, &st, &fi, &r.DowntimeMs, &ok, &r.Problem, &r.Actor); err != nil {
			return nil, err
		}
		r.Started = store.ParseTime(st)
		r.Finished = store.ParseTime(fi)
		r.OK = ok != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- status -----------------------------------------------------------------------

// NodeHA is one compute node's HA readiness.
type NodeHA struct {
	ID       cluster.NodeID    `json:"id"`
	Name     string            `json:"name"`
	State    cluster.NodeState `json:"state"`
	Watchdog string            `json:"watchdog"`
	Eligible bool              `json:"eligible"`
	Reason   string            `json:"reason,omitempty"`
	Override bool              `json:"override"`
}

// StatusView is the HA page's data.
type StatusView struct {
	Member      bool                      `json:"member"`
	Self        cluster.NodeID            `json:"self,omitempty"`
	Quorate     bool                      `json:"quorate"`
	Timings     cluster.Timings           `json:"timings"`
	Nodes       []NodeHA                  `json:"nodes"`
	Placements  []cluster.Placement       `json:"placements"`
	Coordinator *Status                   `json:"coordinator,omitempty"`
	Fence       *fence.AgentStatus        `json:"fence,omitempty"`
	Prepull     []runtime.PrepullStatus   `json:"prepull"`
	Watchdog    *fence.Status             `json:"watchdog,omitempty"`
	Leader      cluster.NodeID            `json:"leader,omitempty"`
	CPUBaseline string                    `json:"cpuBaseline,omitempty"`
	Grants      map[string]*cluster.Grant `json:"grants"`
	// PolkitProblem: polkitd is down on this server (libvirt refuses
	// every call while the polkit access driver is on).
	PolkitProblem string `json:"polkitProblem,omitempty"`
}

// Status builds the HA page's data.
func (s *Service) Status(ctx context.Context) (*StatusView, error) {
	v := &StatusView{Nodes: []NodeHA{}, Placements: []cluster.Placement{}, Prepull: []runtime.PrepullStatus{}, Grants: map[string]*cluster.Grant{}}
	if !s.Member() {
		return v, nil
	}
	m := s.Parts.Membership
	self, _ := m.Self()
	snap := m.State().Snapshot()
	v.Member, v.Self = true, self.ID
	v.Quorate, _ = m.Quorate()
	v.Timings = snap.Timings
	if v.Timings.Dead == 0 {
		v.Timings = cluster.DefaultTimings
	}
	v.CPUBaseline = snap.CPUBaseline
	s.reqMu.Lock()
	v.PolkitProblem = s.polkitProblem
	s.reqMu.Unlock()
	if l, ok := m.Leader(); ok {
		v.Leader = l
	}
	for _, n := range computeNodes(snap) {
		ok, why := state.HAEligible(snap, n.ID)
		wd := ""
		if n.Compute != nil {
			wd = n.Compute.Watchdog
		}
		v.Nodes = append(v.Nodes, NodeHA{ID: n.ID, Name: n.Name, State: n.State, Watchdog: wd, Eligible: ok, Reason: why, Override: snap.HAOverrides[n.ID] != nil})
	}
	for _, p := range state.SortedPlacements(snap) {
		v.Placements = append(v.Placements, *p)
		if g := snap.Grants[p.Workload]; g != nil {
			v.Grants[string(p.Workload.Kind)+":"+p.Workload.ID] = g
		}
	}
	if s.Coordinator != nil {
		st := s.Coordinator.Status()
		v.Coordinator = &st
	}
	if s.Agent != nil {
		st := s.Agent.Status()
		v.Fence = &st
	}
	if s.Prepuller != nil {
		v.Prepull = s.Prepuller.Status()
	}
	if s.Priv != nil {
		var wd fence.Status
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		if err := s.Priv.Call(cctx, priv.OpClusterWatchdogStatus, nil, &wd); err == nil {
			v.Watchdog = &wd
		}
		cancel()
	}
	return v, nil
}

// Candidate is one node in the Move dialog.
type Candidate struct {
	ID     cluster.NodeID `json:"id"`
	Name   string         `json:"name"`
	Fits   bool           `json:"fits"`
	Reason string         `json:"reason,omitempty"`
	// Live: it can take the VM live (the local-network check of the two
	// servers and the storage server); LiveReason says why not.
	Live       bool   `json:"live"`
	LiveReason string `json:"liveReason,omitempty"`
}

// Candidates lists where a workload could move, and whether it can move
// live.
func (s *Service) Candidates(ctx context.Context, w cluster.WorkloadRef) (*CandidatesView, error) {
	if !s.Member() {
		return nil, ErrNotMember
	}
	m := s.Parts.Membership
	snap := m.State().Snapshot()
	p := snap.Placements[w]
	if p == nil {
		return nil, fmt.Errorf("%s isn't a cluster workload", w.ID)
	}
	health, err := m.Health(ctx)
	if err != nil {
		return nil, err
	}
	req := cluster.Requirements{}
	if r := s.cachedRequirements(w); r != nil {
		req = *r
	}
	out := &CandidatesView{Placement: *p, Candidates: []Candidate{}}
	out.OwnerDown = p.Owner == "" || ownerGone(snap, p.Owner)
	out.Pinned = p.Pinned || len(req.Devices) > 0
	out.Live = w.Kind == cluster.KindVM && p.State == cluster.PlacementRunning && !out.Pinned && !out.OwnerDown
	switch {
	case w.Kind != cluster.KindVM:
		out.LiveReason = "apps move offline (a short stop)"
	case out.Pinned:
		out.LiveReason = "it has passthrough devices"
	case p.State != cluster.PlacementRunning:
		out.LiveReason = "it isn't running"
	case out.OwnerDown:
		out.LiveReason = "its server is down"
	}
	anyLive, netWhy := false, ""
	for _, n := range computeNodes(snap) {
		if n.ID == p.Owner {
			continue
		}
		why := s.Scheduler.Fits(snap, health, w, req, n.ID)
		c := Candidate{ID: n.ID, Name: n.Name, Fits: why == ""}
		c.Reason = why
		if out.Live && c.Fits {
			// Live to this server: the two of them and the storage server
			// share the local network (decision 496).
			if ok, nwhy := s.localNetwork(ctx, p.Owner, n.ID); ok {
				c.Live, anyLive = true, true
			} else {
				c.LiveReason = "not live: " + nwhy
				if netWhy == "" {
					netWhy = nwhy
				}
			}
		}
		out.Candidates = append(out.Candidates, c)
	}
	if out.Live && !anyLive && netWhy != "" {
		out.Live, out.LiveReason = false, "the servers don't share a local network yet: "+netWhy
	}
	return out, nil
}

// CandidatesView is the Move dialog's data.
type CandidatesView struct {
	Placement  cluster.Placement `json:"placement"`
	Candidates []Candidate       `json:"candidates"`
	Live       bool              `json:"live"`
	LiveReason string            `json:"liveReason,omitempty"`
	Pinned     bool              `json:"pinned"`
	OwnerDown  bool              `json:"ownerDown"`
}
