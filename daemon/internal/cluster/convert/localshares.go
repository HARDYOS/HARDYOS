package convert

// Shared folders that go back with an app made local again
// (docs/plans/cluster-leftovers.md, decisions 530-534). An app made highly
// available took its shared folders to the storage server (decision 500);
// "Make local again" brings them back to the server it chooses, the way
// they came: snapshots, a copy while people still use them, then the
// storage server holds them (out of the cluster, out of file sharing,
// read-only, unmounted) for the final increment; this server adopts them
// held, the cluster forgets the app, the storage server's copies are put
// aside (only while this conversion holds them), and only then does this
// server let go of its copies and share them. The rules of decisions
// 480-489 and 500-509 hold the other way round: never two copies anyone
// can write, never the only copy lost (the storage server's copies are
// kept for the grace period once the app ran here), the hold before the
// final copy, every phase resumable.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/apps"
	"github.com/hardyos/hardyos/daemon/internal/cluster"
	"github.com/hardyos/hardyos/daemon/internal/cluster/hacopy"
	"github.com/hardyos/hardyos/daemon/internal/cluster/storagesvc"
	"github.com/hardyos/hardyos/daemon/internal/notify"
	"github.com/hardyos/hardyos/daemon/internal/priv"
	"github.com/hardyos/hardyos/daemon/internal/shares"
)

// Phases of "Make local again" for an app's shared folders.
const (
	PhaseLSharePre     = "share-copy"
	PhaseLShareHold    = "share-hold"
	PhaseLShareFinal   = "share-final"
	PhaseLShareAdopt   = "share-adopt"
	PhaseLShareRelease = "share-release"
)

// LocalReadiness is what "Make local again" onto this server would do, or
// why it can't.
type LocalReadiness struct {
	Workload cluster.WorkloadRef `json:"workload"`
	Name     string              `json:"name"`
	// Shares are the shared folders an app takes back from the storage
	// server (decision 530); Notes what changes for the people using them.
	Shares   []ReadyShare `json:"shares"`
	Problems []string     `json:"problems"`
	Notes    []string     `json:"notes"`
	// Open is an unfinished conversion of it.
	Open *Record `json:"open,omitempty"`
}

// LocalCheck says whether a cluster workload can be made local again onto
// this server (pool: this server's pool for a VM).
func (c *Converter) LocalCheck(ctx context.Context, w cluster.WorkloadRef, pool string) (*LocalReadiness, error) {
	res := &LocalReadiness{Workload: w, Shares: []ReadyShare{}, Problems: []string{}, Notes: []string{}}
	_, snap, err := c.hostCheck()
	if err != nil {
		if errors.Is(err, ErrNotMember) {
			return nil, err
		}
		res.Problems = append(res.Problems, err.Error())
		return res, nil
	}
	if open, err := c.open(ctx, w); err == nil && open != nil {
		res.Open = open
		res.Name = open.Name
		if open.Direction != DirLocal {
			res.Problems = append(res.Problems, "its conversion to cluster storage isn't finished; resume or undo it first")
		}
		for _, s := range open.Options.Shares {
			res.Shares = append(res.Shares, ReadyShare{ID: s.ID, Name: s.Name, Write: s.Write})
		}
		return res, nil
	}
	pl := snap.Placements[w]
	if pl == nil {
		res.Problems = append(res.Problems, "it isn't a cluster workload")
		return res, nil
	}
	res.Name = pl.Name
	if pl.Target != "" {
		res.Problems = append(res.Problems, "it is being moved; wait for the move to end")
	}
	if err := c.localTarget(ctx, w, pool); err != nil {
		res.Problems = append(res.Problems, err.Error())
	}
	if w.Kind == cluster.KindApp {
		probs, notes, ready, _ := c.localShareCheck(ctx, w, pool, nil)
		res.Problems = append(res.Problems, probs...)
		res.Notes = append(res.Notes, notes...)
		res.Shares = append(res.Shares, ready...)
	}
	return res, nil
}

// findStorageShare finds one of the storage server's shared folders.
func findStorageShare(info *storagesvc.HASharesInfo, id string) *storagesvc.HAShareName {
	if info == nil {
		return nil
	}
	for i := range info.Shares {
		if info.Shares[i].ID == id {
			return &info.Shares[i]
		}
	}
	return nil
}

func (r *Record) shareMove(id string) *ShareMove {
	if r == nil {
		return nil
	}
	for i := range r.Options.Shares {
		if r.Options.Shares[i].ID == id {
			return &r.Options.Shares[i]
		}
	}
	return nil
}

// otherAppsUsing names the other cluster apps by the shared folders they
// use (each asked of the server it is placed on); an app that can't be
// asked is a problem: a folder it might use is never taken from under it.
func (c *Converter) otherAppsUsing(ctx context.Context, app string) (map[string][]string, []string) {
	out := map[string][]string{}
	var problems []string
	snap := c.snapshot()
	ids := make([]string, 0)
	for w, pl := range snap.Placements {
		if w.Kind == cluster.KindApp && w.ID != app && pl != nil {
			ids = append(ids, w.ID)
		}
	}
	slices.Sort(ids)
	for _, id := range ids {
		name := snap.Placements[cluster.WorkloadRef{Kind: cluster.KindApp, ID: id}].Name
		if name == "" {
			name = id
		}
		l, err := c.appShares(ctx, id)
		if err != nil {
			problems = append(problems, fmt.Sprintf("can't tell which shared folders the cluster app %s uses (%v); try again once its server answers", name, err))
			continue
		}
		for _, s := range l {
			out[s.ID] = append(out[s.ID], name)
		}
	}
	return out, problems
}

// localShareCheck says why a cluster app's shared folders can't come back
// to this server's pool now (empty: they can), with notes, what they are,
// and (r set: the conversion's own) the moves to make. r nil is the first
// look: the folders must not clash with this server's own then; with r,
// it is the look again just before the hold, which counts the conversion's
// own hold and leaves out what the conversion itself changed.
func (c *Converter) localShareCheck(ctx context.Context, w cluster.WorkloadRef, pool string, r *Record) (problems, notes []string, ready []ReadyShare, plan []ShareMove) {
	ready = []ReadyShare{}
	l, err := c.appShares(ctx, w.ID)
	if err != nil {
		return []string{fmt.Sprintf("can't tell whether it uses shared folders: %v", err)}, nil, ready, nil
	}
	if len(l) == 0 {
		return nil, nil, ready, nil
	}
	if pool == "" {
		var ov apps.Overview
		if err := c.Priv.Call(ctx, priv.OpAppsStatus, nil, &ov); err != nil {
			return []string{"this server's apps: " + err.Error()}, nil, ready, nil
		}
		pool = ov.Pool
	}
	snap := c.snapshot()
	info, err := c.Storage.HAShares(ctx)
	if err != nil {
		return []string{"the storage server's shared folders: " + err.Error()}, nil, ready, nil
	}
	local, err := c.localShares(ctx)
	if err != nil {
		return []string{"this server's shared folders: " + err.Error()}, nil, ready, nil
	}
	var realm string
	var joined bool
	var fs struct {
		Joined bool `json:"joined"`
		Domain *struct {
			Realm string `json:"realm"`
		} `json:"domain"`
	}
	if c.Priv.Call(ctx, priv.OpFilesStatus, nil, &fs) == nil {
		joined = fs.Joined
		if fs.Domain != nil {
			realm = fs.Domain.Realm
		}
	}
	others, oprobs := c.otherAppsUsing(ctx, w.ID)
	problems = append(problems, oprobs...)
	var total uint64
	for i, hs := range l {
		rec := r.shareMove(hs.ID)
		srcPool, path := "", ""
		if cs := snap.ClusterShares[hs.ID]; cs != nil {
			srcPool, path = cs.Pool, cs.MountPath
		} else if rec != nil && rec.TookOut {
			// Taken out of the cluster by this conversion itself.
			srcPool, path = rec.SourcePool, rec.Path
		} else {
			problems = append(problems, fmt.Sprintf("shared folder %s isn't one of the storage server's folders used in the cluster", hs.ID))
			continue
		}
		st := findStorageShare(info, hs.ID)
		if st == nil || st.Pool != srcPool {
			problems = append(problems, fmt.Sprintf("the storage server has no shared folder %s on %s", hs.ID, srcPool))
			continue
		}
		name := st.Name
		ready = append(ready, ReadyShare{ID: hs.ID, Name: name, SizeBytes: int64(st.UsedBytes), Write: hs.Write})
		total += st.UsedBytes
		if hs.ID == LibraryShare {
			problems = append(problems, name+" is the VMs' ISO library, which stays on its server")
		}
		if !st.Mounted && (rec == nil || !rec.StorageHeld) {
			problems = append(problems, name+" isn't mounted on the storage server (another conversion may hold it)")
		}
		if st.Settings != nil {
			var grants []string
			for _, g := range st.Settings.Apps {
				if g.App != w.ID && !slices.Contains(grants, g.App) {
					grants = append(grants, g.App)
				}
			}
			if len(grants) > 0 {
				problems = append(problems, fmt.Sprintf("%s is also given to %s on the storage server; a shared folder goes back with one app only (take it away from the others first)", name, strings.Join(grants, ", ")))
			}
		}
		if o := others[hs.ID]; len(o) > 0 {
			problems = append(problems, fmt.Sprintf("%s is also used by the cluster app %s; a shared folder goes back with one app only (take it away from the others first)", name, strings.Join(o, ", ")))
		}
		for _, t := range st.Tasks {
			problems = append(problems, fmt.Sprintf("%s is in the storage server's %s; take it out of that task first (back it up from this server once it moved)", name, t))
		}
		if rec == nil || !rec.Adopted {
			// (This conversion's own held copy here, adopted, is no clash.)
			for _, o := range local {
				switch {
				case o.ID == hs.ID:
					problems = append(problems, fmt.Sprintf("this server has a shared folder with the id %s already (%s)", hs.ID, o.Name))
				case strings.EqualFold(o.Name, name):
					problems = append(problems, fmt.Sprintf("this server has a shared folder called %s already; rename one of them first", o.Name))
				}
			}
		}
		if st.Settings != nil && hasPeople(st.Settings.Access) {
			switch {
			case !info.Joined || info.Realm == "":
				problems = append(problems, name+"'s permissions name domain accounts, but the storage server doesn't share files as a domain member")
			case !joined || !strings.EqualFold(realm, info.Realm):
				problems = append(problems, fmt.Sprintf("%s's permissions name accounts of %s, but this server isn't a member of that domain (Control Panel › File Services)", name, info.Realm))
			}
		}
		t, err := c.Storage.HATree(ctx, storagesvc.HARequest{Workload: cluster.WorkloadRef{Kind: hacopy.KindShare, ID: hs.ID}, Pool: srcPool})
		if err != nil {
			problems = append(problems, name+": "+err.Error())
		} else if p := snapsProblem(t); p != "" {
			problems = append(problems, name+": "+p)
		}
		if st.Settings != nil {
			sv := st.Settings.Services
			if sv.SMB.Enabled || sv.NFS.Enabled || sv.SFTP || sv.WebDAV {
				notes = append(notes, name+" is shared on the network from this server afterwards, under the same name (computers and Time Machine connect here instead)")
			}
		}
		notes = append(notes, fmt.Sprintf("web links to files in %s made on the storage server stop working (make them again here)", name))
		conv := ""
		if r != nil {
			conv = shareConv(r.ID, i)
		}
		plan = append(plan, ShareMove{ID: hs.ID, Name: name, Pool: pool, Path: path, Write: hs.Write, Conv: conv, SourcePool: srcPool})
	}
	if r == nil || !sharesAdopted(r) {
		var pools []struct {
			Name      string `json:"name"`
			FreeBytes uint64 `json:"freeBytes"`
		}
		if c.Priv.Call(ctx, "zfs.pools", nil, &pools) == nil {
			for _, p := range pools {
				if p.Name == pool && total+total/10 > p.FreeBytes {
					problems = append(problems, fmt.Sprintf("%s has %s free; the shared folders need %s", pool, humanBytes(int64(p.FreeBytes)), humanBytes(int64(total))))
				}
			}
		}
	}
	return problems, notes, ready, plan
}

// sharesStillTaken: a "make local" still holds one of the storage server's
// shared folders, or has it out of the cluster.
func sharesStillTaken(r *Record) bool {
	for _, s := range r.Options.Shares {
		if s.StorageHeld || s.TookOut {
			return true
		}
	}
	return false
}

func sharesAdopted(r *Record) bool {
	for _, s := range r.Options.Shares {
		if s.Adopted {
			return true
		}
	}
	return false
}

// planLocalShares builds (or checks against the record) the shared
// folders an app takes back.
func (c *Converter) planLocalShares(ctx context.Context, r *Record) error {
	w := r.Ref()
	if w.Kind != cluster.KindApp {
		return nil
	}
	if len(r.Options.Shares) > 0 {
		l, err := c.appShares(ctx, w.ID)
		if err != nil {
			return fmt.Errorf("can't tell whether it uses shared folders: %w", err)
		}
		had, now := []string{}, []string{}
		for _, s := range r.Options.Shares {
			had = append(had, s.ID)
		}
		for _, s := range l {
			now = append(now, s.ID)
		}
		slices.Sort(had)
		slices.Sort(now)
		if !slices.Equal(had, now) {
			return errors.New("its shared folders changed since this conversion started; abandon it and start again")
		}
		return nil
	}
	probs, _, _, plan := c.localShareCheck(ctx, w, r.LocalPool, r)
	if len(probs) > 0 {
		return &Refused{Problems: probs, Local: true}
	}
	r.Options.Shares = plan
	return c.save(ctx, r)
}

// recheckLocalShares looks again just before the hold (the copy may have
// taken hours): another app given a folder, a task that took one in.
func (c *Converter) recheckLocalShares(ctx context.Context, r *Record) error {
	probs, _, _, plan := c.localShareCheck(ctx, r.Ref(), r.LocalPool, r)
	if len(probs) > 0 {
		return &Refused{Problems: probs, Local: true}
	}
	if len(plan) != len(r.Options.Shares) {
		return errors.New("its shared folders changed since this conversion started; abandon it and start again")
	}
	return nil
}

// copySharesBack snapshots each shared folder on the storage server and
// copies it into this server's incoming copy of it.
func (c *Converter) copySharesBack(ctx context.Context, r *Record, what string, attempt int, actor cluster.Actor, report func(lo, hi float64, what string) func(done, total int64), lo, hi float64) error {
	n := float64(len(r.Options.Shares))
	for i := range r.Options.Shares {
		s := &r.Options.Shares[i]
		a, b := lo+(hi-lo)*float64(i)/n, lo+(hi-lo)*float64(i+1)/n
		if err := c.copyShareBack(ctx, r, s, what, attempt, actor, report(a, b, "Copying "+s.Name)); err != nil {
			return err
		}
	}
	return nil
}

// copyShareBack snapshots one shared folder on the storage server (unless
// it has that snapshot) and copies it into this server's incoming copy.
func (c *Converter) copyShareBack(ctx context.Context, r *Record, s *ShareMove, what string, attempt int, actor cluster.Actor, rep func(done, total int64)) error {
	name := snapName(s.Conv, what, attempt)
	t, err := c.Storage.HATree(ctx, storagesvc.HARequest{Workload: s.workload(), Pool: s.SourcePool})
	if err != nil {
		return fmt.Errorf("%s: %w", s.Name, err)
	}
	has := false
	for _, d := range t.Datasets {
		if d.Child == "" && slices.ContainsFunc(d.Snaps, func(x hacopy.Snap) bool { return x.Name == name }) {
			has = true
		}
	}
	if !has {
		if err := c.Storage.HAShareSnapshot(ctx, storagesvc.HARequest{Workload: s.workload(), Pool: s.SourcePool, Name: name, Actor: actor}); err != nil {
			return fmt.Errorf("%s: %w", s.Name, err)
		}
	}
	src := pullSource{Workload: s.workload(), Pool: s.SourcePool, Conv: s.Conv}
	if err := c.pull(ctx, r, s.ref(s.Pool, hacopy.SideLocal), src, actor, rep); err != nil {
		return fmt.Errorf("%s: %w", s.Name, err)
	}
	return nil
}

// shareFinal is the attempt number a shared folder's final snapshot is
// named with: the conversion's, or (taken again after its hold was lost
// once the cluster forgot the app, decision 539) its own redo's.
func shareFinal(r *Record, s *ShareMove) int {
	if s.Redo == 0 {
		return r.Options.Attempt
	}
	return 1000*s.Redo + r.Options.Attempt
}

// holdSharesOnStorage takes each shared folder out of the cluster and has
// the storage server hold it (file sharing lets go, read-only, unmounted):
// from its final snapshot nobody writes it there.
func (c *Converter) holdSharesOnStorage(ctx context.Context, r *Record, actor cluster.Actor) error {
	for i := range r.Options.Shares {
		if err := c.takeShareOut(ctx, r, &r.Options.Shares[i], actor); err != nil {
			return err
		}
	}
	for i := range r.Options.Shares {
		if err := c.holdShareOnStorage(ctx, r, &r.Options.Shares[i], actor); err != nil {
			return err
		}
	}
	return nil
}

// takeShareOut takes a shared folder out of the cluster (recorded first:
// a conversion that gives up puts back what it took).
func (c *Converter) takeShareOut(ctx context.Context, r *Record, s *ShareMove, actor cluster.Actor) error {
	if c.snapshot().ClusterShares[s.ID] == nil {
		return nil
	}
	s.TookOut = true
	_ = c.save(ctx, r)
	if err := c.Storage.SetShareCluster(ctx, storagesvc.ShareRequest{Pool: s.SourcePool, ID: s.ID, In: false, Actor: actor}); err != nil {
		return fmt.Errorf("taking %s out of the cluster: %w", s.Name, err)
	}
	return nil
}

// holdShareOnStorage has the storage server hold a shared folder for this
// conversion (recorded before it is asked), waiting while compute servers
// let go of it.
func (c *Converter) holdShareOnStorage(ctx context.Context, r *Record, s *ShareMove, actor cluster.Actor) error {
	s.StorageHeld = true
	_ = c.save(ctx, r)
	var last error
	err := c.waitFor(ctx, 3*time.Minute, "the compute servers letting go of "+s.Name, func(*cluster.Snapshot) (bool, error) {
		last = c.Storage.HAShareHold(ctx, storagesvc.HARequest{Workload: s.workload(), Pool: s.SourcePool, Conv: s.Conv, App: r.Workload, Actor: actor})
		return last == nil, nil
	})
	if err != nil {
		if last != nil {
			err = last
		}
		return fmt.Errorf("holding %s on the storage server: %w", s.Name, err)
	}
	return nil
}

// adoptSharesHere has this server adopt each copied shared folder, held,
// with the storage server's settings for it (read now, from the folder as
// it is held there: nothing changes it since).
func (c *Converter) adoptSharesHere(ctx context.Context, r *Record) error {
	info, err := c.Storage.HAShares(ctx)
	if err != nil {
		return err
	}
	for i := range r.Options.Shares {
		if err := c.adoptShareHere(ctx, r, &r.Options.Shares[i], info); err != nil {
			return err
		}
	}
	return nil
}

func (c *Converter) adoptShareHere(ctx context.Context, r *Record, s *ShareMove, info *storagesvc.HASharesInfo) error {
	st := findStorageShare(info, s.ID)
	if st == nil || st.Settings == nil {
		return fmt.Errorf("the storage server's shared folder %s isn't there any more", s.Name)
	}
	if st.Mounted {
		// Never adopted while the storage server's copy may be written.
		return fmt.Errorf("the storage server doesn't hold %s; resume the conversion", s.Name)
	}
	set := *st.Settings
	s.Settings = &set
	args := priv.HAAdoptArgs{AdoptArgs: hacopy.AdoptArgs{Ref: s.ref(s.Pool, hacopy.SideLocal), Conv: s.Conv, Share: s.Settings}}
	var res hacopy.AdoptResult
	if err := c.Priv.Call(ctx, hacopy.OpAdopt, args, &res); err != nil {
		return fmt.Errorf("setting up %s on this server: %w", s.Name, err)
	}
	s.Adopted = true
	_ = c.save(ctx, r)
	return nil
}

// asideHere puts this server's adopted (held, never shared) copies of the
// shared folders aside for an hour: the storage server's copies are still
// the folders, so a retry copies afresh.
func (c *Converter) asideHere(ctx context.Context, r *Record) error {
	var errs []error
	for i := range r.Options.Shares {
		if err := c.asideOneHere(ctx, r, &r.Options.Shares[i]); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (c *Converter) asideOneHere(ctx context.Context, r *Record, s *ShareMove) error {
	if !s.Adopted || s.Released {
		return nil
	}
	var pr hacopy.ParkResult
	err := c.Priv.Call(ctx, hacopy.OpPark, hacopy.ParkArgs{Ref: s.ref(s.Pool, hacopy.SideLocal), Confirm: s.ID, Conv: s.Conv,
		KeepUntil: c.now().Add(time.Hour).Unix()}, &pr)
	if err != nil {
		return fmt.Errorf("putting this server's copy of %s aside: %w", s.Name, err)
	}
	s.Adopted = false
	_ = c.save(ctx, r)
	return nil
}

// giveUpShares puts the shared folders back as they were before the
// conversion took them, when it gives up before the cluster forgot the
// app: this server's held copies aside first, then the storage server lets
// go of its holds and the folders go back in the cluster.
func (c *Converter) giveUpShares(r *Record, actor cluster.Actor) error {
	if len(r.Options.Shares) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var errs []error
	if err := c.asideHere(ctx, r); err != nil {
		errs = append(errs, err)
	}
	for i := range r.Options.Shares {
		s := &r.Options.Shares[i]
		if s.StorageHeld {
			err := c.Storage.HAShareHold(ctx, storagesvc.HARequest{Workload: s.workload(), Pool: s.SourcePool, Conv: s.Conv, App: r.Workload, Removed: r.Options.Removed, Release: true, Actor: actor})
			if err != nil && notOurHold(err) {
				// Another conversion holds it (or it is gone): this one's hold
				// was never taken; nothing of it is this conversion's to put
				// back.
				s.StorageHeld, s.TookOut = false, false
				_ = c.save(ctx, r)
				continue
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("letting go of %s on the storage server: %w", s.Name, err))
				continue
			}
			s.StorageHeld = false
			_ = c.save(ctx, r)
		}
		if s.TookOut {
			if c.snapshot().ClusterShares[s.ID] == nil {
				if err := c.Storage.SetShareCluster(ctx, storagesvc.ShareRequest{Pool: s.SourcePool, ID: s.ID, In: true, Actor: actor}); err != nil {
					errs = append(errs, fmt.Errorf("putting %s back in the cluster: %w", s.Name, err))
					continue
				}
			}
			s.TookOut = false
			_ = c.save(ctx, r)
		}
	}
	// Whoever took a folder out of the cluster (another server's "make
	// local" that gave up meanwhile, decision 538): one that nobody holds,
	// that isn't put aside and isn't in the cluster goes back in, so its
	// app never runs without it. A folder another conversion still holds is
	// left to that conversion.
	if len(errs) == 0 {
		if info, err := c.Storage.HAShares(ctx); err != nil {
			errs = append(errs, fmt.Errorf("checking the shared folders on the storage server: %w", err))
		} else {
			for i := range r.Options.Shares {
				s := &r.Options.Shares[i]
				st := findStorageShare(info, s.ID)
				if st == nil || !st.Mounted || c.snapshot().ClusterShares[s.ID] != nil {
					continue
				}
				if err := c.Storage.SetShareCluster(ctx, storagesvc.ShareRequest{Pool: st.Pool, ID: s.ID, In: true, Actor: actor}); err != nil {
					errs = append(errs, fmt.Errorf("putting %s back in the cluster: %w", s.Name, err))
				}
			}
		}
	}
	err := errors.Join(errs...)
	if err != nil {
		c.log().Warn("convert: putting a make-local's shared folders back", "app", r.Workload, "err", err)
		c.alert("cluster.ha.local", notify.SeverityWarning, r.Name+"'s shared folders aren't back as they were",
			"Making it local again stopped, and putting its shared folders back on the storage server failed: "+err.Error()+". Nothing is lost: a folder held there is read-only and not shared. Abandon the conversion to try again (Cluster › Workloads and HA). If that keeps failing, end the hold by hand on the storage server, as root: zfs inherit org.hardyos:ha-hold <pool>/shares/<id>; zfs inherit readonly <pool>/shares/<id>; zfs set canmount=on <pool>/shares/<id>; zfs mount <pool>/shares/<id>, then turn on Use in the cluster for the folder (Cluster › Storage).")
	}
	return err
}

// notOurHold: the storage server says another conversion holds the shared
// folder, or it has none of that id (shares.HAHold's answers, relayed).
func notOurHold(err error) bool {
	m := err.Error()
	return strings.Contains(m, "another conversion holds that shared folder") || strings.Contains(m, "no shared folder with that id")
}

// parkSharesOnStorage puts the storage server's copies aside, each only
// while this conversion holds it and refused when written after its
// final snapshot (forward only: the cluster forgot the app).
func (c *Converter) parkSharesOnStorage(ctx context.Context, r *Record, actor cluster.Actor) error {
	for i := range r.Options.Shares {
		s := &r.Options.Shares[i]
		if s.ClusterName != "" {
			continue
		}
		if err := c.reholdIfLost(ctx, r, s, actor); err != nil {
			return fmt.Errorf("its shared folder %s wasn't held on the storage server any more, and taking it again failed (resume to carry on): %w", s.Name, err)
		}
		var pr *hacopy.ParkResult
		var last error
		req := storagesvc.HARequest{Workload: s.workload(), Pool: s.SourcePool, Confirm: s.ID, Conv: s.Conv,
			Since: snapName(s.Conv, "final", shareFinal(r, s)), RefuseChanged: true, Actor: actor}
		err := c.waitFor(ctx, 3*time.Minute, "the storage server putting "+s.Name+" aside", func(*cluster.Snapshot) (bool, error) {
			pr, last = c.Storage.HAPark(ctx, req)
			return last == nil, nil
		})
		if err != nil {
			if last != nil {
				err = last
			}
			return fmt.Errorf("putting the storage server's copy of %s aside (resume to carry on): %w", s.Name, err)
		}
		s.ClusterPool, s.ClusterName = pr.Pool, pr.Name
		_ = c.save(ctx, r)
	}
	return nil
}

// reholdIfLost: once the cluster forgot the app, the storage server's copy
// of a shared folder must still be held by this conversion to be parked.
// When its hold was ended by hand meanwhile (it is mounted there again, and
// may have been written, maybe used in the cluster), it is the newest copy:
// this server's held copy goes aside, the folder is taken out of the
// cluster and held again, a new final snapshot copied in full, and adopted
// here held again (decision 539). A folder parked there already (by this
// conversion: the park finds it) or held still is left as it is.
func (c *Converter) reholdIfLost(ctx context.Context, r *Record, s *ShareMove, actor cluster.Actor) error {
	info, err := c.Storage.HAShares(ctx)
	if err != nil {
		return err
	}
	st := findStorageShare(info, s.ID)
	if st == nil {
		return nil // parked there already (the park finds this conversion's copy)
	}
	if st.Mounted {
		c.log().Warn("convert: a make-local's shared folder isn't held on the storage server any more; taking it again", "share", s.ID, "conv", r.ID)
		if err := c.asideOneHere(ctx, r, s); err != nil {
			return err
		}
		// The new final snapshot's number is saved before the folder is held
		// again: a resume after a crash past the hold then names (and parks
		// with) a snapshot taken after the hold, never the old one.
		s.StorageHeld = false
		s.Redo++
		_ = c.save(ctx, r)
		if err := c.takeShareOut(ctx, r, s, actor); err != nil {
			return err
		}
		if err := c.holdShareOnStorage(ctx, r, s, actor); err != nil {
			return err
		}
	}
	if s.Adopted {
		return nil
	}
	// Held again (now, or by an earlier try of this that stopped before the
	// adopt): its new final snapshot, copied in full, adopted held here.
	if err := c.copyShareBack(ctx, r, s, "final", shareFinal(r, s), actor, func(int64, int64) {}); err != nil {
		return err
	}
	info, err = c.Storage.HAShares(ctx)
	if err != nil {
		return err
	}
	return c.adoptShareHere(ctx, r, s, info)
}

// releaseSharesHere lets go of this server's copies (mounted, file sharing
// takes them up), only once every storage server's copy is recorded as put
// aside: from then on this server's are the only ones.
func (c *Converter) releaseSharesHere(ctx context.Context, r *Record) error {
	for _, s := range r.Options.Shares {
		if s.ClusterName == "" {
			return fmt.Errorf("the storage server's copy of %s isn't recorded as put aside; resume the conversion", s.Name)
		}
	}
	for i := range r.Options.Shares {
		s := &r.Options.Shares[i]
		if s.Released {
			continue
		}
		if err := c.Priv.Call(ctx, priv.OpSharesHAHold, shares.HAHoldArgs{ID: s.ID, Conv: s.Conv, Release: true, Adopted: true}, nil); err != nil {
			return fmt.Errorf("sharing %s from this server: %w", s.Name, err)
		}
		s.Released = true
		_ = c.save(ctx, r)
	}
	return nil
}

// abandonLocalShares undoes what a "make local" did to the shared folders
// before the cluster forgot the app: as giveUpShares, and what this server
// was receiving is dropped and the conversion's snapshots on the storage
// server are removed.
func (c *Converter) abandonLocalShares(ctx context.Context, r *Record, actor cluster.Actor) error {
	if err := c.giveUpShares(r, actor); err != nil {
		return err
	}
	var errs []error
	for i := range r.Options.Shares {
		s := &r.Options.Shares[i]
		if err := c.Priv.Call(ctx, hacopy.OpAbort, hacopy.AbortArgs{Ref: s.ref(s.Pool, hacopy.SideLocal), Conv: s.Conv}, nil); err != nil {
			errs = append(errs, fmt.Errorf("dropping what was copied of %s: %w", s.Name, err))
		}
		for a := 1; a <= r.Options.Attempt; a++ {
			for _, what := range []string{"pre", "final"} {
				_ = c.Storage.HAShareSnapshot(ctx, storagesvc.HARequest{Workload: s.workload(), Pool: s.SourcePool, Name: snapName(s.Conv, what, a), Destroy: true, Actor: actor})
			}
		}
	}
	return errors.Join(errs...)
}

// localSharePaths are the folders the app's compose file names its shared
// folders by on the storage server (priv.HAAdoptArgs.Shares).
func localSharePaths(r *Record) map[string]string {
	if len(r.Options.Shares) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, s := range r.Options.Shares {
		out[s.ID] = s.Path
	}
	return out
}
