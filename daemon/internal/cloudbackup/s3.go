package cloudbackup

import (
	"context"
	"errors"
	"fmt"

	"github.com/hardyos/hardyos/daemon/internal/s3"
)

// S3 storage as a backup item (decision 587): one restic snapshot of
// <pool>/s3 from a ZFS snapshot (RustFS's objects and IAM state, and
// HardlineOS's manifest of owners and shares, all from the same moment).
// A restore puts the whole dataset back (single-bucket restore is a
// follow-up).

func (r *Root) backupS3(ctx context.Context, repo *Repo, it Item, snap string, tags []string, ir *ItemResult, step func(Progress, string)) error {
	ir.Name, ir.Consistent = "S3 storage", true
	if r.S3 == nil {
		return errors.New("S3 storage can't be backed up here")
	}
	ds, _, err := r.S3.BackupSource(ctx)
	if errors.Is(err, s3.ErrNotSetUp) {
		ir.Warning = "S3 storage isn't turned on here, so there was nothing to back up"
		return nil
	}
	if err != nil {
		return err
	}
	if h, ok := r.S3.(interface{ HalfRestored() bool }); ok && h.HalfRestored() {
		// What a failed restore left half written is never backed up.
		ir.Warning = "S3 storage wasn't backed up: a restore stopped half way; roll it back or restore again first"
		return nil
	}
	return r.folderBackup(ctx, repo, it, ds, snap, tags, ir, step, "Backing up S3 storage")
}

func (r *Root) restoreS3(ctx context.Context, tc taskCtx, repo *Repo, snap *Snapshot, a RestoreArgs) (*RestoreResult, error) {
	if r.S3 == nil {
		return nil, errors.New("S3 storage isn't available on this server")
	}
	_, pool, err := r.S3.BackupSource(ctx)
	if errors.Is(err, s3.ErrNotSetUp) {
		return nil, problemf("turn S3 storage on first (Control Panel › S3 Storage), then restore into it")
	}
	if err != nil {
		return nil, err
	}
	st, err := r.stage(ctx, tc, repo, snap, pool, nil, 0)
	if err != nil {
		return nil, err
	}
	defer r.unstage(st)
	res := &RestoreResult{Notes: []string{}}
	tc.progress(70, "Putting S3 storage back")
	safety, err := r.S3.RestoreData(ctx, a.Confirm, func(ctx context.Context, dir, dataset string) error {
		dev, err := r.Vol.VerifyMount(dir, dataset)
		if err != nil {
			return err
		}
		cs, err := r.fillFrom(ctx, st, dir, dev, false, noLinks, false)
		if cs != nil {
			res.Files, res.Folders, res.Bytes, res.Skipped = cs.Files+cs.Links, cs.Dirs, cs.Bytes, cs.Skipped
			res.Notes = append(res.Notes, cs.Notes...)
		}
		if err != nil {
			return fmt.Errorf("writing the version: %w", err)
		}
		return nil
	})
	res.Safety = safety
	if err == nil {
		res.Notes = append(res.Notes, "Access keys and buckets made after this version are gone; HardlineOS's records follow within a minute.")
	}
	return res, err
}
