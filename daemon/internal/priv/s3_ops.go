package priv

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/hardyos/hardyos/daemon/internal/s3"
)

// S3 storage's operations (docs/s3.md, decisions 580-589). hardyd sends
// what it wants (pool, dataset limit, RustFS's root account it made,
// virtual-host names); root checks it again, writes RustFS's settings and
// credentials itself and runs only the fixed unit. Rolling back and
// deleting snapshots need the snapshot's name typed again.

func s3Err(err error) error {
	switch {
	case err == nil:
		return nil
	case s3.IsInvalid(err):
		return Errorf(CodeBadArgs, "%v", err)
	case errors.Is(err, s3.ErrNotSetUp):
		return Errorf(CodeNotFound, "%v", err)
	}
	return err
}

// RegisterS3 adds the S3 storage operations.
func RegisterS3(s *Server, r *s3.Root) {
	s.Handle(s3.OpApply, typed(func(ctx context.Context, a s3.ApplyArgs) (any, error) {
		st, err := r.Apply(ctx, a)
		return st, s3Err(err)
	}))
	s.Handle(s3.OpStop, func(ctx context.Context, _ json.RawMessage) (any, error) {
		return map[string]bool{"stopped": true}, s3Err(r.Stop(ctx))
	})
	s.Handle(s3.OpStatus, func(ctx context.Context, _ json.RawMessage) (any, error) {
		st, err := r.Status(ctx)
		return st, s3Err(err)
	})
	s.Handle(s3.OpManifest, typed(func(ctx context.Context, a s3.ManifestArgs) (any, error) {
		return map[string]bool{"written": true}, s3Err(r.WriteManifest(ctx, a))
	}))
	s.Handle(s3.OpManifestRead, func(ctx context.Context, _ json.RawMessage) (any, error) {
		m, err := r.Manifest(ctx)
		return m, s3Err(err)
	})
	s.Handle(s3.OpSnapshot, typed(func(ctx context.Context, a s3.SnapshotArgs) (any, error) {
		snap, err := r.TakeSnapshot(ctx, a)
		return snap, s3Err(err)
	}))
	s.Handle(s3.OpSnapshots, func(ctx context.Context, _ json.RawMessage) (any, error) {
		l, err := r.Snapshots(ctx)
		return l, s3Err(err)
	})
	s.Handle(s3.OpSnapshotDelete, typed(func(ctx context.Context, a s3.SnapshotArgs) (any, error) {
		return map[string]bool{"deleted": true}, s3Err(r.DeleteSnapshot(ctx, a))
	}))
	s.Handle(s3.OpRollback, typed(func(ctx context.Context, a s3.SnapshotArgs) (any, error) {
		kept, err := r.Rollback(ctx, a)
		return map[string]string{"kept": kept}, s3Err(err)
	}))
	if s.QuietOps == nil {
		s.QuietOps = map[string]bool{}
	}
	s.QuietOps[s3.OpStatus] = true
	s.QuietOps[s3.OpManifest] = true
}
