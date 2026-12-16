package s3

// Per-person storage limits through RustFS's hard bucket quotas
// (decision 585). RustFS has no per-user quota, only per-bucket ones, and
// enforces them exactly. hardyd gives each of a person's buckets the room
// the person has left in total: quota(b) = limit - (what the person's
// other buckets use). A single upload may then take everything that's
// left, whichever bucket it goes to; when the buckets together reach the
// limit, every bucket's quota becomes what it uses (frozen) until
// something is deleted or the limit rises. hardyd re-divides on every
// change it makes and every 30 seconds from RustFS's usage figures, so
// writes to several buckets at the same moment can overshoot by what they
// add within one interval; the dataset's ZFS quota is the hard backstop
// for everything.

// BucketUse is one bucket's usage in bytes.
type BucketUse struct {
	Bucket string
	Used   int64
}

// Allocate returns each bucket's hard quota in bytes for a person with
// limit (bytes; 0 or less: no limit, every quota 0, meaning none). A
// quota is never below 1 byte (RustFS treats 0 as no quota).
func Allocate(limit int64, buckets []BucketUse) map[string]int64 {
	out := make(map[string]int64, len(buckets))
	if limit <= 0 {
		for _, b := range buckets {
			out[b.Bucket] = 0
		}
		return out
	}
	var total int64
	for _, b := range buckets {
		if b.Used > 0 {
			total += b.Used
		}
	}
	for _, b := range buckets {
		used := max(b.Used, 0)
		q := limit - (total - used)
		if q < used {
			q = used // over the limit: frozen
		}
		out[b.Bucket] = max(q, 1)
	}
	return out
}

// QuotaTolerance is how far a bucket's quota may drift from the computed
// one before hardyd sets it again: every quota change briefly makes
// RustFS answer SlowDown, so tiny changes aren't worth it. At most 16 MiB
// and 0.5% of the limit.
func QuotaTolerance(limit int64) int64 {
	return min(limit/200, 16<<20)
}

// NeedsUpdate reports whether a bucket whose quota is cur (0: none) and
// which uses used should be set to want.
func NeedsUpdate(cur, want, used, limit int64) bool {
	if cur == want {
		return false
	}
	if want == 0 || cur == 0 {
		return true
	}
	if want <= used || cur <= used {
		// Freezing or thawing: exact.
		return true
	}
	d := cur - want
	if d < 0 {
		d = -d
	}
	return d > QuotaTolerance(limit)
}

// Near reports whether usage is at least pct percent of limit (limit > 0).
func Near(used, limit int64, pct int) bool {
	return limit > 0 && used*100 >= limit*int64(pct)
}
