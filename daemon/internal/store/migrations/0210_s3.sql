-- Phase 11: S3 storage with RustFS (docs/s3.md, decisions 580-589).
-- RustFS keeps objects, IAM users, policies and access keys in its
-- dataset; hardyd keeps who owns and may use each bucket, each account's
-- storage limit and the names of access keys (never their secrets). Settings
-- rows: s3.settings (JSON) and s3.root (RustFS's root account, sealed with
-- purpose s3).

-- One row per account that has used S3 storage: its own IAM user
-- (hl-u<id>) and that user's secret, sealed (hardyd browses and presigns
-- as the person with it). limit_bytes: -1 the default limit, 0 none.
CREATE TABLE s3_users (
    user_id     INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret      TEXT NOT NULL,
    limit_bytes INTEGER NOT NULL DEFAULT -1,
    created_at  TEXT NOT NULL
);

-- Buckets HardlineOS manages. owner_id NULL: the owner was removed (the
-- bucket is kept for an administrator to give to someone or delete).
CREATE TABLE s3_buckets (
    name       TEXT PRIMARY KEY,
    owner_id   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX s3_buckets_owner ON s3_buckets (owner_id);

-- Who else may use a bucket: principal is "user:<name>" or
-- "group:<netbios>\<group>" (lower-cased for domain names).
CREATE TABLE s3_shares (
    bucket     TEXT NOT NULL REFERENCES s3_buckets(name) ON DELETE CASCADE,
    principal  TEXT NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('user', 'group')),
    name       TEXT NOT NULL,
    access     TEXT NOT NULL CHECK (access IN ('read', 'write')),
    created_at TEXT NOT NULL,
    PRIMARY KEY (bucket, principal)
);

-- Access keys (RustFS service accounts under the person's IAM user).
CREATE TABLE s3_keys (
    access_key TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX s3_keys_user ON s3_keys (user_id);
