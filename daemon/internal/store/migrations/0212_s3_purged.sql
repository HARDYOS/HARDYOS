-- S3 storage: final check of #63, M1, and review of #69.

-- Account rows whose domain account passed to another person (the purge
-- path), with the predecessor's directory anchor: the predecessor's IAM
-- user and access keys, if a restored dataset still has them, are never
-- offered for restore to the row's new owner, and until the row's anchor
-- is recorded anew (the new owner signs in) it has no S3 access at all.
CREATE TABLE s3_purged (
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    from_anchor TEXT NOT NULL,
    at          TEXT NOT NULL,
    PRIMARY KEY (user_id, from_anchor)
);
