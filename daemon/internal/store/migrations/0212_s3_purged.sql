-- S3 storage: final check of #63, M1.

-- Account rows whose domain account passed to another person (the purge
-- path): their predecessor's IAM user and access keys, if a restored
-- dataset still has them, are never offered for restore to the new owner
-- unless the dataset's record names the new owner's own directory anchor.
CREATE TABLE s3_purged (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    at      TEXT NOT NULL
);
