-- Passkeys across the cluster (decision 560, review of #56): a pending
-- removal is one credential id for one directory anchor, as the copies
-- are held back, so an old record of the same id for another account
-- can't swallow a later removal.
CREATE TABLE passkey_sync_removed_new (
    credential_id   BLOB NOT NULL,
    anchor          TEXT NOT NULL,
    passkey_created TEXT NOT NULL DEFAULT '',
    keep_one        INTEGER NOT NULL DEFAULT 0,
    done            INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    PRIMARY KEY (credential_id, anchor)
);
INSERT INTO passkey_sync_removed_new (credential_id, anchor, passkey_created, keep_one, done, created_at)
    SELECT credential_id, anchor, passkey_created, keep_one, done, created_at FROM passkey_sync_removed;
DROP TABLE passkey_sync_removed;
ALTER TABLE passkey_sync_removed_new RENAME TO passkey_sync_removed;
