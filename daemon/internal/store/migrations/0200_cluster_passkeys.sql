-- Passkeys shared across the cluster (decisions 550-559,
-- docs/plans/cluster-passkeys.md).

-- synced: this row is this server's copy of a passkey kept in the
-- cluster's replicated state (a domain account's, mapped to this row by
-- its directory anchor). Only the cluster sync writes such rows; changes
-- to them are cluster-state changes. 0: this server's own passkey.
-- handle: the WebAuthn user handle this passkey was made with when it
-- isn't this server's handle for the account (a passkey made on another
-- member, or kept after leaving the cluster). NULL: the account's handle
-- in user_webauthn_handles.
ALTER TABLE user_webauthn ADD COLUMN synced INTEGER NOT NULL DEFAULT 0;
ALTER TABLE user_webauthn ADD COLUMN handle BLOB;

-- Shared passkeys of a directory object this server removed while it
-- couldn't tell the cluster (hardyctl reset-2fa): they don't work here,
-- and hardyd removes them from the cluster as soon as it can.
CREATE TABLE passkey_sync_pending (
    anchor     TEXT PRIMARY KEY,
    created_at TEXT NOT NULL
);
