-- S3 storage: security review of #63 (H1, M2).

-- Domain accounts whose S3 access is suspended: the directory said the
-- account was deleted, turned off or replaced. Access keys work without a
-- desktop session, so this is kept across restarts and cleared only when
-- the directory answers that the account is usable again (a directory that
-- can't be reached keeps it).
CREATE TABLE s3_suspended (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    reason  TEXT NOT NULL,
    since   TEXT NOT NULL
);

-- Shares name people by their name: when an account goes, so do the
-- shares made to it, so a new account given the same name later gets
-- nothing the previous one was given (local and domain deletes alike).
CREATE TRIGGER s3_shares_user_deleted AFTER DELETE ON users
BEGIN
    DELETE FROM s3_shares
     WHERE kind = 'user' AND lower(principal) = 'user:' || lower(OLD.username);
END;
