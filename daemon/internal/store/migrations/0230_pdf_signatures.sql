-- Saved signatures for the PDF editor (decision 597, docs/pdf-tools.md).
-- Each row is one person's own signature image (a PNG the server decoded
-- and encoded again), only ever read by that person: every query is by
-- (id, user_id). Removing the account removes them.
CREATE TABLE pdf_signatures (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('drawn', 'typed', 'image')),
    png        BLOB NOT NULL,
    width      INTEGER NOT NULL,
    height     INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX pdf_signatures_user ON pdf_signatures(user_id);
