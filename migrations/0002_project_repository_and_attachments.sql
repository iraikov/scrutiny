-- 0002 project repository and attachments
--
-- Brings a baseline database up to the schema the code uses:
--
-- * projects gains the repository location, repository type, encrypted
--   repository credentials and per-project encryption key columns used
--   by project-management and credentials.
--
-- * attachments is rebuilt with NOT NULL comment_id, filename and data,
--   data stored as TEXT (base64), a created_at timestamp and ON DELETE
--   CASCADE on its comment.  SQLite cannot add these constraints in
--   place, so the table is copied.  A row that lacks a comment, a file
--   name or data makes the copy fail, and the whole migration rolls back.

ALTER TABLE projects ADD COLUMN repository_uri TEXT;
ALTER TABLE projects ADD COLUMN repository_type TEXT;
ALTER TABLE projects ADD COLUMN repository_credentials TEXT;
ALTER TABLE projects ADD COLUMN encryption_key TEXT;

CREATE TABLE attachments_new (
        id TEXT PRIMARY KEY,
        comment_id TEXT NOT NULL,
        filename TEXT NOT NULL,
        content_type TEXT,
        data TEXT NOT NULL,
        created_at INTEGER DEFAULT (strftime('%s', 'now')),
        FOREIGN KEY(comment_id) REFERENCES comments(id) ON DELETE CASCADE
      );

INSERT INTO attachments_new (id, comment_id, filename, content_type, data, created_at)
  SELECT id, comment_id, filename, content_type, data, strftime('%s', 'now')
  FROM attachments;

DROP TABLE attachments;

ALTER TABLE attachments_new RENAME TO attachments;

CREATE INDEX idx_attachments_comment_id ON attachments(comment_id);
