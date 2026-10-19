-- 0004 attachment storage
--
-- Attachments become files of an issue, attached either to the issue
-- itself or to one of its comments, and are stored as raw bytes:
--
-- * issue_id names the issue; comment_id is now optional and, when set,
--   names a comment of that issue.  Existing rows take the issue of their
--   comment.  A row whose comment no longer exists has no issue, so the
--   copy fails and the whole migration rolls back rather than dropping it.
--
-- * data changes from base64 TEXT to a BLOB of the decoded bytes, and
--   size and sha256 record its length and SHA-256 digest.
--
-- * uploader_id names the user who added the file.  For existing rows it
--   is the user whose name matches the comment's author, if any.
--
-- * created_at becomes NOT NULL.
--
-- comments(issue_id) gets an index, since attachments and comments are
-- now listed per issue.  comments.attachments is no longer read or
-- written by the code; it is left in place for now and can be dropped by
-- a later migration.
--
-- scrutiny_unbase64 and scrutiny_sha256 are defined by the migration
-- runner (schema-migrations.scm).

CREATE TABLE attachments_new (
  id           TEXT PRIMARY KEY,
  issue_id     TEXT NOT NULL,
  comment_id   TEXT,
  filename     TEXT NOT NULL,
  content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
  size         INTEGER NOT NULL,
  sha256       TEXT NOT NULL,
  uploader_id  TEXT,
  created_at   INTEGER NOT NULL,
  data         BLOB NOT NULL,
  CONSTRAINT attachments_size_check CHECK (size >= 0),
  FOREIGN KEY(issue_id) REFERENCES issues(id),
  FOREIGN KEY(comment_id) REFERENCES comments(id),
  FOREIGN KEY(uploader_id) REFERENCES users(id)
);

INSERT INTO attachments_new
  (id, issue_id, comment_id, filename, content_type, size, sha256,
   uploader_id, created_at, data)
  SELECT a.id,
         c.issue_id,
         a.comment_id,
         a.filename,
         coalesce(a.content_type, 'application/octet-stream'),
         length(scrutiny_unbase64(a.data)),
         scrutiny_sha256(scrutiny_unbase64(a.data)),
         (SELECT u.id FROM users u WHERE u.username = c.author),
         coalesce(a.created_at, strftime('%s', 'now')),
         scrutiny_unbase64(a.data)
  FROM attachments a
  LEFT JOIN comments c ON c.id = a.comment_id;

DROP TABLE attachments;

ALTER TABLE attachments_new RENAME TO attachments;

CREATE INDEX idx_attachments_issue_id ON attachments(issue_id);

CREATE INDEX idx_attachments_comment_id ON attachments(comment_id);

CREATE INDEX idx_comments_issue_id ON comments(issue_id);
