-- 0005 notifications
--
-- Records who changed what, and who should hear about it:
--
-- * issues.created_by and comments.author_id name the users who created
--   an issue or wrote a comment.  Older issues have no creator.  Older
--   comments get an author_id when their free-text author matches a user
--   name.
--
-- * issue_watchers lists the users who hear about changes to an issue.
--   watching = 0 records an explicit unwatch, which later automatic
--   watches respect.  reason says how the watch began: creator,
--   commenter, uploader or manual.  Users who wrote older comments become
--   watchers of those issues.
--
-- * project_watchers lists the users who hear about issues created in or
--   added to a project.
--
-- * events holds one row per change to an issue, with the issue's title
--   at that moment, so that it stays readable after the issue is gone.
--
-- * notifications holds one row per event per user who should see it;
--   read_at is set once the user has read it.
--
-- * feed_tokens holds each user's secret token for Atom feed URLs.

ALTER TABLE issues ADD COLUMN created_by TEXT;

ALTER TABLE comments ADD COLUMN author_id TEXT;

UPDATE comments
   SET author_id = (SELECT u.id FROM users u WHERE u.username = comments.author)
 WHERE author_id IS NULL;

CREATE TABLE issue_watchers (
  issue_id   TEXT NOT NULL,
  user_id    TEXT NOT NULL,
  watching   INTEGER NOT NULL,
  reason     TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (issue_id, user_id),
  CONSTRAINT issue_watchers_reason_check
    CHECK (reason IN ('creator', 'commenter', 'uploader', 'manual'))
);

CREATE INDEX idx_issue_watchers_user ON issue_watchers(user_id);

INSERT OR IGNORE INTO issue_watchers (issue_id, user_id, watching, reason, created_at)
  SELECT issue_id, author_id, 1, 'commenter', min(timestamp)
    FROM comments
   WHERE author_id IS NOT NULL
   GROUP BY issue_id, author_id;

CREATE TABLE project_watchers (
  project_id TEXT NOT NULL,
  user_id    TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (project_id, user_id)
);

CREATE INDEX idx_project_watchers_user ON project_watchers(user_id);

CREATE TABLE events (
  id          TEXT PRIMARY KEY,
  type        TEXT NOT NULL,
  issue_id    TEXT NOT NULL,
  project_id  TEXT,
  actor_id    TEXT,
  issue_title TEXT NOT NULL,
  summary     TEXT NOT NULL,
  data        TEXT NOT NULL DEFAULT '{}',
  created_at  INTEGER NOT NULL
);

CREATE INDEX idx_events_issue ON events(issue_id, created_at);

CREATE TABLE notifications (
  id         TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL,
  event_id   TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  read_at    INTEGER,
  UNIQUE (user_id, event_id)
);

CREATE INDEX idx_notifications_user ON notifications(user_id, read_at);

CREATE TABLE feed_tokens (
  user_id    TEXT PRIMARY KEY,
  token      TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL
);
