-- A database as Scrutiny created it before schema versioning (the shape
-- of migrations/0001_baseline.sql), with a few rows in the tables that
-- migration 0002 changes.

CREATE TABLE issues (
        id TEXT PRIMARY KEY,
        timestamp INTEGER,
        fields TEXT
      );

CREATE TABLE comments (
        id TEXT PRIMARY KEY,
        issue_id TEXT,
        parent_id TEXT NULL,
        author TEXT,
        timestamp INTEGER,
        body TEXT,
        attachments TEXT,
        FOREIGN KEY(issue_id) REFERENCES issues(id),
        FOREIGN KEY(parent_id) REFERENCES comments(id)
      );

CREATE TABLE attachments (
        id TEXT PRIMARY KEY,
        comment_id TEXT,
        filename TEXT,
        content_type TEXT,
        data BLOB,
        FOREIGN KEY(comment_id) REFERENCES comments(id)
      );

CREATE TABLE users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE,
      email TEXT UNIQUE,
      password_hash TEXT,
      metadata TEXT
    );

CREATE TABLE roles (
      id TEXT PRIMARY KEY,
      name TEXT UNIQUE,
      description TEXT
    );

CREATE TABLE permissions (
      id TEXT PRIMARY KEY,
      name TEXT UNIQUE,
      description TEXT
    );

CREATE TABLE role_permissions (
      role_id TEXT,
      permission_id TEXT,
      PRIMARY KEY (role_id, permission_id),
      FOREIGN KEY(role_id) REFERENCES roles(id),
      FOREIGN KEY(permission_id) REFERENCES permissions(id)
    );

CREATE TABLE user_roles (
      user_id TEXT,
      role_id TEXT,
      PRIMARY KEY (user_id, role_id),
      FOREIGN KEY(user_id) REFERENCES users(id),
      FOREIGN KEY(role_id) REFERENCES roles(id)
    );

CREATE TABLE sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      created INTEGER NOT NULL,
      expires INTEGER NOT NULL,
      data TEXT,
      FOREIGN KEY(user_id) REFERENCES users(id)
    );

CREATE TABLE password_reset_tokens (
    user_id TEXT NOT NULL,
    token TEXT NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    consumed BOOLEAN DEFAULT 0,
    PRIMARY KEY (token),
    FOREIGN KEY(user_id) REFERENCES users(id)
  );

CREATE TABLE projects (
      id TEXT PRIMARY KEY,
      name TEXT UNIQUE,
      description TEXT,
      owner_id TEXT,
      created_timestamp INTEGER,
      FOREIGN KEY(owner_id) REFERENCES users(id)
    );

CREATE TABLE project_members (
      project_id TEXT,
      user_id TEXT,
      role TEXT,
      PRIMARY KEY (project_id, user_id),
      FOREIGN KEY(project_id) REFERENCES projects(id),
      FOREIGN KEY(user_id) REFERENCES users(id)
    );

CREATE TABLE project_issues (
      project_id TEXT,
      issue_id TEXT,
      added_timestamp INTEGER,
      PRIMARY KEY (project_id, issue_id),
      FOREIGN KEY(project_id) REFERENCES projects(id),
      FOREIGN KEY(issue_id) REFERENCES issues(id) ON DELETE CASCADE
    );

CREATE INDEX idx_project_issues_project 
    ON project_issues (project_id);

CREATE INDEX idx_project_issues_issue 
    ON project_issues (issue_id);

CREATE TABLE credential_salts (
      key_id            TEXT PRIMARY KEY,
      salt              TEXT NOT NULL,
      created_timestamp INTEGER NOT NULL
    );

CREATE TABLE user_keys (
      user_id           TEXT NOT NULL,
      salt              TEXT NOT NULL,
      public_key        TEXT NOT NULL,
      created_timestamp INTEGER NOT NULL,
      PRIMARY KEY (user_id)
    );

CREATE TABLE project_key_access (
      project_id            TEXT NOT NULL,
      user_id               TEXT NOT NULL,
      encrypted_project_key TEXT NOT NULL,
      PRIMARY KEY (project_id, user_id)
    );

CREATE TABLE labels (
      id         TEXT PRIMARY KEY,
      name       TEXT NOT NULL,
      color      TEXT NOT NULL DEFAULT '#808080',
      project_id TEXT NOT NULL DEFAULT '',
      UNIQUE (name, project_id)
    );

CREATE TABLE issue_labels (
      issue_id TEXT NOT NULL,
      label_id TEXT NOT NULL,
      PRIMARY KEY (issue_id, label_id),
      FOREIGN KEY(label_id) REFERENCES labels(id)
    );

CREATE INDEX idx_issue_labels_issue
    ON issue_labels (issue_id);

CREATE INDEX idx_issue_labels_label
    ON issue_labels (label_id);

CREATE TABLE issue_relations (
      id                TEXT PRIMARY KEY,
      source_id         TEXT NOT NULL,
      target_id         TEXT NOT NULL,
      type              TEXT NOT NULL,
      created_timestamp INTEGER NOT NULL
    );

CREATE INDEX idx_issue_relations_source
    ON issue_relations (source_id);

CREATE INDEX idx_issue_relations_target
    ON issue_relations (target_id);

CREATE INDEX idx_attachments_comment_id
      ON attachments(comment_id);

CREATE INDEX idx_issues_timestamp ON issues (timestamp);

INSERT INTO users VALUES ('u1', 'alice', 'alice@example.org', 'x', '{}');
INSERT INTO issues VALUES ('i1', 1700000000, '{"title":"First"}');
INSERT INTO comments VALUES ('c1', 'i1', NULL, 'alice', 1700000001, 'hello', '["a1"]');
INSERT INTO attachments VALUES ('a1', 'c1', 'notes.txt', 'text/plain', 'aGVsbG8=');
INSERT INTO projects VALUES ('p1', 'Alpha', 'first project', 'u1', 1700000002);
