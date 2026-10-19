-- Rows as they stood at migration 0004, before notifications: comment
-- authors are free-text names, and nobody watches anything.  Loaded into
-- a database migrated to version 4.

INSERT INTO users VALUES ('u1', 'alice', 'alice@example.org', 'x', '{}');
INSERT INTO issues VALUES ('i1', 1700000000, '{"title":"First"}');
INSERT INTO issues VALUES ('i2', 1700000100, '{"title":"Second"}');

-- Two comments by a user on i1, one by a name that matches no user.
INSERT INTO comments VALUES ('c1', 'i1', NULL, 'alice', 1700000001, 'one', '[]');
INSERT INTO comments VALUES ('c2', 'i1', NULL, 'alice', 1700000002, 'two', '[]');
INSERT INTO comments VALUES ('c3', 'i2', NULL, 'a visitor', 1700000101, 'three', '[]');
