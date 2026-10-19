-- Rows as they stood at migration 0003, before attachments moved to
-- BLOB storage: base64 data in TEXT, linked only to a comment.  Loaded
-- into a database migrated to version 3.

INSERT INTO users VALUES ('u1', 'alice', 'alice@example.org', 'x', '{}');
INSERT INTO issues VALUES ('i1', 1700000000, '{"title":"First"}');
INSERT INTO comments VALUES ('c1', 'i1', NULL, 'alice', 1700000001, 'all bytes', '[]');
INSERT INTO comments VALUES ('c2', 'i1', NULL, 'mallory', 1700000002, 'empty file', '[]');

-- Every byte value 0..255, base64 encoded.
INSERT INTO attachments (id, comment_id, filename, content_type, data, created_at)
  VALUES ('a1', 'c1', 'bytes.bin', 'application/octet-stream',
          'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn+AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t/g4eLj5OXm5+jp6uvs7e7v8PHy8/T19vf4+fr7/P3+/w==', 1700000003);

-- An empty file whose author matches no user, with no content type.
INSERT INTO attachments (id, comment_id, filename, content_type, data, created_at)
  VALUES ('a2', 'c2', 'empty.txt', NULL, '', 1700000004);
