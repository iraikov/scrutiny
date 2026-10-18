-- 0003 reset attempts
--
-- Password reset requests are limited per client address.  The limit is
-- checked against this table, which earlier versions queried but never
-- created.  Each row is one request from one address; rows older than the
-- limit window are deleted as new requests arrive.

CREATE TABLE reset_attempts (
  ip_address   TEXT NOT NULL,
  attempt_time INTEGER NOT NULL
);

CREATE INDEX idx_reset_attempts_ip_time ON reset_attempts (ip_address, attempt_time);
