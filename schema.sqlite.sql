-- schema.sqlite.sql
-- SQLite 3 schema for Web-Shield (auto-applied on startup when SHIELD_STORAGE=sqlite).

CREATE TABLE IF NOT EXISTS blocked_ips (
  ip          TEXT PRIMARY KEY,
  reason      TEXT NOT NULL,
  strikes     INTEGER NOT NULL DEFAULT 1,
  blocked_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_blocked_ips_expires_at ON blocked_ips (expires_at);

CREATE TABLE IF NOT EXISTS security_events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ip          TEXT NOT NULL,
  path        TEXT NOT NULL,
  event_type  TEXT NOT NULL,
  details     TEXT,
  created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_events_created_at ON security_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_ip ON security_events (ip);
