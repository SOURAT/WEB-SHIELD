-- schema.postgres.sql
-- PostgreSQL 14+ schema for Web-Shield persistent IP bans and security audit events.

CREATE TABLE IF NOT EXISTS blocked_ips (
  ip          VARCHAR(45) PRIMARY KEY,
  reason      VARCHAR(100) NOT NULL,
  strikes     INTEGER NOT NULL DEFAULT 1,
  blocked_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_blocked_ips_expires_at ON blocked_ips (expires_at);

CREATE TABLE IF NOT EXISTS security_events (
  id          BIGSERIAL PRIMARY KEY,
  ip          VARCHAR(45) NOT NULL,
  path        VARCHAR(255) NOT NULL,
  event_type  VARCHAR(50) NOT NULL,
  details     VARCHAR(255),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_security_events_created_at ON security_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_ip ON security_events (ip);
