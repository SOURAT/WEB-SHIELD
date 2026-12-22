// modules/storage.js
// Multi-database storage adapters for Web-Shield:
//   * MySQLStorage    (SHIELD_STORAGE=mysql)    — MySQL 8+ / MariaDB 10+ via mysql2/promise
//   * PostgresStorage (SHIELD_STORAGE=postgres) — PostgreSQL 14+ via optional `pg` driver
//   * SQLiteStorage   (SHIELD_STORAGE=sqlite)   — Embedded SQLite 3 via optional `better-sqlite3`
//   * MemoryStorage   (SHIELD_STORAGE=memory)   — Zero-config in-memory mode for demos & tests

import path from 'node:path';

export class MemoryStorage {
  constructor() {
    this.mode = 'memory';
    this.bans = new Map();
    this.events = [];
    this.nextEventId = 1;
  }

  async loadActiveBans() {
    const now = Date.now();
    const active = [];
    for (const [ip, ban] of this.bans.entries()) {
      if (ban.expiresAt > now) {
        active.push({ ip, ...ban });
      }
    }
    return active;
  }

  async loadRecentStrikes(retentionMs = 7 * 24 * 60 * 60_000) {
    const cutoff = Date.now() - retentionMs;
    const recent = [];
    for (const [ip, ban] of this.bans.entries()) {
      if (ban.blockedAt >= cutoff) {
        recent.push({ ip, strikes: ban.strikes, blockedAt: ban.blockedAt });
      } else if (ban.expiresAt <= Date.now()) {
        this.bans.delete(ip);
      }
    }
    return recent;
  }

  async upsertBan({ ip, reason, strikes, blockedAt, expiresAt }) {
    this.bans.set(ip, {
      reason,
      strikes,
      blockedAt: blockedAt ?? Date.now(),
      expiresAt,
    });
  }

  async deleteBan(ip) {
    return this.bans.delete(ip);
  }

  async logEvent({ ip, path, eventType, details = null }) {
    this.events.unshift({
      id: this.nextEventId++,
      ip,
      path: String(path || '/').slice(0, 255),
      eventType: String(eventType).slice(0, 50),
      details: details ? String(details).slice(0, 255) : null,
      createdAt: new Date().toISOString(),
    });
    if (this.events.length > 500) this.events.length = 500;
  }

  async listEvents(limit = 100) {
    return this.events.slice(0, Math.min(500, Math.max(1, Number(limit) || 100)));
  }

  async purgeOld({ bansOlderThanMs = 7 * 24 * 60 * 60_000 } = {}) {
    const cutoff = Date.now() - bansOlderThanMs;
    let bans = 0;
    for (const [ip, ban] of this.bans.entries()) {
      if (ban.expiresAt < cutoff) {
        this.bans.delete(ip);
        bans += 1;
      }
    }
    return { events: 0, bans };
  }

  async close() {}
}

export class MySQLStorage {
  constructor(pool) {
    this.mode = 'mysql';
    this.pool = pool;
  }

  async loadActiveBans() {
    const [rows] = await this.pool.execute(
      `SELECT ip, reason, strikes,
              UNIX_TIMESTAMP(blocked_at) * 1000 AS blockedAt,
              UNIX_TIMESTAMP(expires_at) * 1000 AS expiresAt
       FROM blocked_ips
       WHERE expires_at > NOW()`
    );
    return rows.map((row) => ({
      ip: row.ip,
      reason: row.reason,
      strikes: Number(row.strikes),
      blockedAt: Number(row.blockedAt),
      expiresAt: Number(row.expiresAt),
    }));
  }

  async loadRecentStrikes(retentionMs = 7 * 24 * 60 * 60_000) {
    const cutoffSec = Math.floor((Date.now() - retentionMs) / 1000);
    const [rows] = await this.pool.execute(
      `SELECT ip, strikes,
              UNIX_TIMESTAMP(blocked_at) * 1000 AS blockedAt
       FROM blocked_ips
       WHERE blocked_at >= FROM_UNIXTIME(?)`,
      [cutoffSec]
    );
    return rows.map((row) => ({
      ip: row.ip,
      strikes: Number(row.strikes),
      blockedAt: Number(row.blockedAt),
    }));
  }

  async upsertBan({ ip, reason, strikes, expiresAt }) {
    await this.pool.execute(
      `INSERT INTO blocked_ips (ip, reason, strikes, blocked_at, expires_at)
       VALUES (?, ?, ?, NOW(), FROM_UNIXTIME(? / 1000))
       ON DUPLICATE KEY UPDATE
         reason = VALUES(reason),
         strikes = VALUES(strikes),
         blocked_at = NOW(),
         expires_at = VALUES(expires_at)`,
      [ip, String(reason).slice(0, 100), strikes, expiresAt]
    );
  }

  async deleteBan(ip) {
    const [result] = await this.pool.execute(
      'DELETE FROM blocked_ips WHERE ip = ?',
      [ip]
    );
    return result.affectedRows > 0;
  }

  async logEvent({ ip, path, eventType, details = null }) {
    await this.pool.execute(
      `INSERT INTO security_events (ip, path, event_type, details)
       VALUES (?, ?, ?, ?)`,
      [
        ip,
        String(path || '/').slice(0, 255),
        String(eventType).slice(0, 50),
        details ? String(details).slice(0, 255) : null,
      ]
    );
  }

  async listEvents(limit = 100) {
    const safeLimit = Math.min(500, Math.max(1, parseInt(limit, 10) || 100));
    const [rows] = await this.pool.query(
      `SELECT id, ip, path, event_type AS eventType, details, created_at AS createdAt
       FROM security_events
       ORDER BY id DESC
       LIMIT ?`,
      [safeLimit]
    );
    return rows.map((r) => ({
      ...r,
      createdAt: r.createdAt instanceof Date ? r.createdAt.toISOString() : String(r.createdAt),
    }));
  }

  // Retention: keeps security_events and expired blocked_ips from growing forever.
  // Deletes in bounded batches so it never holds long locks on a busy table.
  async purgeOld({ eventsOlderThanMs = 14 * 24 * 60 * 60_000, bansOlderThanMs = 7 * 24 * 60 * 60_000 } = {}) {
    const eventCutoff = Math.floor((Date.now() - eventsOlderThanMs) / 1000);
    const banCutoff = Math.floor((Date.now() - bansOlderThanMs) / 1000);
    const BATCH = 5000;
    const run = async (sql, cutoff) => {
      let total = 0;
      for (let i = 0; i < 20; i++) {
        const [result] = await this.pool.execute(sql, [cutoff]);
        total += result.affectedRows;
        if (result.affectedRows < BATCH) break;
      }
      return total;
    };
    const events = await run(
      `DELETE FROM security_events WHERE created_at < FROM_UNIXTIME(?) LIMIT ${BATCH}`,
      eventCutoff
    );
    const bans = await run(
      `DELETE FROM blocked_ips WHERE expires_at < FROM_UNIXTIME(?) LIMIT ${BATCH}`,
      banCutoff
    );
    return { events, bans };
  }

  async close() {
    await this.pool.end();
  }
}

export class PostgresStorage {
  constructor(pool) {
    this.mode = 'postgres';
    this.pool = pool;
  }

  async ensureSchema() {
    // One query string runs as one transaction, so the lock serialises replicas booting together
    // (concurrent CREATE TABLE IF NOT EXISTS can still fail in PostgreSQL).
    await this.pool.query(`
      SELECT pg_advisory_xact_lock(hashtext('web-shield:schema'));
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
    `);
  }

  async loadActiveBans() {
    const { rows } = await this.pool.query(
      `SELECT ip, reason, strikes,
              EXTRACT(EPOCH FROM blocked_at) * 1000 AS "blockedAt",
              EXTRACT(EPOCH FROM expires_at) * 1000 AS "expiresAt"
       FROM blocked_ips
       WHERE expires_at > NOW()`
    );
    return rows.map((row) => ({
      ip: row.ip,
      reason: row.reason,
      strikes: Number(row.strikes),
      blockedAt: Math.round(Number(row.blockedAt)),
      expiresAt: Math.round(Number(row.expiresAt)),
    }));
  }

  async loadRecentStrikes(retentionMs = 7 * 24 * 60 * 60_000) {
    const cutoffSec = Math.floor((Date.now() - retentionMs) / 1000);
    const { rows } = await this.pool.query(
      `SELECT ip, strikes,
              EXTRACT(EPOCH FROM blocked_at) * 1000 AS "blockedAt"
       FROM blocked_ips
       WHERE blocked_at >= TO_TIMESTAMP($1)`,
      [cutoffSec]
    );
    return rows.map((row) => ({
      ip: row.ip,
      strikes: Number(row.strikes),
      blockedAt: Math.round(Number(row.blockedAt)),
    }));
  }

  async upsertBan({ ip, reason, strikes, expiresAt }) {
    await this.pool.query(
      `INSERT INTO blocked_ips (ip, reason, strikes, blocked_at, expires_at)
       VALUES ($1, $2, $3, NOW(), TO_TIMESTAMP($4::double precision / 1000.0))
       ON CONFLICT (ip) DO UPDATE SET
         reason = EXCLUDED.reason,
         strikes = EXCLUDED.strikes,
         blocked_at = NOW(),
         expires_at = EXCLUDED.expires_at`,
      [ip, String(reason).slice(0, 100), strikes, expiresAt]
    );
  }

  async deleteBan(ip) {
    const res = await this.pool.query('DELETE FROM blocked_ips WHERE ip = $1', [ip]);
    return res.rowCount > 0;
  }

  async logEvent({ ip, path, eventType, details = null }) {
    await this.pool.query(
      `INSERT INTO security_events (ip, path, event_type, details)
       VALUES ($1, $2, $3, $4)`,
      [
        ip,
        String(path || '/').slice(0, 255),
        String(eventType).slice(0, 50),
        details ? String(details).slice(0, 255) : null,
      ]
    );
  }

  async listEvents(limit = 100) {
    const safeLimit = Math.min(500, Math.max(1, parseInt(limit, 10) || 100));
    const { rows } = await this.pool.query(
      `SELECT id, ip, path, event_type AS "eventType", details, created_at AS "createdAt"
       FROM security_events
       ORDER BY id DESC
       LIMIT $1`,
      [safeLimit]
    );
    return rows.map((r) => ({
      ...r,
      id: Number(r.id),
      createdAt: r.createdAt instanceof Date ? r.createdAt.toISOString() : String(r.createdAt),
    }));
  }

  async purgeOld({ eventsOlderThanMs = 14 * 24 * 60 * 60_000, bansOlderThanMs = 7 * 24 * 60 * 60_000 } = {}) {
    const eventCutoff = Math.floor((Date.now() - eventsOlderThanMs) / 1000);
    const banCutoff = Math.floor((Date.now() - bansOlderThanMs) / 1000);
    const ev = await this.pool.query(
      'DELETE FROM security_events WHERE created_at < TO_TIMESTAMP($1)',
      [eventCutoff]
    );
    const bn = await this.pool.query(
      'DELETE FROM blocked_ips WHERE expires_at < TO_TIMESTAMP($1)',
      [banCutoff]
    );
    return { events: ev.rowCount || 0, bans: bn.rowCount || 0 };
  }

  async close() {
    await this.pool.end();
  }
}

export class SQLiteStorage {
  constructor(db) {
    this.mode = 'sqlite';
    this.db = db;
    this.db.pragma('journal_mode = WAL');
    this.db.exec(`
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
    `);
  }

  async loadActiveBans() {
    const now = Date.now();
    const rows = this.db
      .prepare('SELECT ip, reason, strikes, blocked_at AS blockedAt, expires_at AS expiresAt FROM blocked_ips WHERE expires_at > ?')
      .all(now);
    return rows.map((row) => ({
      ip: row.ip,
      reason: row.reason,
      strikes: Number(row.strikes),
      blockedAt: Number(row.blockedAt),
      expiresAt: Number(row.expiresAt),
    }));
  }

  async loadRecentStrikes(retentionMs = 7 * 24 * 60 * 60_000) {
    const cutoff = Date.now() - retentionMs;
    const rows = this.db
      .prepare('SELECT ip, strikes, blocked_at AS blockedAt FROM blocked_ips WHERE blocked_at >= ?')
      .all(cutoff);
    return rows.map((row) => ({
      ip: row.ip,
      strikes: Number(row.strikes),
      blockedAt: Number(row.blockedAt),
    }));
  }

  async upsertBan({ ip, reason, strikes, blockedAt, expiresAt }) {
    this.db
      .prepare(
        `INSERT INTO blocked_ips (ip, reason, strikes, blocked_at, expires_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(ip) DO UPDATE SET
           reason = excluded.reason,
           strikes = excluded.strikes,
           blocked_at = excluded.blocked_at,
           expires_at = excluded.expires_at`
      )
      .run(ip, String(reason).slice(0, 100), strikes, blockedAt ?? Date.now(), expiresAt);
  }

  async deleteBan(ip) {
    const info = this.db.prepare('DELETE FROM blocked_ips WHERE ip = ?').run(ip);
    return info.changes > 0;
  }

  async logEvent({ ip, path, eventType, details = null }) {
    this.db
      .prepare('INSERT INTO security_events (ip, path, event_type, details, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(
        ip,
        String(path || '/').slice(0, 255),
        String(eventType).slice(0, 50),
        details ? String(details).slice(0, 255) : null,
        Date.now()
      );
  }

  async listEvents(limit = 100) {
    const safeLimit = Math.min(500, Math.max(1, parseInt(limit, 10) || 100));
    const rows = this.db
      .prepare('SELECT id, ip, path, event_type AS eventType, details, created_at AS createdAt FROM security_events ORDER BY id DESC LIMIT ?')
      .all(safeLimit);
    return rows.map((r) => ({
      ...r,
      createdAt: new Date(Number(r.createdAt)).toISOString(),
    }));
  }

  async purgeOld({ eventsOlderThanMs = 14 * 24 * 60 * 60_000, bansOlderThanMs = 7 * 24 * 60 * 60_000 } = {}) {
    const eventCutoff = Date.now() - eventsOlderThanMs;
    const banCutoff = Date.now() - bansOlderThanMs;
    const ev = this.db.prepare('DELETE FROM security_events WHERE created_at < ?').run(eventCutoff);
    const bn = this.db.prepare('DELETE FROM blocked_ips WHERE expires_at < ?').run(banCutoff);
    return { events: ev.changes || 0, bans: bn.changes || 0 };
  }

  async close() {
    this.db.close();
  }
}

export function resolveStorageMode(env = process.env) {
  if (env.SHIELD_STORAGE) return String(env.SHIELD_STORAGE).toLowerCase();
  if (env.SHIELD_DB_PATH) return 'sqlite';
  if (env.SHIELD_DB_HOST) return 'mysql';
  return 'memory';
}

export async function createStorage(env = process.env) {
  const mode = resolveStorageMode(env);
  if (mode === 'memory') {
    return new MemoryStorage();
  }

  if (mode === 'sqlite') {
    const dbPath = env.SHIELD_DB_PATH ? path.resolve(env.SHIELD_DB_PATH) : path.resolve('web-shield.sqlite');
    try {
      const mod = await import('better-sqlite3');
      return new SQLiteStorage(new mod.default(dbPath));
    } catch {
      // Fallback to zero-native-compile WASM SQLite 3 (sql.js)
      let initSqlJs;
      try {
        const mod = await import('sql.js');
        initSqlJs = mod.default;
      } catch {
        throw new Error('SHIELD_STORAGE=sqlite requires optional dependency "better-sqlite3" or "sql.js"');
      }
      const fs = await import('node:fs');
      const SQL = await initSqlJs();
      const existing = fs.existsSync(dbPath) ? fs.readFileSync(dbPath) : null;
      const db = existing ? new SQL.Database(existing) : new SQL.Database();
      const persist = () => {
        fs.mkdirSync(path.dirname(dbPath), { recursive: true });
        fs.writeFileSync(dbPath, Buffer.from(db.export()));
      };
      // Thin better-sqlite3-compatible shim over sql.js
      const shim = {
        pragma() {},
        exec(sql) { db.run(sql); persist(); },
        prepare(sql) {
          return {
            all(...params) {
              const stmt = db.prepare(sql);
              stmt.bind(params);
              const rows = [];
              while (stmt.step()) rows.push(stmt.getAsObject());
              stmt.free();
              return rows;
            },
            run(...params) {
              db.run(sql, params);
              const changes = db.getRowsModified();
              persist();
              return { changes };
            },
          };
        },
        close() {
          persist();
          db.close();
        },
      };
      return new SQLiteStorage(shim);
    }
  }

  if (mode === 'postgres' || mode === 'postgresql') {
    let Pool;
    try {
      const mod = await import('pg');
      Pool = mod.default?.Pool || mod.Pool;
    } catch {
      throw new Error('SHIELD_STORAGE=postgres requires optional dependency "pg" (npm install pg)');
    }
    const sslMode = String(env.SHIELD_DB_SSL || '').toLowerCase();
    const pool = new Pool({
      ...(env.SHIELD_DB_URL
        ? { connectionString: env.SHIELD_DB_URL }
        : {
            host: env.SHIELD_DB_HOST || '127.0.0.1',
            port: Number(env.SHIELD_DB_PORT || 5432),
            user: env.SHIELD_DB_USER || 'postgres',
            password: env.SHIELD_DB_PASSWORD || '',
            database: env.SHIELD_DB_NAME || 'web_shield',
          }),
      max: 5,
      ...(sslMode === 'true' ? { ssl: { rejectUnauthorized: true } } : {}),
      ...(sslMode === 'self-signed' ? { ssl: { rejectUnauthorized: false } } : {}),
    });
    await pool.query('SELECT 1');
    const store = new PostgresStorage(pool);
    if (String(env.SHIELD_DB_AUTO_INIT || 'true').toLowerCase() !== 'false') {
      await store.ensureSchema();
    }
    return store;
  }

  const mysql = await import('mysql2/promise');
  const sslMode = String(env.SHIELD_DB_SSL || '').toLowerCase();
  const pool = mysql.default.createPool({
    host: env.SHIELD_DB_HOST || '127.0.0.1',
    port: Number(env.SHIELD_DB_PORT || 3306),
    user: env.SHIELD_DB_USER || 'root',
    password: env.SHIELD_DB_PASSWORD || '',
    database: env.SHIELD_DB_NAME || 'web_shield',
    waitForConnections: true,
    connectionLimit: 5,
    multipleStatements: false,
    ...(sslMode === 'true' ? { ssl: { rejectUnauthorized: true } } : {}),
    ...(sslMode === 'self-signed' ? { ssl: { rejectUnauthorized: false } } : {}),
    ...(String(env.SHIELD_DB_ALLOW_PUBLIC_KEY_RETRIEVAL || '').toLowerCase() === 'true'
      ? { allowPublicKeyRetrieval: true }
      : {}),
  });

  // Verify connectivity on boot
  await pool.execute('SELECT 1');
  return new MySQLStorage(pool);
}