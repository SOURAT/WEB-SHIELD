// modules/storage.js
// Storage adapter supporting MySQL InnoDB (mysql2/promise) in production
// and an in-memory adapter for zero-config local demos and automated tests.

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

export function resolveStorageMode(env = process.env) {
  return String(env.SHIELD_STORAGE || (env.SHIELD_DB_HOST ? 'mysql' : 'memory')).toLowerCase();
}

export async function createStorage(env = process.env) {
  const mode = resolveStorageMode(env);
  if (mode === 'memory') {
    return new MemoryStorage();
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