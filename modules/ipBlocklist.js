// modules/ipBlocklist.js
// O(1) RAM blocklist with write-behind persistence to MySQL (or MemoryStorage)
// and persistent strike escalation across ban expirations (15m -> 1h -> 24h).

const ESCALATION_MS = [
  15 * 60_000,       // Strike 1: 15 minutes
  60 * 60_000,       // Strike 2: 1 hour
  24 * 60 * 60_000,  // Strike 3+: 24 hours
];

const DEFAULT_STRIKE_RETENTION_MS = 7 * 24 * 60 * 60_000; // 7 days
const DEFAULT_MAX_STRIKE_HISTORY = 100_000;

// High-volume, low-value events are written at most once per IP per window so an
// attacker cannot turn every rejected request into a MySQL INSERT.
const EVENT_THROTTLE_MS = {
  bot_blocked: 60_000,
  bot_verify_failed: 30_000,
  rate_limited: 30_000,
  form_spam_blocked: 30_000,
  turnstile_failed: 30_000,
  admin_ip_denied: 60_000,
  account_rate_limited: 30_000,
};
const MAX_THROTTLE_KEYS = 20_000;

export class IPBlocklist {
  constructor(
    storage,
    {
      strikeRetentionMs = DEFAULT_STRIKE_RETENTION_MS,
      maxStrikeHistory = DEFAULT_MAX_STRIKE_HISTORY,
    } = {}
  ) {
    this.storage = storage;
    this.strikeRetentionMs = Math.max(60_000, Number(strikeRetentionMs) || DEFAULT_STRIKE_RETENTION_MS);
    this.maxStrikeHistory = Math.max(100, Number(maxStrikeHistory) || DEFAULT_MAX_STRIKE_HISTORY);
    this.map = new Map(); // ip -> { reason, strikes, blockedAt, expiresAt }
    this.strikeHistory = new Map(); // ip -> { strikes, lastBannedAt }
    this.eventThrottle = new Map(); // "ip|type" -> last logged timestamp
    this.pendingWrites = new Map(); // ip -> { entry, seq } — protects in-flight/failed DB writes from load() wipes
    this._writeSeq = 0;
  }

  _shouldLogEvent(ip, eventType, now = Date.now()) {
    const windowMs = EVENT_THROTTLE_MS[eventType];
    if (!windowMs) return true;
    const key = `${ip}|${eventType}`;
    const last = this.eventThrottle.get(key);
    if (last !== undefined && now - last < windowMs) return false;
    if (this.eventThrottle.size >= MAX_THROTTLE_KEYS) {
      const maxWindow = Math.max(...Object.values(EVENT_THROTTLE_MS));
      for (const [k, t] of this.eventThrottle.entries()) {
        if (now - t >= maxWindow) this.eventThrottle.delete(k);
      }
      if (this.eventThrottle.size >= MAX_THROTTLE_KEYS) this.eventThrottle.clear();
    }
    this.eventThrottle.set(key, now);
    return true;
  }

  _rememberStrike(ip, strikes, timestamp) {
    const prev = this.strikeHistory.get(ip);
    const mergedStrikes = Math.max(prev?.strikes ?? 0, Number(strikes) || 1);
    const mergedTs = Math.max(prev?.lastBannedAt ?? 0, Number(timestamp) || Date.now());
    if (prev) {
      this.strikeHistory.delete(ip);
    } else if (this.strikeHistory.size >= this.maxStrikeHistory) {
      this._pruneStrikeHistory(Date.now(), true);
    }
    this.strikeHistory.set(ip, { strikes: mergedStrikes, lastBannedAt: mergedTs });
  }

  _getRecentStrikes(ip, now = Date.now()) {
    const active = this.map.get(ip);
    if (active) return active.strikes;

    const hist = this.strikeHistory.get(ip);
    if (!hist) return 0;
    if (now - hist.lastBannedAt > this.strikeRetentionMs) {
      this.strikeHistory.delete(ip);
      return 0;
    }
    return hist.strikes;
  }

  _pruneStrikeHistory(now = Date.now(), force = false) {
    for (const [ip, hist] of this.strikeHistory.entries()) {
      if (now - hist.lastBannedAt > this.strikeRetentionMs && !this.map.has(ip)) {
        this.strikeHistory.delete(ip);
      }
    }
    if (force && this.strikeHistory.size >= this.maxStrikeHistory) {
      const drop = Math.ceil(this.maxStrikeHistory / 10);
      let removed = 0;
      for (const ip of this.strikeHistory.keys()) {
        if (this.map.has(ip)) continue;
        this.strikeHistory.delete(ip);
        if (++removed >= drop) break;
      }
    }
  }

  async load() {
    const now = Date.now();
    // Preserve strike history for any currently tracked bans before refreshing RAM map
    for (const [ip, entry] of this.map.entries()) {
      this._rememberStrike(ip, entry.strikes, entry.blockedAt);
    }

    const active = await this.storage.loadActiveBans();
    const nextMap = new Map();
    for (const row of active) {
      const entry = {
        reason: row.reason,
        strikes: row.strikes,
        blockedAt: row.blockedAt,
        expiresAt: row.expiresAt,
      };
      nextMap.set(row.ip, entry);
      this._rememberStrike(row.ip, entry.strikes, entry.blockedAt);
    }

    // Reconcile any local bans whose async DB upsert is still in flight or transiently failed,
    // so a periodic sync never wipes an active ban from RAM.
    const postLoadNow = Date.now();
    for (const [ip, pending] of this.pendingWrites.entries()) {
      if (pending.entry.expiresAt <= postLoadNow) {
        this.pendingWrites.delete(ip);
        continue;
      }
      const existing = nextMap.get(ip);
      if (!existing || pending.entry.blockedAt >= existing.blockedAt) {
        nextMap.set(ip, pending.entry);
        this._rememberStrike(ip, pending.entry.strikes, pending.entry.blockedAt);
      }
    }

    this.map = nextMap;

    if (typeof this.storage.loadRecentStrikes === 'function') {
      const recent = await this.storage.loadRecentStrikes(this.strikeRetentionMs);
      for (const row of recent) {
        this._rememberStrike(row.ip, row.strikes, row.blockedAt);
      }
    }

    this._pruneStrikeHistory(now);
    return this.map.size;
  }

  isBlocked(ip) {
    const entry = this.map.get(ip);
    if (!entry) return false;
    if (Date.now() > entry.expiresAt) {
      // Preserve strike count before evicting the expired active ban
      this._rememberStrike(ip, entry.strikes, entry.blockedAt);
      this.map.delete(ip);
      this.pendingWrites.delete(ip);
      return false;
    }
    return true;
  }

  getBan(ip) {
    if (!this.isBlocked(ip)) return null;
    return { ip, ...this.map.get(ip) };
  }

  block(ip, reason = 'rate_limit', customDurationMs = null) {
    const now = Date.now();
    const prevStrikes = this._getRecentStrikes(ip, now);
    const strikes = prevStrikes + 1;
    const durationMs = customDurationMs
      ? Math.max(1000, Number(customDurationMs))
      : ESCALATION_MS[Math.min(strikes - 1, ESCALATION_MS.length - 1)];

    const entry = {
      reason: String(reason || 'manual').slice(0, 100),
      strikes,
      blockedAt: now,
      expiresAt: now + durationMs,
    };

    // 1. Apply immediately in RAM and update strike history
    this.map.set(ip, entry);
    this._rememberStrike(ip, strikes, now);

    // 2. Track pending write so periodic load() cannot overwrite it before DB commit
    const seq = ++this._writeSeq;
    this.pendingWrites.set(ip, { entry, seq });

    // 3. Persist asynchronously without blocking the HTTP request path
    this.storage
      .upsertBan({ ip, ...entry })
      .then(() => {
        if (this.pendingWrites.get(ip)?.seq === seq) {
          this.pendingWrites.delete(ip);
        }
      })
      .catch((err) => {
        console.error('[web-shield] Failed to persist IP ban:', err.message);
      });

    return { ip, ...entry };
  }

  async unblock(ip) {
    const existedInRam = this.map.delete(ip);
    this.strikeHistory.delete(ip);
    this.pendingWrites.delete(ip);
    const existedInDb = await this.storage.deleteBan(ip);
    return existedInRam || existedInDb;
  }

  list() {
    const now = Date.now();
    const results = [];
    for (const [ip, entry] of this.map.entries()) {
      if (now > entry.expiresAt) {
        this._rememberStrike(ip, entry.strikes, entry.blockedAt);
        this.map.delete(ip);
        this.pendingWrites.delete(ip);
        continue;
      }
      results.push({
        ip,
        reason: entry.reason,
        strikes: entry.strikes,
        blockedAt: new Date(entry.blockedAt).toISOString(),
        expiresAt: new Date(entry.expiresAt).toISOString(),
        remainingMs: Math.max(0, entry.expiresAt - now),
      });
    }
    return results.sort((a, b) => b.remainingMs - a.remainingMs);
  }

  logEvent(ip, path, eventType, details = null) {
    if (!this._shouldLogEvent(ip, eventType)) return;
    this.storage.logEvent({ ip, path, eventType, details }).catch((err) => {
      console.error('[web-shield] Failed to log security event:', err.message);
    });
  }

  async getEvents(limit = 100) {
    return this.storage.listEvents(limit);
  }
}
