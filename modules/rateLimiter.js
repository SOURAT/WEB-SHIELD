// modules/rateLimiter.js
// Sliding-window rate limiter with default and strict route tiers,
// plus optional distributed counter store (Redis / shared memory) for multi-replica accuracy.
//
// Strict tier has two modes:
//   * legacy / per-IP   -> check(ip, pathname): used for requests that carry no account identifier.
//   * per-account       -> checkAccount(key) + checkIpCeiling(ip): used when the request names an
//     account (email/username/...). The account is limited tightly; the IP only gets a generous
//     throttle-only ceiling, so one person's failed logins cannot lock out everyone behind a
//     shared IP (college, office, mobile carrier NAT).

import { routeMatches } from './routeMatch.js';

const DEFAULT_MAX_BUCKETS = 200_000;

export class RateLimiter {
  constructor(rateLimitsConfig, { maxBuckets = DEFAULT_MAX_BUCKETS, distributedStore = null } = {}) {
    this.maxBuckets = Math.max(1000, Number(maxBuckets) || DEFAULT_MAX_BUCKETS);
    this.distributedStore = distributedStore || null;
    this.buckets = new Map(); // "tier:ip" | "acct:key" | "ceil:ip" -> number[]
    this.pruneTimer = setInterval(() => this.prune(), 5 * 60_000);
    if (this.pruneTimer.unref) this.pruneTimer.unref();
    this.configure(rateLimitsConfig);
  }

  configure(rateLimitsConfig) {
    this.config = rateLimitsConfig;
    const defaultNoAccount = rateLimitsConfig?.strict?.noAccount === 'ceiling' ? 'ceiling' : 'ip';
    this.strictRules = (rateLimitsConfig?.strict?.paths ?? [])
      .map((entry) => (typeof entry === 'string' ? { path: entry } : entry))
      .filter((entry) => entry && entry.path)
      .map((entry) => ({
        path: String(entry.path),
        noAccount:
          entry.noAccount === 'ceiling'
            ? 'ceiling'
            : entry.noAccount === 'ip'
              ? 'ip'
              : defaultNoAccount,
      }));
  }

  strictRuleFor(pathname) {
    return this.strictRules.find((rule) => routeMatches(pathname, rule.path)) ?? null;
  }

  tierFor(pathname) {
    return this.strictRuleFor(pathname) ? 'strict' : 'default';
  }

  _hit(key, windowMs) {
    const now = Date.now();
    const cutoff = now - windowMs;
    const existing = this.buckets.get(key) ?? [];
    const hits = existing.filter((t) => t > cutoff);
    hits.push(now);
    if (!this.buckets.has(key) && this.buckets.size >= this.maxBuckets) this._makeRoom();
    this.buckets.set(key, hits);
    return { hits, now };
  }

  // Bounded memory: attacker-chosen account names / many IPs must not grow the map forever.
  _makeRoom() {
    this.prune();
    if (this.buckets.size < this.maxBuckets) return;
    const drop = Math.ceil(this.maxBuckets / 10);
    let i = 0;
    for (const key of this.buckets.keys()) {
      this.buckets.delete(key);
      if (++i >= drop) break;
    }
  }

  _verdict(hits, now, tier, maxRequests, windowMs, banMultiplier = 2) {
    const allowed = hits.length <= maxRequests;
    const shouldBan = hits.length > maxRequests * banMultiplier;
    return {
      allowed,
      shouldBan,
      tier,
      limit: maxRequests,
      remaining: Math.max(0, maxRequests - hits.length),
      resetMs: hits.length > 0 ? Math.max(0, hits[0] + windowMs - now) : windowMs,
    };
  }

  _verdictFromCount(count, resetMs, tier, maxRequests, banMultiplier = 2) {
    return {
      allowed: count <= maxRequests,
      shouldBan: count > maxRequests * banMultiplier,
      tier,
      limit: maxRequests,
      remaining: Math.max(0, maxRequests - count),
      resetMs,
    };
  }

  check(ip, pathname) {
    const tier = this.tierFor(pathname);
    const { windowMs, maxRequests } = this.config[tier];
    const { hits, now } = this._hit(`${tier}:${ip}`, windowMs);
    return this._verdict(hits, now, tier, maxRequests, windowMs);
  }

  async checkAsync(ip, pathname) {
    if (!this.distributedStore) return this.check(ip, pathname);
    const tier = this.tierFor(pathname);
    const { windowMs, maxRequests } = this.config[tier];
    try {
      const { count, resetMs } = await this.distributedStore.hit(`${tier}:${ip}`, windowMs);
      return this._verdictFromCount(count, resetMs, tier, maxRequests);
    } catch {
      return this.check(ip, pathname);
    }
  }

  // Per-account strict limit. Never asks for an IP ban (shouldBan is always false).
  checkAccount(accountKey) {
    const { windowMs, maxRequests } = this.config.strict;
    const { hits, now } = this._hit(`acct:${accountKey}`, windowMs);
    const v = this._verdict(hits, now, 'strict-account', maxRequests, windowMs);
    v.shouldBan = false;
    return v;
  }

  async checkAccountAsync(accountKey) {
    if (!this.distributedStore) return this.checkAccount(accountKey);
    const { windowMs, maxRequests } = this.config.strict;
    try {
      const { count, resetMs } = await this.distributedStore.hit(`acct:${accountKey}`, windowMs);
      const v = this._verdictFromCount(count, resetMs, 'strict-account', maxRequests);
      v.shouldBan = false;
      return v;
    } catch {
      return this.checkAccount(accountKey);
    }
  }

  // Generous per-IP ceiling for strict paths when per-account limiting is active.
  // Throttle-only unless strict.ipBan === true.
  checkIpCeiling(ip) {
    const strict = this.config.strict;
    const { windowMs, maxRequests } = strict;
    const ceiling = Math.max(maxRequests, Number(strict.ipMaxRequests) || Math.max(maxRequests * 10, 100));
    const { hits, now } = this._hit(`ceil:${ip}`, windowMs);
    const v = this._verdict(hits, now, 'strict-ip', ceiling, windowMs);
    if (strict.ipBan !== true) v.shouldBan = false;
    return v;
  }

  async checkIpCeilingAsync(ip) {
    if (!this.distributedStore) return this.checkIpCeiling(ip);
    const strict = this.config.strict;
    const { windowMs, maxRequests } = strict;
    const ceiling = Math.max(maxRequests, Number(strict.ipMaxRequests) || Math.max(maxRequests * 10, 100));
    try {
      const { count, resetMs } = await this.distributedStore.hit(`ceil:${ip}`, windowMs);
      const v = this._verdictFromCount(count, resetMs, 'strict-ip', ceiling);
      if (strict.ipBan !== true) v.shouldBan = false;
      return v;
    } catch {
      return this.checkIpCeiling(ip);
    }
  }

  prune() {
    const maxWindow = Math.max(
      this.config.default?.windowMs ?? 60_000,
      this.config.strict?.windowMs ?? 900_000
    );
    const cutoff = Date.now() - maxWindow;
    for (const [key, hits] of this.buckets.entries()) {
      if (hits.length === 0 || hits[hits.length - 1] < cutoff) {
        this.buckets.delete(key);
      }
    }
  }

  stop() {
    clearInterval(this.pruneTimer);
  }
}
