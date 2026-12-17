// modules/adminGuard.js
// Brute-force protection for the operator endpoints (/_shield/api/* and /_shield/purge).
// Those routes sit before the normal rate limiter, so they need their own lockout:
// after `maxFailures` wrong keys inside `windowMs`, the IP is locked out of the admin
// surface for `lockoutMs` (even a correct key is refused). It deliberately does NOT
// add the IP to the site-wide blocklist, so a mistyped key can never take your site down.

export class AdminGuard {
  constructor({ maxFailures = 5, windowMs = 15 * 60_000, lockoutMs = 15 * 60_000, maxTracked = 10_000 } = {}) {
    this.maxFailures = Math.max(1, Number(maxFailures) || 5);
    this.windowMs = Math.max(1000, Number(windowMs) || 15 * 60_000);
    this.lockoutMs = Math.max(1000, Number(lockoutMs) || 15 * 60_000);
    this.maxTracked = Math.max(100, Number(maxTracked) || 10_000);
    this.state = new Map(); // ip -> { failures, firstAt, lockedUntil }
    this.pruneTimer = setInterval(() => this.prune(), 60_000);
    if (this.pruneTimer.unref) this.pruneTimer.unref();
  }

  lockedForMs(ip, now = Date.now()) {
    const entry = this.state.get(ip);
    if (!entry || !entry.lockedUntil) return 0;
    if (now >= entry.lockedUntil) {
      this.state.delete(ip);
      return 0;
    }
    return entry.lockedUntil - now;
  }

  recordFailure(ip, now = Date.now()) {
    let entry = this.state.get(ip);
    if (!entry || now - entry.firstAt > this.windowMs) {
      if (!entry && this.state.size >= this.maxTracked) this.prune(now, true);
      entry = { failures: 0, firstAt: now, lockedUntil: 0 };
    }
    entry.failures += 1;
    if (entry.failures >= this.maxFailures) {
      entry.lockedUntil = now + this.lockoutMs;
    }
    this.state.set(ip, entry);
    return { locked: entry.lockedUntil > now, remainingMs: Math.max(0, entry.lockedUntil - now), failures: entry.failures };
  }

  recordSuccess(ip) {
    this.state.delete(ip);
  }

  prune(now = Date.now(), force = false) {
    for (const [ip, entry] of this.state.entries()) {
      const expired = entry.lockedUntil ? now >= entry.lockedUntil : now - entry.firstAt > this.windowMs;
      if (expired) this.state.delete(ip);
    }
    if (force && this.state.size >= this.maxTracked) {
      // Still full of live entries (distributed guessing): drop the oldest quarter.
      const drop = Math.ceil(this.maxTracked / 4);
      let i = 0;
      for (const ip of this.state.keys()) {
        this.state.delete(ip);
        if (++i >= drop) break;
      }
    }
  }

  stop() {
    clearInterval(this.pruneTimer);
  }
}
