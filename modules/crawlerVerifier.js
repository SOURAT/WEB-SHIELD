// modules/crawlerVerifier.js
// Verified-crawler exemption from the Proof-of-Work gate.
//
// A User-Agent string proves nothing (anyone can send "Googlebot"). The check the search engines
// themselves document is forward-confirmed reverse DNS:
//   1. reverse-resolve the client IP to a hostname,
//   2. the hostname must end in one of the engine's official domains (dot-anchored),
//   3. forward-resolve that hostname and confirm it maps back to the SAME IP.
// Only then is the request exempt from the PoW gate. It is still subject to the IP blocklist,
// rate limiter and WAF. DNS lookups only happen when the UA claims to be a known crawler AND the
// request has no clearance cookie, and results (positive and negative) are cached.
//
// IMPORTANT: this relies on the client IP being correct, so `trustProxy` must match your topology.

import dns from 'node:dns/promises';
import net from 'node:net';

export const DEFAULT_CRAWLERS = {
  googlebot: {
    ua: /googlebot|google-inspectiontool|googleother|storebot-google|adsbot-google|apis-google|mediapartners-google|feedfetcher-google/i,
    hostSuffixes: ['.googlebot.com', '.google.com', '.googleusercontent.com'],
  },
  bingbot: {
    ua: /bingbot|adidxbot|msnbot|bingpreview/i,
    hostSuffixes: ['.search.msn.com'],
  },
  applebot: {
    ua: /applebot/i,
    hostSuffixes: ['.applebot.apple.com'],
  },
  yandex: {
    ua: /yandex/i,
    hostSuffixes: ['.yandex.ru', '.yandex.net', '.yandex.com'],
  },
  baidu: {
    ua: /baiduspider/i,
    hostSuffixes: ['.baidu.com', '.baidu.jp'],
  },
};

function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('dns timeout')), ms);
    if (timer.unref) timer.unref();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

function sameAddress(a, b) {
  const fa = net.isIP(a);
  const fb = net.isIP(b);
  if (!fa || !fb || fa !== fb) return false;
  const list = new net.BlockList();
  list.addAddress(a, fa === 4 ? 'ipv4' : 'ipv6');
  return list.check(b, fb === 4 ? 'ipv4' : 'ipv6');
}

export class CrawlerVerifier {
  constructor({
    enabled = true,
    allow = null, // null = all built-in crawlers; or an array of names
    bots = null, // optional extra/override definitions: { name: { ua: 'regex source', hostSuffixes: [...] } }
    cacheTtlMs = 24 * 3_600_000,
    negativeTtlMs = 10 * 60_000,
    lookupTimeoutMs = 2000,
    maxPending = 25,
    maxEntries = 10_000,
    resolver = dns,
  } = {}) {
    this.enabled = enabled !== false;
    this.cacheTtlMs = Math.max(1000, Number(cacheTtlMs) || 24 * 3_600_000);
    this.negativeTtlMs = Math.max(1000, Number(negativeTtlMs) || 10 * 60_000);
    this.lookupTimeoutMs = Math.max(200, Number(lookupTimeoutMs) || 2000);
    this.maxPending = Math.max(1, Number(maxPending) || 25);
    this.maxEntries = Math.max(100, Number(maxEntries) || 10_000);
    this.resolver = resolver;
    this.cache = new Map(); // "ip|bot" -> { ok, expiresAt }
    this.pending = new Map(); // "ip|bot" -> Promise<boolean>
    this.stats = { verified: 0, rejected: 0, lookups: 0, skippedBusy: 0 };

    const merged = { ...DEFAULT_CRAWLERS };
    for (const [name, def] of Object.entries(bots ?? {})) {
      if (!def || !Array.isArray(def.hostSuffixes) || !def.ua) continue;
      merged[name] = {
        ua: def.ua instanceof RegExp ? def.ua : new RegExp(String(def.ua), 'i'),
        hostSuffixes: def.hostSuffixes.map((s) => String(s).toLowerCase()),
      };
    }
    const allowed = Array.isArray(allow) && allow.length ? new Set(allow.map(String)) : null;
    this.bots = Object.entries(merged)
      .filter(([name]) => !allowed || allowed.has(name))
      .map(([name, def]) => ({
        name,
        ua: def.ua,
        // dot-anchored: ".googlebot.com" matches "crawl-1.googlebot.com" but not "evilgooglebot.com"
        hostSuffixes: def.hostSuffixes.map((s) => (s.startsWith('.') ? s : `.${s}`).toLowerCase()),
      }));
  }

  matchBot(userAgent) {
    const ua = String(userAgent ?? '').slice(0, 512);
    if (!ua) return null;
    return this.bots.find((b) => b.ua.test(ua)) ?? null;
  }

  // Returns the crawler name when `ip` is a verified crawler claiming to be one, otherwise null.
  async verify(ip, userAgent) {
    if (!this.enabled || !net.isIP(ip)) return null;
    const bot = this.matchBot(userAgent);
    if (!bot) return null; // no DNS work unless the UA claims to be a known crawler

    const key = `${ip}|${bot.name}`;
    const now = Date.now();
    const cached = this.cache.get(key);
    if (cached && cached.expiresAt > now) return cached.ok ? bot.name : null;

    let inflight = this.pending.get(key);
    if (!inflight) {
      if (this.pending.size >= this.maxPending) {
        this.stats.skippedBusy += 1; // fail closed: spoofed-UA floods cannot exhaust the resolver
        return null;
      }
      inflight = this._lookup(ip, bot)
        .catch(() => false)
        .then((ok) => {
          this._remember(key, ok);
          if (ok) this.stats.verified += 1;
          else this.stats.rejected += 1;
          return ok;
        })
        .finally(() => this.pending.delete(key));
      this.pending.set(key, inflight);
    }
    return (await inflight) ? bot.name : null;
  }

  _remember(key, ok) {
    if (this.cache.size >= this.maxEntries) {
      const now = Date.now();
      for (const [k, v] of this.cache.entries()) {
        if (v.expiresAt <= now) this.cache.delete(k);
      }
      if (this.cache.size >= this.maxEntries) this.cache.clear();
    }
    this.cache.set(key, { ok, expiresAt: Date.now() + (ok ? this.cacheTtlMs : this.negativeTtlMs) });
  }

  async _lookup(ip, bot) {
    this.stats.lookups += 1;
    const hostnames = await withTimeout(this.resolver.reverse(ip), this.lookupTimeoutMs);
    const family = net.isIP(ip);
    const candidates = (hostnames ?? [])
      .map((h) => String(h).toLowerCase().replace(/\.$/, ''))
      .filter((h) => bot.hostSuffixes.some((suffix) => h.endsWith(suffix)))
      .slice(0, 3);

    for (const host of candidates) {
      let addrs = [];
      try {
        addrs = await withTimeout(
          family === 4 ? this.resolver.resolve4(host) : this.resolver.resolve6(host),
          this.lookupTimeoutMs
        );
      } catch {
        continue;
      }
      if ((addrs ?? []).some((a) => sameAddress(a, ip))) return true;
    }
    return false;
  }
}
