// modules/wafGuard.js
// Lightweight secondary WAF detector for SQLi (including comment evasion), XSS, command injection,
// path traversal, Log4Shell, and scanner probes.
// Supports dry-run/audit mode, per-route rule overrides, and high-signal header/cookie inspection.
// NOTE: Real SQL injection / XSS defense MUST always use prepared statements and output encoding
// inside your backend. This layer catches and auto-bans noisy automated scanners.

import { routeMatches } from './routeMatch.js';

const PROBE_PATTERNS = [
  // Catches both `UNION SELECT` and MySQL comment-obfuscated `UNION/**/ALL/**/SELECT`
  { name: 'sqli_union_select', category: 'sqli', regex: /\bunion(?:\s|\/\*[\s\S]*?\*\/)+(?:all(?:\s|\/\*[\s\S]*?\*\/)+)?select\b/i },
  { name: 'sqli_tautology', category: 'sqli', regex: /(?:'|")\s*(?:or|and)\s+(?:'?\d+'?\s*=\s*'?\d+'?|true)\s*(?:--|#|\/\*)/i },
  { name: 'sqli_timing', category: 'sqli', regex: /\b(?:sleep|benchmark)\s*\(\s*\d+/i },
  { name: 'sqli_schema_enum', category: 'sqli', regex: /\binformation_schema\b|\bload_file\s*\(|\binto\s+(?:out|dump)file\b/i },
  { name: 'xss_probe', category: 'xss', regex: /<\s*script\b|javascript\s*:|\bon(?:error|load|mouseover|focus)\s*=/i },
  { name: 'cmd_injection', category: 'cmdi', regex: /(?:;|\||&&)\s*(?:cat|ls|id|whoami|wget|curl|nc|bash|sh)\s+(?:\/etc\/|-[a-z]|http)/i },
  { name: 'log4shell_probe', category: 'log4shell', regex: /\$\{(?:jndi|lower|upper|env):[^}]{1,200}\}/i },
  { name: 'path_traversal', category: 'traversal', regex: /(?:^|[\\/])\.\.(?:[\\/]|$)|\/etc\/passwd\b/i },
  { name: 'scanner_probe', category: 'scanner', regex: /^\/(?:\.env|\.git\/|wp-login\.php|wp-admin|phpmyadmin|xmlrpc\.php)/i },
];

const INSPECTED_HEADER_NAMES = ['user-agent', 'referer', 'x-forwarded-host', 'cookie'];

const DEFAULT_MAX_TRACKED = 50_000;
const DEFAULT_STRIKE_WINDOW_MS = 3_600_000;
const DEFAULT_MAX_INSPECT_BYTES = 131_072; // 128 KB slice cap so large bodies never stall the event loop

export class WAFGuard {
  constructor({
    enabled = true,
    mode = 'block',
    strikesBeforeBan = 3,
    maxTracked = DEFAULT_MAX_TRACKED,
    strikeWindowMs = DEFAULT_STRIKE_WINDOW_MS,
    maxInspectBytes = DEFAULT_MAX_INSPECT_BYTES,
    inspectHeaders = true,
    routeOverrides = [],
  } = {}) {
    this.enabled = Boolean(enabled);
    this.mode = ['block', 'audit', 'off'].includes(String(mode).toLowerCase()) ? String(mode).toLowerCase() : 'block';
    this.strikesBeforeBan = Math.max(1, Number(strikesBeforeBan) || 3);
    this.maxTracked = Math.max(100, Number(maxTracked) || DEFAULT_MAX_TRACKED);
    this.strikeWindowMs = Math.max(1000, Number(strikeWindowMs) || DEFAULT_STRIKE_WINDOW_MS);
    this.maxInspectBytes = Math.max(1024, Number(maxInspectBytes) || DEFAULT_MAX_INSPECT_BYTES);
    this.inspectHeaders = inspectHeaders !== false;
    this.routeOverrides = this._normalizeOverrides(routeOverrides);
    this.strikes = new Map(); // ip -> { count, lastSeen }
    this.pruneTimer = setInterval(() => this.prune(), 5 * 60_000);
    if (this.pruneTimer.unref) this.pruneTimer.unref();
  }

  _normalizeOverrides(list) {
    if (!Array.isArray(list)) return [];
    return list
      .filter((o) => o && typeof o.path === 'string' && o.path.startsWith('/'))
      .map((o) => ({
        path: o.path,
        mode: o.mode && ['block', 'audit', 'off'].includes(String(o.mode).toLowerCase())
          ? String(o.mode).toLowerCase()
          : null,
        disableRules: new Set(
          Array.isArray(o.disableRules) ? o.disableRules.map((r) => String(r).toLowerCase()) : []
        ),
      }));
  }

  configure({ enabled, mode, strikesBeforeBan, maxInspectBytes, inspectHeaders, routeOverrides } = {}) {
    if (enabled !== undefined) this.enabled = Boolean(enabled);
    if (mode !== undefined && ['block', 'audit', 'off'].includes(String(mode).toLowerCase())) {
      this.mode = String(mode).toLowerCase();
    }
    if (strikesBeforeBan !== undefined) this.strikesBeforeBan = Math.max(1, Number(strikesBeforeBan) || 3);
    if (maxInspectBytes !== undefined) this.maxInspectBytes = Math.max(1024, Number(maxInspectBytes) || DEFAULT_MAX_INSPECT_BYTES);
    if (inspectHeaders !== undefined) this.inspectHeaders = Boolean(inspectHeaders);
    if (routeOverrides !== undefined) this.routeOverrides = this._normalizeOverrides(routeOverrides);
  }

  decodeOnceResilient(str) {
    try {
      return decodeURIComponent(str);
    } catch {
      // Decode valid percent-encoded sequences even if a stray malformed '%' is present
      return str.replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
        try {
          return decodeURIComponent(seq);
        } catch {
          return seq.replace(/%[0-9a-fA-F]{2}/g, (hex) => {
            const code = parseInt(hex.slice(1), 16);
            return code < 128 ? String.fromCharCode(code) : hex;
          });
        }
      });
    }
  }

  safeDecode(str, decodePlus = false) {
    if (!str) return '';
    let current = decodePlus ? str.replace(/\+/g, ' ') : str;
    // Decode up to 2 passes to catch double-encoded probes like %252e%252e%252f
    for (let i = 0; i < 2; i++) {
      const next = this.decodeOnceResilient(current);
      if (next === current) break;
      current = next;
    }
    return current;
  }

  _resolveRoutePolicy(pathname) {
    const match = this.routeOverrides.find((o) => routeMatches(pathname, o.path));
    return {
      mode: match?.mode || this.mode,
      disableRules: match?.disableRules || null,
    };
  }

  inspect(ip, pathname, rawQuery = '', bodyText = '', extraPaths = [], opts = null) {
    if (!this.enabled) return { blocked: false };

    const headers = opts && ('headers' in opts || 'routePath' in opts) ? opts.headers : opts;
    const routePath = opts && typeof opts.routePath === 'string' ? opts.routePath : pathname;
    const { mode, disableRules } = this._resolveRoutePolicy(routePath);
    if (mode === 'off') return { blocked: false };

    const pathCandidates = [pathname, ...extraPaths]
      .filter(Boolean)
      .flatMap((p) => [p, this.safeDecode(p)]);

    const queryCandidates = rawQuery
      ? [rawQuery, this.safeDecode(rawQuery, true)]
      : [];

    const slicedBody =
      bodyText && bodyText.length > this.maxInspectBytes
        ? bodyText.slice(0, this.maxInspectBytes)
        : bodyText;

    const bodyCandidates = slicedBody
      ? [slicedBody, this.safeDecode(slicedBody, true)]
      : [];

    const headerCandidates = [];
    if (this.inspectHeaders && headers && typeof headers === 'object') {
      for (const name of INSPECTED_HEADER_NAMES) {
        const rawVal = headers[name];
        if (!rawVal) continue;
        const val = String(Array.isArray(rawVal) ? rawVal.join(' ') : rawVal).slice(0, 4096);
        headerCandidates.push(val, this.safeDecode(val, true));
      }
    }

    const onMatch = (rule) => {
      if (mode === 'audit') {
        return {
          blocked: false,
          audited: true,
          rule: rule.name,
          category: rule.category,
          strikes: 0,
          shouldBan: false,
        };
      }
      return this.recordStrike(ip, rule.name);
    };

    for (const rule of PROBE_PATTERNS) {
      if (disableRules && (disableRules.has(rule.name) || disableRules.has(rule.category))) {
        continue;
      }

      if (rule.name === 'scanner_probe') {
        if (pathCandidates.some((p) => rule.regex.test(p))) {
          return onMatch(rule);
        }
        continue;
      }

      if (
        pathCandidates.some((p) => rule.regex.test(p)) ||
        queryCandidates.some((q) => rule.regex.test(q)) ||
        bodyCandidates.some((b) => rule.regex.test(b)) ||
        headerCandidates.some((h) => rule.regex.test(h))
      ) {
        return onMatch(rule);
      }
    }

    return { blocked: false };
  }

  recordStrike(ip, ruleName, now = Date.now()) {
    const prev = this.strikes.get(ip);
    const count = prev && now - prev.lastSeen < this.strikeWindowMs ? prev.count + 1 : 1;
    if (prev) {
      // Refresh recency so oldest entries in the Map are genuinely the least recently seen
      this.strikes.delete(ip);
    } else if (this.strikes.size >= this.maxTracked) {
      this.prune(now, true);
    }
    this.strikes.set(ip, { count, lastSeen: now });

    return {
      blocked: true,
      rule: ruleName,
      strikes: count,
      shouldBan: count >= this.strikesBeforeBan,
    };
  }

  prune(now = Date.now(), force = false) {
    for (const [ip, entry] of this.strikes.entries()) {
      if (now - entry.lastSeen >= this.strikeWindowMs) {
        this.strikes.delete(ip);
      }
    }
    if (force && this.strikes.size >= this.maxTracked) {
      // Under a distributed scanner flood, evict the oldest quarter to keep RAM bounded
      const drop = Math.ceil(this.maxTracked / 4);
      let i = 0;
      for (const ip of this.strikes.keys()) {
        this.strikes.delete(ip);
        if (++i >= drop) break;
      }
    }
  }

  stop() {
    clearInterval(this.pruneTimer);
  }
}
