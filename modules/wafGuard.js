// modules/wafGuard.js
// Lightweight secondary WAF detector for obvious SQLi, path traversal, and scanner probes.
// NOTE: Real SQL injection defense MUST always use prepared statements (pool.execute)
// inside your backend. This layer catches and auto-bans noisy automated scanners.

const PROBE_PATTERNS = [
  { name: 'sqli_union_select', regex: /\bunion\s+(?:all\s+)?select\b/i },
  { name: 'sqli_tautology', regex: /(?:'|")\s*(?:or|and)\s+(?:'?\d+'?\s*=\s*'?\d+'?|true)\s*(?:--|#|\/\*)/i },
  { name: 'sqli_timing', regex: /\b(?:sleep|benchmark)\s*\(\s*\d+/i },
  { name: 'sqli_schema_enum', regex: /\binformation_schema\b|\bload_file\s*\(|\binto\s+(?:out|dump)file\b/i },
  { name: 'path_traversal', regex: /(?:^|[\\/])\.\.(?:[\\/]|$)|\/etc\/passwd\b/i },
  { name: 'scanner_probe', regex: /^\/(?:\.env|\.git\/|wp-login\.php|wp-admin|phpmyadmin|xmlrpc\.php)/i },
];

export class WAFGuard {
  constructor({ enabled = true, strikesBeforeBan = 3 } = {}) {
    this.enabled = Boolean(enabled);
    this.strikesBeforeBan = Math.max(1, Number(strikesBeforeBan) || 3);
    this.strikes = new Map(); // ip -> { count, lastSeen }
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

  inspect(ip, pathname, rawQuery = '', bodyText = '', extraPaths = []) {
    if (!this.enabled) return { blocked: false };

    const pathCandidates = [pathname, ...extraPaths]
      .filter(Boolean)
      .flatMap((p) => [p, this.safeDecode(p)]);

    const queryCandidates = rawQuery
      ? [rawQuery, this.safeDecode(rawQuery, true)]
      : [];

    const bodyCandidates = bodyText
      ? [bodyText, this.safeDecode(bodyText, true)]
      : [];

    for (const rule of PROBE_PATTERNS) {
      if (rule.name === 'scanner_probe') {
        if (pathCandidates.some((p) => rule.regex.test(p))) {
          return this.recordStrike(ip, rule.name);
        }
        continue;
      }

      if (
        pathCandidates.some((p) => rule.regex.test(p)) ||
        queryCandidates.some((q) => rule.regex.test(q)) ||
        bodyCandidates.some((b) => rule.regex.test(b))
      ) {
        return this.recordStrike(ip, rule.name);
      }
    }

    return { blocked: false };
  }

  recordStrike(ip, ruleName) {
    const now = Date.now();
    const prev = this.strikes.get(ip);
    const count = prev && now - prev.lastSeen < 3_600_000 ? prev.count + 1 : 1;
    this.strikes.set(ip, { count, lastSeen: now });

    return {
      blocked: true,
      rule: ruleName,
      strikes: count,
      shouldBan: count >= this.strikesBeforeBan,
    };
  }
}
