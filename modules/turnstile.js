// modules/turnstile.js
// Cloudflare Turnstile verification for selected routes (signup, login, contact, ...).
//
// Designed for the common "React on one host, API behind Web-Shield on another" setup, where the
// HTML-based Proof-of-Work page cannot run. The React form renders the Turnstile widget and sends
// the resulting token either in the `X-Turnstile-Token` header or in the JSON/form field
// `cf-turnstile-response` (alias `turnstileToken`). Web-Shield verifies it with Cloudflare's
// siteverify endpoint BEFORE the request reaches your API.
//
// Safety properties:
//   * token shape is checked locally first (no outbound call for empty/oversized tokens)
//   * outbound verifications are capped (maxPending); beyond that requests fail closed
//   * timeouts / Cloudflare outages fail closed unless `failOpen: true`
//   * optional hostname and per-route action pinning
//   * Cloudflare rejects reused tokens, so a captured token cannot be replayed

const DEFAULT_VERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const MAX_TOKEN_LEN = 2048;

// Case-insensitive: many backends (Express by default) route /Auth/Login and /auth/login to the same handler.
function routeMatches(rawPathname, rawPrefix) {
  const pathname = rawPathname.toLowerCase();
  const prefix = rawPrefix.toLowerCase();
  if (prefix.endsWith('/')) return pathname.startsWith(prefix) || pathname === prefix.slice(0, -1);
  return pathname === prefix || pathname.startsWith(`${prefix}/`);
}

export class TurnstileGuard {
  constructor({
    secret,
    routes = [],
    tokenHeader = 'x-turnstile-token',
    tokenFields = ['cf-turnstile-response', 'turnstileToken'],
    verifyUrl = DEFAULT_VERIFY_URL,
    timeoutMs = 5000,
    failOpen = false,
    maxPending = 50,
    expectedHostnames = [],
    fetchImpl = globalThis.fetch,
  } = {}) {
    this.secret = String(secret || '');
    this.tokenHeader = String(tokenHeader).toLowerCase();
    this.tokenFields = tokenFields.map(String);
    this.verifyUrl = verifyUrl;
    this.timeoutMs = Math.max(500, Number(timeoutMs) || 5000);
    this.failOpen = failOpen === true;
    this.maxPending = Math.max(1, Number(maxPending) || 50);
    this.expectedHostnames = (expectedHostnames ?? []).map((h) => String(h).toLowerCase());
    this.fetchImpl = fetchImpl;
    this.pending = 0;
    this.stats = { passed: 0, failed: 0, unavailable: 0, busy: 0 };

    this.routes = (routes ?? [])
      .map((r) => (typeof r === 'string' ? { path: r } : r))
      .filter((r) => r && r.path)
      .map((r) => ({
        path: String(r.path),
        methods: (Array.isArray(r.methods) && r.methods.length ? r.methods : ['POST']).map((m) => String(m).toUpperCase()),
        action: r.action ? String(r.action) : null,
      }));
  }

  get enabled() {
    return this.routes.length > 0 && this.secret.length > 0;
  }

  // Returns the matching route rule, or null when this request does not need a token.
  ruleFor(method, pathname) {
    const m = String(method || 'GET').toUpperCase();
    return this.routes.find((r) => r.methods.includes(m) && routeMatches(pathname, r.path)) ?? null;
  }

  extractToken(req, payload) {
    const fromHeader = req.headers?.[this.tokenHeader];
    if (typeof fromHeader === 'string' && fromHeader) return fromHeader;
    if (payload && typeof payload === 'object') {
      for (const f of this.tokenFields) {
        if (typeof payload[f] === 'string' && payload[f]) return payload[f];
      }
    }
    return null;
  }

  // -> { ok: boolean, reason: string }
  async verify(token, ip, rule = null) {
    if (typeof token !== 'string' || token.length === 0 || token.length > MAX_TOKEN_LEN) {
      this.stats.failed += 1;
      return { ok: false, reason: 'invalid_token' };
    }
    if (this.pending >= this.maxPending) {
      this.stats.busy += 1;
      return { ok: this.failOpen, reason: 'busy' };
    }

    this.pending += 1;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs); // always cleared in finally
    try {
      const body = new URLSearchParams({ secret: this.secret, response: token });
      if (ip) body.set('remoteip', ip);
      const res = await this.fetchImpl(this.verifyUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body,
        signal: controller.signal,
      });
      if (!res.ok) throw new Error(`siteverify HTTP ${res.status}`);
      const data = await res.json();

      if (!data?.success) {
        this.stats.failed += 1;
        const code = Array.isArray(data?.['error-codes']) && data['error-codes'][0] ? String(data['error-codes'][0]) : 'rejected';
        return { ok: false, reason: code.slice(0, 60) };
      }
      if (this.expectedHostnames.length && !this.expectedHostnames.includes(String(data.hostname ?? '').toLowerCase())) {
        this.stats.failed += 1;
        return { ok: false, reason: 'hostname_mismatch' };
      }
      if (rule?.action && data.action !== rule.action) {
        this.stats.failed += 1;
        return { ok: false, reason: 'action_mismatch' };
      }
      this.stats.passed += 1;
      return { ok: true, reason: 'passed' };
    } catch {
      this.stats.unavailable += 1;
      return { ok: this.failOpen, reason: 'unavailable' };
    } finally {
      clearTimeout(timer);
      this.pending -= 1;
    }
  }
}
