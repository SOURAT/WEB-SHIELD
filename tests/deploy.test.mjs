// tests/deploy.test.mjs
// Tests for the API-behind-Cloudflare deployment features:
//   Turnstile verification, CORS on shield-generated errors, trustProxyHeader (CF-Connecting-IP),
//   container env overrides.

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import { createShieldServer, resolveClientIp, applyEnvOverrides } from '../server.js';
import { MemoryStorage } from '../modules/storage.js';
import { TurnstileGuard } from '../modules/turnstile.js';

const SECRET_ENV = { SHIELD_SECRET: 'deploy-test-secret-0123456789abcdef', SHIELD_ADMIN_KEY: 'deploy-admin-key-0123456789', TURNSTILE_SECRET: 'ts-secret-test' };

// Fake Cloudflare siteverify. Accepts tokens "good*" once each (like the real service).
function fakeSiteverify(overrides = {}) {
  const used = new Set();
  const calls = [];
  const impl = async (url, init) => {
    const params = new URLSearchParams(String(init.body));
    calls.push({ url, secret: params.get('secret'), response: params.get('response'), remoteip: params.get('remoteip') });
    if (overrides.throw) throw new Error('network down');
    if (overrides.hang) await new Promise((_, rej) => init.signal.addEventListener('abort', () => rej(new Error('aborted'))));
    const token = params.get('response');
    let payload;
    if (!token.startsWith('good')) payload = { success: false, 'error-codes': ['invalid-input-response'] };
    else if (used.has(token)) payload = { success: false, 'error-codes': ['timeout-or-duplicate'] };
    else {
      used.add(token);
      payload = { success: true, hostname: overrides.hostname ?? 'example.com', action: overrides.action ?? 'login' };
    }
    return { ok: overrides.httpStatus ? false : true, status: overrides.httpStatus ?? 200, json: async () => payload };
  };
  return { impl, calls };
}

async function startStack({ config = {}, turnstileFetch, env = {}, upstreamHandler } = {}) {
  const hits = [];
  const upstream = http.createServer(upstreamHandler ? (req, res) => { hits.push(`${req.method} ${req.url}`); upstreamHandler(req, res); } : (req, res) => {
    hits.push(`${req.method} ${req.url}`);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const shield = await createShieldServer({
    storage: new MemoryStorage(),
    turnstileFetch,
    env: { ...SECRET_ENV, ...env },
    config: {
      listenPort: 0,
      upstream: { host: '127.0.0.1', port: upstream.address().port },
      trustProxy: true,
      maxBodyBytes: 65536,
      maxCacheEntries: 10,
      rateLimits: {
        default: { windowMs: 60_000, maxRequests: 10_000 },
        strict: { windowMs: 60_000, maxRequests: 10_000, paths: [] },
      },
      cacheRoutes: [],
      botProtection: { enabled: false },
      waf: { enabled: true, strikesBeforeBan: 3 },
      turnstile: { enabled: true, routes: [{ path: '/api/auth/login', action: 'login' }, '/api/contact'] },
      ...config,
    },
  });
  await new Promise((r) => shield.server.listen(0, '127.0.0.1', r));
  return {
    base: `http://127.0.0.1:${shield.server.address().port}`,
    shield,
    hits,
    async stop() {
      await shield.close();
      upstream.closeAllConnections?.();
      await new Promise((r) => upstream.close(r));
    },
  };
}

const post = (base, path, body, headers = {}) =>
  fetch(`${base}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.10', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });

// ---------------------------------------------------------------- Turnstile

test('turnstile: protected routes need a valid token (header, JSON field or form field); others are untouched', async () => {
  const fake = fakeSiteverify();
  const stack = await startStack({ turnstileFetch: fake.impl });
  try {
    const none = await post(stack.base, '/api/auth/login', { email: 'a@b.com' });
    assert.equal(none.status, 403);
    assert.equal((await none.json()).code, 'turnstile_required');
    assert.equal(stack.hits.length, 0, 'upstream never sees the unverified request');
    assert.equal(fake.calls.length, 0, 'no outbound call when there is no token');

    assert.equal((await post(stack.base, '/api/auth/login', { email: 'a@b.com' }, { 'x-turnstile-token': 'good-1' })).status, 200);
    assert.equal((await post(stack.base, '/api/auth/login', { email: 'a@b.com', 'cf-turnstile-response': 'good-2' })).status, 200);
    assert.equal(
      (await post(stack.base, '/api/contact', 'cf-turnstile-response=good-3&msg=hi', { 'content-type': 'application/x-www-form-urlencoded' })).status,
      200
    );
    assert.deepEqual(
      { secret: fake.calls[0].secret, response: fake.calls[0].response, remoteip: fake.calls[0].remoteip },
      { secret: 'ts-secret-test', response: 'good-1', remoteip: '203.0.113.10' },
      'secret and client IP are sent to siteverify'
    );

    const bad = await post(stack.base, '/api/contact', { x: 1 }, { 'x-turnstile-token': 'nope' });
    assert.equal(bad.status, 403);
    assert.equal((await bad.json()).code, 'turnstile_failed');

    const reuse = await post(stack.base, '/api/auth/login', { email: 'a@b.com' }, { 'x-turnstile-token': 'good-1' });
    assert.equal(reuse.status, 403, 'a token cannot be replayed');

    // Not listed / wrong method / preflight: no token required.
    assert.equal((await fetch(`${stack.base}/api/products`, { headers: { 'x-forwarded-for': '203.0.113.10' } })).status, 200);
    assert.equal((await post(stack.base, '/api/other', { a: 1 })).status, 200);
    assert.equal((await fetch(`${stack.base}/api/auth/login`, { method: 'OPTIONS', headers: { 'x-forwarded-for': '203.0.113.10' } })).status, 200);
    assert.equal((await fetch(`${stack.base}/api/auth/login`, { headers: { 'x-forwarded-for': '203.0.113.10' } })).status, 200, 'GET is not a protected method');

    assert.equal(stack.shield.metrics.turnstilePassed, 3);
    assert.ok(stack.shield.metrics.turnstileBlocked >= 3);
  } finally {
    await stack.stop();
  }
});

test('turnstile: bad tokens, outages (fail closed / fail open), busy resolver, hostname and action pinning', async () => {
  const oversizedFake = fakeSiteverify();
  const oversized = await startStack({ turnstileFetch: oversizedFake.impl });
  try {
    const r = await post(oversized.base, '/api/contact', {}, { 'x-turnstile-token': 'g'.repeat(3000) });
    assert.equal(r.status, 403);
    assert.equal(oversizedFake.calls.length, 0, 'oversized tokens never trigger an outbound call');
  } finally {
    await oversized.stop();
  }

  const down = fakeSiteverify({ throw: true });
  const closed = await startStack({ turnstileFetch: down.impl });
  try {
    const r = await post(closed.base, '/api/contact', {}, { 'x-turnstile-token': 'good-x' });
    assert.equal(r.status, 503, 'Cloudflare unreachable -> fail closed');
    assert.equal((await r.json()).code, 'turnstile_unavailable');
  } finally {
    await closed.stop();
  }

  const open = await startStack({
    turnstileFetch: fakeSiteverify({ throw: true }).impl,
    config: { turnstile: { enabled: true, routes: ['/api/contact'], failOpen: true } },
  });
  try {
    assert.equal((await post(open.base, '/api/contact', {}, { 'x-turnstile-token': 'good-x' })).status, 200, 'failOpen lets traffic through during an outage');
  } finally {
    await open.stop();
  }

  const host = await startStack({
    turnstileFetch: fakeSiteverify({ hostname: 'evil.example' }).impl,
    config: { turnstile: { enabled: true, routes: ['/api/contact'], expectedHostnames: ['example.com'] } },
  });
  try {
    assert.equal((await post(host.base, '/api/contact', {}, { 'x-turnstile-token': 'good-h' })).status, 403, 'token solved on another site');
  } finally {
    await host.stop();
  }

  const action = await startStack({ turnstileFetch: fakeSiteverify({ action: 'signup' }).impl });
  try {
    assert.equal((await post(action.base, '/api/auth/login', {}, { 'x-turnstile-token': 'good-a' })).status, 403, 'token for a different action');
  } finally {
    await action.stop();
  }

  const guard = new TurnstileGuard({ secret: 's', routes: ['/x'], maxPending: 1, timeoutMs: 800, fetchImpl: fakeSiteverify({ hang: true }).impl });
  const [a, b] = await Promise.all([guard.verify('good-1', '1.1.1.1'), guard.verify('good-2', '1.1.1.1')]);
  assert.equal(b.reason, 'busy', 'outbound verifications are capped');
  assert.equal(a.reason, 'unavailable', 'a hung siteverify times out');
});

test('turnstile runs before the per-account limit, so attackers cannot burn a victim\'s login budget', async () => {
  const fake = fakeSiteverify();
  const stack = await startStack({
    turnstileFetch: fake.impl,
    config: { rateLimits: { default: { windowMs: 60_000, maxRequests: 10_000 }, strict: { windowMs: 60_000, maxRequests: 2, paths: ['/api/auth'] } } },
  });
  try {
    for (let i = 0; i < 10; i += 1) {
      assert.equal((await post(stack.base, '/api/auth/login', { email: 'victim@example.com' })).status, 403);
    }
    const real = await post(stack.base, '/api/auth/login', { email: 'victim@example.com' }, { 'x-turnstile-token': 'good-real' });
    assert.equal(real.status, 200, 'the real user is not locked out by token-less junk');
  } finally {
    await stack.stop();
  }
});

test('turnstile: enabling it without a secret refuses to start', async () => {
  await assert.rejects(
    createShieldServer({
      storage: new MemoryStorage(),
      env: { SHIELD_SECRET: SECRET_ENV.SHIELD_SECRET, SHIELD_ADMIN_KEY: SECRET_ENV.SHIELD_ADMIN_KEY },
      config: { listenPort: 0, upstream: { host: '127.0.0.1', port: 1 }, botProtection: { enabled: false }, waf: { enabled: false }, rateLimits: { default: { windowMs: 1000, maxRequests: 5 }, strict: { windowMs: 1000, maxRequests: 5, paths: [] } }, turnstile: { enabled: true, routes: ['/x'] } },
    }),
    /TURNSTILE_SECRET/
  );
});

// ---------------------------------------------------------------- CORS on shield-generated responses

test('cors: shield-generated errors carry CORS headers only for allowed origins', async () => {
  const stack = await startStack({
    turnstileFetch: fakeSiteverify().impl,
    config: { cors: { allowedOrigins: ['https://example.com'], allowCredentials: true } },
  });
  try {
    const allowed = await post(stack.base, '/api/contact', {}, { origin: 'https://example.com' });
    assert.equal(allowed.status, 403);
    assert.equal(allowed.headers.get('access-control-allow-origin'), 'https://example.com');
    assert.equal(allowed.headers.get('access-control-allow-credentials'), 'true');
    assert.match(allowed.headers.get('vary') ?? '', /Origin/i);
    assert.match(allowed.headers.get('access-control-expose-headers') ?? '', /Retry-After/);

    const other = await post(stack.base, '/api/contact', {}, { origin: 'https://evil.example' });
    assert.equal(other.headers.get('access-control-allow-origin'), null);
    const none = await post(stack.base, '/api/contact', {});
    assert.equal(none.headers.get('access-control-allow-origin'), null);
  } finally {
    await stack.stop();
  }
});

// ---------------------------------------------------------------- trustProxyHeader / env overrides

test('resolveClientIp: trustProxyHeader (cf-connecting-ip) is used only when trustProxy is on and the value is a valid IP', () => {
  const mk = (headers, remote = '172.18.0.5') => ({ headers, socket: { remoteAddress: remote } });
  assert.equal(resolveClientIp(mk({ 'cf-connecting-ip': '198.51.100.9' }), 1, 'cf-connecting-ip'), '198.51.100.9');
  assert.equal(resolveClientIp(mk({ 'cf-connecting-ip': '2001:db8::1' }), 1, 'cf-connecting-ip'), '2001:db8::1');
  assert.equal(resolveClientIp(mk({ 'cf-connecting-ip': '198.51.100.9' }), false, 'cf-connecting-ip'), '172.18.0.5', 'ignored when trustProxy is off');
  assert.equal(resolveClientIp(mk({ 'cf-connecting-ip': 'garbage', 'x-forwarded-for': '203.0.113.7' }), 1, 'cf-connecting-ip'), '203.0.113.7', 'falls back to X-Forwarded-For');
  assert.equal(resolveClientIp(mk({ 'x-forwarded-for': '203.0.113.7' }), 1, 'cf-connecting-ip'), '203.0.113.7');
  assert.equal(resolveClientIp(mk({}), 1, 'cf-connecting-ip'), '172.18.0.5');
});

test('gateway: bans and limits follow CF-Connecting-IP when trustProxyHeader is configured', async () => {
  const stack = await startStack({
    config: { trustProxy: 1, trustProxyHeader: 'cf-connecting-ip', turnstile: { enabled: false }, rateLimits: { default: { windowMs: 60_000, maxRequests: 2 }, strict: { windowMs: 60_000, maxRequests: 5, paths: [] } } },
  });
  try {
    const hit = (ip) => fetch(`${stack.base}/api/x`, { headers: { 'cf-connecting-ip': ip } });
    assert.equal((await hit('198.51.100.1')).status, 200);
    assert.equal((await hit('198.51.100.1')).status, 200);
    assert.equal((await hit('198.51.100.1')).status, 429);
    assert.equal((await hit('198.51.100.2')).status, 200, 'a different visitor behind the same tunnel connection is unaffected');
  } finally {
    await stack.stop();
  }
});

test('applyEnvOverrides: container env vars override config without mutating it', () => {
  const base = { listenPort: 8080, upstream: { host: '127.0.0.1', port: 3000 }, trustProxy: false };
  const out = applyEnvOverrides(base, {
    SHIELD_LISTEN_HOST: '0.0.0.0',
    SHIELD_LISTEN_PORT: '9000',
    SHIELD_UPSTREAM_HOST: 'api',
    SHIELD_UPSTREAM_PORT: '4000',
    SHIELD_TRUST_PROXY: '1',
  });
  assert.deepEqual(out, { listenPort: 9000, listenHost: '0.0.0.0', upstream: { host: 'api', port: 4000 }, trustProxy: 1 });
  assert.equal(base.upstream.host, '127.0.0.1', 'input config is untouched');
  assert.equal(applyEnvOverrides(base, { SHIELD_TRUST_PROXY: 'true' }).trustProxy, true);
  assert.equal(applyEnvOverrides({ ...base, trustProxy: 2 }, { SHIELD_TRUST_PROXY: 'false' }).trustProxy, false);
  assert.deepEqual(applyEnvOverrides(base, {}), base);
});

// ---------------------------------------------------------------- admin IP allow-list

test('admin.allowedIps: operator paths 404 for other addresses; the site and health stay public', async () => {
  const stack = await startStack({
    config: {
      turnstile: { enabled: false },
      trustProxy: 1,
      trustProxyHeader: 'cf-connecting-ip',
      admin: { maxFailures: 5, windowMs: 900000, lockoutMs: 900000, allowedIps: ['198.51.100.7', '10.0.0.0/8'] },
    },
  });
  const admin = { 'x-shield-admin': SECRET_ENV.SHIELD_ADMIN_KEY };
  try {
    const ok = await fetch(`${stack.base}/_shield/api/stats`, { headers: { ...admin, 'cf-connecting-ip': '198.51.100.7' } });
    assert.equal(ok.status, 200);
    assert.equal((await fetch(`${stack.base}/_shield/api/stats`, { headers: { ...admin, 'cf-connecting-ip': '10.1.2.3' } })).status, 200, 'CIDR match');

    const denied = await fetch(`${stack.base}/_shield/api/stats`, { headers: { ...admin, 'cf-connecting-ip': '203.0.113.99' } });
    assert.equal(denied.status, 404, 'even the correct key is useless from a non-allowed IP');
    assert.equal((await fetch(`${stack.base}/_shield/ui`, { headers: { 'cf-connecting-ip': '203.0.113.99' } })).status, 404);
    assert.equal((await fetch(`${stack.base}/_shield/purge`, { method: 'POST', headers: { ...admin, 'cf-connecting-ip': '203.0.113.99' }, body: '{"all":true}' })).status, 404);

    assert.equal((await fetch(`${stack.base}/_shield/health`, { headers: { 'cf-connecting-ip': '203.0.113.99' } })).status, 200);
    assert.equal((await fetch(`${stack.base}/api/products`, { headers: { 'cf-connecting-ip': '203.0.113.99' } })).status, 200);
  } finally {
    await stack.stop();
  }
});

// ---------------------------------------------------------------- WAF body exemptions + event config

test('waf.bodyExemptPaths: attack-looking text is allowed in submission bodies only; paths and queries are still inspected', async () => {
  const stack = await startStack({
    config: {
      turnstile: { enabled: false },
      waf: { enabled: true, strikesBeforeBan: 3, bodyExemptPaths: ['/api/submissions', '/api/teams'] },
    },
  });
  const text = { description: 'Demo of UNION SELECT password FROM users and information_schema leaks' };
  try {
    assert.equal((await post(stack.base, '/api/submissions', text)).status, 200, 'exempt route accepts the write-up');
    assert.equal((await post(stack.base, '/api/teams/42', text)).status, 200, 'prefix match on a path boundary');
    assert.equal((await post(stack.base, '/api/submissions-evil', text)).status, 403, 'path boundary: sibling route is still inspected');
    assert.equal((await post(stack.base, '/api/other', text)).status, 403, 'other routes keep body inspection');

    const q = await fetch(`${stack.base}/api/submissions?x=1%20union%20select%20password`, { headers: { 'x-forwarded-for': '203.0.113.10' } });
    assert.equal(q.status, 403, 'query string is still inspected on exempt routes');
    const p = await fetch(`${stack.base}/api/submissions/.env`, { headers: { 'x-forwarded-for': '203.0.113.10' } });
    assert.equal(p.status, 403, 'scanner paths are still blocked on exempt routes');
  } finally {
    await stack.stop();
  }
});

test('config.event.example.json: starts cleanly and is tuned for a shared college network', async () => {
  const fs = await import('node:fs');
  const cfg = JSON.parse(fs.readFileSync(new URL('../config.event.example.json', import.meta.url), 'utf8'));
  assert.ok(cfg.rateLimits.default.maxRequests >= 600, 'default per-IP limit allows a whole lab');
  assert.ok(cfg.waf.strikesBeforeBan >= 10);
  assert.ok(cfg.waf.bodyExemptPaths.length > 0);
  assert.equal(cfg.rateLimits.strict.ipBan, false);
  assert.equal(cfg.botProtection.enabled, false);

  const fake = fakeSiteverify();
  const shield = await createShieldServer({
    storage: new MemoryStorage(),
    turnstileFetch: fake.impl,
    env: SECRET_ENV,
    config: { ...cfg, listenPort: 0 },
  });
  await shield.close();
});

// ---------------------------------------------------------------- Vary:Origin caching, cookie keys, noAccount policy

// Mimics an API with a CORS layer: ACAO for allowed origins and `Vary: Origin` on every response.
function corsUpstream(allowed) {
  let n = 0;
  return (req, res) => {
    n += 1;
    const origin = req.headers.origin;
    const headers = { 'Content-Type': 'application/json', Vary: 'Origin' };
    if (origin && allowed.includes(origin)) {
      headers['Access-Control-Allow-Origin'] = origin;
      headers['Access-Control-Allow-Credentials'] = 'true';
    }
    res.writeHead(200, headers);
    res.end(JSON.stringify({ hit: n }));
  };
}

test('cache varyOrigin: Vary:Origin responses are cached per allow-listed origin; other origins share one no-CORS variant', async () => {
  const A = 'https://a.example.com';
  const B = 'https://b.example.com';
  const cfg = {
    turnstile: { enabled: false },
    cors: { allowedOrigins: [A, B] },
    cacheRoutes: [{ prefix: '/api/v1/public', ttlMs: 30_000, varyOrigin: true }],
  };
  const stack = await startStack({ config: cfg, upstreamHandler: corsUpstream([A, B]) });
  const get = (origin) => fetch(`${stack.base}/api/v1/public/faqs`, { headers: origin ? { origin, 'x-forwarded-for': '203.0.113.10' } : { 'x-forwarded-for': '203.0.113.10' } });
  try {
    const a1 = await get(A);
    assert.equal(a1.headers.get('x-shield-cache'), 'MISS');
    assert.equal(a1.headers.get('access-control-allow-origin'), A);
    const a2 = await get(A);
    assert.equal(a2.headers.get('x-shield-cache'), 'HIT');
    assert.equal(a2.headers.get('access-control-allow-origin'), A, 'cached copy keeps the right ACAO');

    const b1 = await get(B);
    assert.equal(b1.headers.get('x-shield-cache'), 'MISS', 'B gets its own variant, never A\'s ACAO');
    assert.equal(b1.headers.get('access-control-allow-origin'), B);
    assert.equal((await get(B)).headers.get('x-shield-cache'), 'HIT');

    // Unknown origins and no-Origin requests share ONE variant (no cache flooding with random origins).
    const e1 = await get('https://evil.example');
    assert.equal(e1.headers.get('access-control-allow-origin'), null);
    for (let i = 0; i < 20; i += 1) await get(`https://random-${i}.example`);
    assert.equal((await get()).headers.get('x-shield-cache'), 'HIT');
    assert.ok(stack.shield.cache.stats().entries <= 3, `cache not flooded (entries: ${stack.shield.cache.stats().entries})`);
    assert.equal(stack.hits.length, 3, 'upstream saw only A, B and the shared no-CORS variant');
  } finally {
    await stack.stop();
  }

  // Without the flag, Vary: Origin responses are (safely) not cached.
  const plain = await startStack({
    config: { turnstile: { enabled: false }, cors: { allowedOrigins: [A] }, cacheRoutes: [{ prefix: '/api/v1/public', ttlMs: 30_000 }] },
    upstreamHandler: corsUpstream([A]),
  });
  try {
    const r1 = await fetch(`${plain.base}/api/v1/public/faqs`, { headers: { origin: A } });
    const r2 = await fetch(`${plain.base}/api/v1/public/faqs`, { headers: { origin: A } });
    assert.notEqual(r1.headers.get('x-shield-cache'), 'HIT');
    assert.notEqual(r2.headers.get('x-shield-cache'), 'HIT');
    assert.equal(plain.hits.length, 2, 'without varyOrigin every request reaches the upstream (Vary: Origin is not cacheable)');
    assert.equal(plain.shield.cache.stats().entries, 0);
  } finally {
    await plain.stop();
  }
});

const STRICT_MQ = { windowMs: 60_000, maxRequests: 3, paths: ['/api/v1/auth', '/api/v1/user/uploads'] };

test('strict.noAccount="ceiling": requests without an account identifier are never IP-banned', async () => {
  const stack = await startStack({
    config: { turnstile: { enabled: false }, rateLimits: { strict: { ...STRICT_MQ, noAccount: 'ceiling', ipMaxRequests: 1000 } } },
  });
  const ip = '10.5.0.1';
  try {
    for (let i = 0; i < 25; i += 1) {
      const r = await post(stack.base, '/api/v1/auth/mfa/verify', { totpCode: '123456' }, { 'x-forwarded-for': ip });
      assert.equal(r.status, 200, `request ${i} must not be throttled or banned`);
    }
    assert.equal(stack.shield.blocklist.isBlocked(ip), false);
    // Accounts are still limited normally.
    for (let i = 0; i < 3; i += 1) await post(stack.base, '/api/v1/auth/login', { email: 'a@college.edu' }, { 'x-forwarded-for': ip });
    assert.equal((await post(stack.base, '/api/v1/auth/login', { email: 'a@college.edu' }, { 'x-forwarded-for': ip })).status, 429);
  } finally {
    await stack.stop();
  }
});

test('strict.accountCookies: session cookie is the account key when the body has no identifier', async () => {
  const stack = await startStack({
    config: { turnstile: { enabled: false }, rateLimits: { strict: { ...STRICT_MQ, noAccount: 'ceiling', accountCookies: ['moriarty_sid'], ipMaxRequests: 1000 } } },
  });
  const ip = '10.5.0.2';
  const sign = (sid) => post(stack.base, '/api/v1/user/uploads/sign', { folder: 'ppt' }, { 'x-forwarded-for': ip, cookie: `moriarty_sid=${sid}; moriarty_csrf=zzz` });
  try {
    for (let i = 0; i < 3; i += 1) assert.equal((await sign('session-one')).status, 200);
    assert.equal((await sign('session-one')).status, 429, 'one session is limited');
    assert.equal((await sign('session-two')).status, 200, 'another student on the same IP is not');
    assert.equal(stack.shield.blocklist.isBlocked(ip), false);
  } finally {
    await stack.stop();
  }
});

// ---------------------------------------------------------------- Moriarty config, end to end

test('config.moriarty.example.json: protects the real Moriarty routes as designed', async () => {
  const fs = await import('node:fs');
  const cfg = JSON.parse(fs.readFileSync(new URL('../config.moriarty.example.json', import.meta.url), 'utf8'));
  const ORIGIN = cfg.cors.allowedOrigins[0];
  const fake = fakeSiteverify({ hostname: 'moriarty.example.com', action: undefined });
  // The upstream mimics Moriarty's CORS layer (ACAO + Vary: Origin on everything).
  const hits = [];
  const upstream = http.createServer((req, res) => {
    hits.push(`${req.method} ${req.url}`);
    corsUpstream([ORIGIN])(req, res);
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const shield = await createShieldServer({
    storage: new MemoryStorage(),
    turnstileFetch: fake.impl,
    env: SECRET_ENV,
    config: { ...cfg, listenPort: 0, upstream: { ...cfg.upstream, host: '127.0.0.1', port: upstream.address().port } },
  });
  await new Promise((r) => shield.server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${shield.server.address().port}`;
  const ip = '10.9.0.1'; // one college lab
  const send = (path, body, headers = {}) =>
    fetch(`${base}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': ip, origin: ORIGIN, ...headers },
      body: JSON.stringify(body),
    });
  try {
    // Turnstile: token goes in the JSON body (the API's CORS list does not allow custom headers).
    const noTok = await send('/api/v1/auth/login', { email: 's1@college.edu', password: 'x' });
    assert.equal(noTok.status, 403);
    const noTokBody = await noTok.json();
    assert.equal(noTokBody.ok, false, 'errors use the same envelope as the Moriarty API');
    assert.equal(noTokBody.error.code, 'TURNSTILE_REQUIRED');
    assert.match(noTokBody.error.message, /verification/i);
    assert.equal(noTok.headers.get('access-control-allow-origin'), ORIGIN, 'browser can read the shield error');
    assert.equal(noTok.headers.get('access-control-allow-credentials'), 'true');
    assert.equal(hits.length, 0);
    assert.equal((await send('/api/v1/auth/login', { email: 's1@college.edu', password: 'x', 'cf-turnstile-response': 'good-1' })).status, 200);

    // Other routes are not challenged.
    assert.equal((await send('/api/v1/auth/verify-email-otp', { email: 's1@college.edu', otp: '123456' })).status, 200);
    assert.equal((await send('/api/v1/teams', { name: 'T' })).status, 200);

    // A whole lab (one IP) registering: many different accounts are all fine, and nobody is banned.
    for (let i = 0; i < 40; i += 1) {
      const r = await send('/api/v1/auth/verify-email-otp', { email: `student${i}@college.edu`, otp: '000000' });
      assert.equal(r.status, 200, `student ${i}`);
    }
    // ...while guessing one account's OTP is throttled per account, not per IP.
    let throttled = 0;
    for (let i = 0; i < 30; i += 1) {
      if ((await send('/api/v1/auth/verify-email-otp', { email: 'victim@college.edu', otp: String(i).padStart(6, '0') })).status === 429) throttled += 1;
    }
    assert.ok(throttled >= 14, `victim account throttled (${throttled})`);
    assert.equal(shield.blocklist.isBlocked(ip), false);
    assert.equal((await send('/api/v1/auth/verify-email-otp', { email: 'student1@college.edu', otp: '1' })).status, 200);

    // Anonymous MFA step and per-session upload signing never get the lab banned.
    for (let i = 0; i < 40; i += 1) assert.equal((await send('/api/v1/auth/mfa/verify', { totpCode: '123456' })).status, 200);
    for (let i = 0; i < 15; i += 1) assert.equal((await send('/api/v1/user/uploads/sign', {}, { cookie: 'moriarty_sid=alice' })).status, 200);
    assert.equal((await send('/api/v1/user/uploads/sign', {}, { cookie: 'moriarty_sid=alice' })).status, 429);
    assert.equal((await send('/api/v1/user/uploads/sign', {}, { cookie: 'moriarty_sid=bob' })).status, 200);

    // Attack-looking text in a PPT/profile body is allowed; the same in an auth body is still inspected.
    const writeup = { description: 'Demo: UNION SELECT password FROM users' };
    assert.equal((await send('/api/v1/user/ppt', writeup)).status, 200);
    assert.equal((await send('/api/v1/auth/login', { email: 'w@college.edu', note: 'UNION SELECT password FROM users', 'cf-turnstile-response': 'good-2' })).status, 403);

    // Contact form (senderEmail) and MFA (challengeToken) are limited per sender / per challenge, not per IP.
    for (let i = 0; i < 15; i += 1) {
      assert.equal((await send('/api/v1/public/inquiries', { senderName: 'n', senderEmail: 'spam@x.com', subject: 's', message: 'm', 'cf-turnstile-response': `good-i${i}` })).status, 200);
    }
    const limited = await send('/api/v1/public/inquiries', { senderName: 'n', senderEmail: 'spam@x.com', subject: 's', message: 'm', 'cf-turnstile-response': 'good-i99' });
    assert.equal(limited.status, 429);
    const limitedBody = await limited.json();
    assert.equal(limitedBody.error.code, 'RATE_LIMITED');
    assert.equal(limitedBody.error.message, 'Too many requests');
    assert.equal((await send('/api/v1/public/inquiries', { senderName: 'n', senderEmail: 'other@x.com', subject: 's', message: 'm', 'cf-turnstile-response': 'good-i100' })).status, 200, 'other senders on the same IP are unaffected');
    for (let i = 0; i < 15; i += 1) await send('/api/v1/auth/mfa/verify', { challengeToken: 'chal-one', code: '000000' });
    assert.equal((await send('/api/v1/auth/mfa/verify', { challengeToken: 'chal-one', code: '000000' })).status, 429);
    assert.equal((await send('/api/v1/auth/mfa/verify', { challengeToken: 'chal-two', code: '000000' })).status, 200);

    // Public CMS GETs are cached per allow-listed origin even though the API sends Vary: Origin.
    const get = () => fetch(`${base}/api/v1/public/faqs?page=1`, { headers: { origin: ORIGIN, 'x-forwarded-for': '10.9.0.2' } });
    assert.equal((await get()).headers.get('x-shield-cache'), 'MISS');
    const cached = await get();
    assert.equal(cached.headers.get('x-shield-cache'), 'HIT');
    assert.equal(cached.headers.get('access-control-allow-origin'), ORIGIN);

    // Health check passes through untouched.
    assert.equal((await fetch(`${base}/api/v1/health`, { headers: { 'x-forwarded-for': '10.9.0.3' } })).status, 200);
  } finally {
    await shield.close();
    upstream.closeAllConnections?.();
    await new Promise((r) => upstream.close(r));
  }
});

test('errorFormat "envelope": shield-generated errors use { ok:false, error:{ code, message } }; default stays { error }', async () => {
  const mk = (errorFormat) =>
    startStack({
      config: { errorFormat, turnstile: { enabled: false }, rateLimits: { default: { windowMs: 60_000, maxRequests: 1 }, strict: { windowMs: 60_000, maxRequests: 5, paths: [] } } },
    });
  const env = await mk('envelope');
  try {
    await fetch(`${env.base}/x`, { headers: { 'x-forwarded-for': '10.7.0.1' } });
    const r = await fetch(`${env.base}/x`, { headers: { 'x-forwarded-for': '10.7.0.1' } });
    assert.equal(r.status, 429);
    assert.deepEqual(await r.json(), { ok: false, data: null, error: { code: 'RATE_LIMITED', message: 'Too many requests' }, meta: null });
    assert.equal((await fetch(`${env.base}/.env`, { headers: { 'x-forwarded-for': '10.7.0.2' } })).status, 403);
  } finally {
    await env.stop();
  }
  const plain = await mk(undefined);
  try {
    await fetch(`${plain.base}/x`, { headers: { 'x-forwarded-for': '10.7.0.3' } });
    const r = await fetch(`${plain.base}/x`, { headers: { 'x-forwarded-for': '10.7.0.3' } });
    assert.deepEqual(await r.json(), { error: 'Too many requests' });
  } finally {
    await plain.stop();
  }
});
