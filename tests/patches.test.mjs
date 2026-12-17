// tests/patches.test.mjs
// Regression tests for the hardening patches: cache safety, admin lockout, startup
// validation, trusted-proxy IP resolution, keep-alive/timeouts/retry, event throttling, retention.

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import { createShieldServer, resolveClientIp } from '../server.js';
import { MemoryStorage } from '../modules/storage.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ADMIN = 'patch-admin-key-0123456789';

async function startStack({ handler, config = {}, env = {}, storage } = {}) {
  const upstream = http.createServer(handler);
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const { upstream: upstreamOverride, ...restConfig } = config;

  const shield = await createShieldServer({
    storage: storage ?? new MemoryStorage(),
    env: { SHIELD_SECRET: 'patch-test-secret-0123456789abcdef', SHIELD_ADMIN_KEY: ADMIN, ...env },
    config: {
      listenPort: 0,
      upstream: { host: '127.0.0.1', port: upstream.address().port, ...upstreamOverride },
      trustProxy: true,
      maxBodyBytes: 65536,
      maxCacheEntries: 100,
      maxCacheBodyBytes: 65536,
      rateLimits: {
        default: { windowMs: 60_000, maxRequests: 10_000 },
        strict: { windowMs: 60_000, maxRequests: 10_000, paths: [] },
      },
      cacheRoutes: [{ prefix: '/api/products', ttlMs: 30_000 }],
      botProtection: { enabled: false },
      waf: { enabled: true, strikesBeforeBan: 3 },
      ...restConfig,
    },
  });
  await new Promise((r) => shield.server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${shield.server.address().port}`;
  return {
    base,
    upstream,
    shield,
    async stop() {
      await shield.close();
      upstream.closeAllConnections?.();
      await new Promise((r) => upstream.close(r));
    },
  };
}

// ---------------------------------------------------------------- client IP

test('resolveClientIp reads X-Forwarded-For from the right and ignores spoofed left entries', () => {
  const mk = (xff, remote = '10.0.0.5') => ({ headers: xff === undefined ? {} : { 'x-forwarded-for': xff }, socket: { remoteAddress: remote } });

  assert.equal(resolveClientIp(mk('1.1.1.1'), false), '10.0.0.5', 'trustProxy=false ignores the header');
  assert.equal(resolveClientIp(mk('6.6.6.6, 203.0.113.9'), true), '203.0.113.9', 'spoofed leftmost value is ignored');
  assert.equal(resolveClientIp(mk('6.6.6.6, 203.0.113.9, 172.16.0.1'), 2), '203.0.113.9', 'two trusted hops');
  assert.equal(resolveClientIp(mk(undefined), true), '10.0.0.5', 'no header falls back to socket');
  assert.equal(resolveClientIp(mk('203.0.113.9'), 2), '10.0.0.5', 'fewer entries than hops falls back to socket');
  assert.equal(resolveClientIp(mk('not-an-ip'), true), '10.0.0.5', 'garbage falls back to socket');
  assert.equal(resolveClientIp(mk(undefined, '::ffff:192.0.2.7'), false), '192.0.2.7', 'IPv4-mapped IPv6 is normalised');
});

// ---------------------------------------------------------------- startup validation

test('startup: refuses to run without an admin key; enforces strong secrets in production mode', async () => {
  const baseCfg = { listenPort: 0, upstream: { host: '127.0.0.1', port: 1 }, botProtection: { enabled: false }, waf: { enabled: false }, rateLimits: { default: { windowMs: 1000, maxRequests: 5 }, strict: { windowMs: 1000, maxRequests: 5, paths: [] } } };
  const prodStorage = () => Object.assign(new MemoryStorage(), { mode: 'mysql' });

  await assert.rejects(createShieldServer({ storage: new MemoryStorage(), env: { SHIELD_SECRET: 'x'.repeat(32) }, config: baseCfg }), /SHIELD_ADMIN_KEY is required/);
  await assert.rejects(createShieldServer({ storage: prodStorage(), env: { SHIELD_ADMIN_KEY: 'dev-admin-key', SHIELD_SECRET: 'x'.repeat(32) }, config: baseCfg }), /too weak/);
  await assert.rejects(createShieldServer({ storage: prodStorage(), env: { SHIELD_ADMIN_KEY: 'a'.repeat(32) }, config: baseCfg }), /SHIELD_SECRET is required/);
  await assert.rejects(createShieldServer({ storage: prodStorage(), env: { SHIELD_ADMIN_KEY: 'a'.repeat(32), SHIELD_SECRET: 'replace-with-32-byte-random-hex-secret' }, config: baseCfg }), /SHIELD_SECRET is too weak/);

  const ok = await createShieldServer({ storage: prodStorage(), env: { SHIELD_ADMIN_KEY: 'a'.repeat(32), SHIELD_SECRET: 'b'.repeat(32) }, config: baseCfg });
  await ok.close();
});

// ---------------------------------------------------------------- cache safety

test('cache: never stores Set-Cookie / private / Vary responses, bypasses Authorization, respects path boundaries', async () => {
  const hits = {};
  const stack = await startStack({
    handler: (req, res) => {
      const p = req.url.split('?')[0];
      hits[p] = (hits[p] ?? 0) + 1;
      const h = { 'Content-Type': 'application/json' };
      if (p === '/api/products/cookie') h['Set-Cookie'] = 'sid=victim-session; HttpOnly';
      if (p === '/api/products/private') h['Cache-Control'] = 'private, max-age=60';
      if (p === '/api/products/nostore') h['Cache-Control'] = 'no-store';
      if (p === '/api/products/vary') h['Vary'] = 'Origin';
      res.writeHead(200, h);
      res.end(JSON.stringify({ n: hits[p] }));
    },
  });
  try {
    const get = (p, headers = {}) => fetch(`${stack.base}${p}`, { headers });

    // Baseline: a plain public response IS cached
    assert.equal((await get('/api/products/plain')).headers.get('x-shield-cache'), 'MISS');
    assert.equal((await get('/api/products/plain')).headers.get('x-shield-cache'), 'HIT');
    assert.equal(hits['/api/products/plain'], 1);

    // The session-leak bug: a response carrying Set-Cookie must not be replayed to other visitors
    for (const p of ['/api/products/cookie', '/api/products/private', '/api/products/nostore', '/api/products/vary']) {
      const a = await get(p);
      const b = await get(p);
      assert.notEqual(a.headers.get('x-shield-cache'), 'HIT', `${p} first`);
      assert.notEqual(b.headers.get('x-shield-cache'), 'HIT', `${p} second must not be a cache hit`);
      assert.equal(hits[p], 2, `${p} must reach upstream every time`);
    }

    // Authorization: neither served from, nor stored in, the shared cache
    await get('/api/products/auth'); // populates (anonymous)
    const authed = await get('/api/products/auth', { Authorization: 'Bearer abc' });
    assert.equal(authed.headers.get('x-shield-cache'), 'BYPASS');
    assert.equal(hits['/api/products/auth'], 2);

    // Prefix boundary: /api/productsx is NOT under /api/products
    const x = await get('/api/productsx');
    assert.equal(x.headers.get('x-shield-cache'), null);
    await get('/api/productsx');
    assert.equal(hits['/api/productsx'], 2);

    // Range requests are never answered from cache
    assert.equal((await get('/api/products/plain', { Range: 'bytes=0-3' })).headers.get('x-shield-cache'), 'BYPASS');
  } finally {
    await stack.stop();
  }
});

test('cache: bypassWithCookies option skips the cache for requests carrying app cookies (but not the shield cookie)', async () => {
  let n = 0;
  const stack = await startStack({
    config: { cacheRoutes: [{ prefix: '/api/products', ttlMs: 30_000, bypassWithCookies: true }] },
    handler: (req, res) => { n += 1; res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(`{"n":${n}}`); },
  });
  try {
    const get = (headers = {}) => fetch(`${stack.base}/api/products/list`, { headers });
    assert.equal((await get()).headers.get('x-shield-cache'), 'MISS');
    assert.equal((await get({ Cookie: '__shield_ok=abc' })).headers.get('x-shield-cache'), 'HIT');
    assert.equal((await get({ Cookie: 'session=user1' })).headers.get('x-shield-cache'), 'BYPASS');
  } finally {
    await stack.stop();
  }
});

test('cache: a purge during an in-flight request prevents the stale response from being stored', async () => {
  let version = 1;
  const stack = await startStack({
    handler: async (req, res) => {
      const snapshot = version; // upstream reads the data BEFORE the write lands
      await sleep(300);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ version: snapshot }));
    },
  });
  try {
    const inflight = fetch(`${stack.base}/api/products/list`);
    await sleep(100);
    version = 2; // backend writes to MySQL ...
    const purge = await fetch(`${stack.base}/_shield/purge`, { method: 'POST', headers: { 'x-shield-admin': ADMIN, 'content-type': 'application/json' }, body: JSON.stringify({ prefix: '/api/products' }) });
    assert.equal(purge.status, 200); // ... and purges
    assert.equal((await (await inflight).json()).version, 1); // the in-flight caller still gets what it asked for

    const next = await fetch(`${stack.base}/api/products/list`);
    assert.equal(next.headers.get('x-shield-cache'), 'MISS', 'stale body must not have been cached');
    assert.equal((await next.json()).version, 2);
  } finally {
    await stack.stop();
  }
});

// ---------------------------------------------------------------- admin lockout

test('admin: brute-force lockout (even the correct key is refused while locked), per-IP, success resets the counter', async () => {
  const stack = await startStack({
    config: { admin: { maxFailures: 3, windowMs: 60_000, lockoutMs: 60_000 } },
    handler: (req, res) => res.end('ok'),
  });
  try {
    const stats = (key, ip) => fetch(`${stack.base}/_shield/api/stats`, { headers: { 'x-shield-admin': key, 'x-forwarded-for': ip } });

    // Failures that are interrupted by a success do not accumulate
    assert.equal((await stats('wrong', '10.9.0.1')).status, 401);
    assert.equal((await stats('wrong', '10.9.0.1')).status, 401);
    assert.equal((await stats(ADMIN, '10.9.0.1')).status, 200);
    assert.equal((await stats('wrong', '10.9.0.1')).status, 401);
    assert.equal((await stats('wrong', '10.9.0.1')).status, 401);

    // Three in a row from another IP -> locked
    assert.equal((await stats('guess1', '10.9.0.2')).status, 401);
    assert.equal((await stats('guess2', '10.9.0.2')).status, 401);
    const third = await stats('guess3', '10.9.0.2');
    assert.equal(third.status, 429);
    assert.ok(Number(third.headers.get('retry-after')) > 0);

    const correctWhileLocked = await stats(ADMIN, '10.9.0.2');
    assert.equal(correctWhileLocked.status, 429, 'correct key must be refused during lockout');

    // The purge endpoint shares the same lockout
    const purge = await fetch(`${stack.base}/_shield/purge`, { method: 'POST', headers: { 'x-shield-admin': ADMIN, 'x-forwarded-for': '10.9.0.2', 'content-type': 'application/json' }, body: '{"all":true}' });
    assert.equal(purge.status, 429);

    // Other IPs are unaffected, and the visitor-facing site is NOT blocked for the locked IP
    assert.equal((await stats(ADMIN, '10.9.0.3')).status, 200);
    const site = await fetch(`${stack.base}/anything`, { headers: { 'x-forwarded-for': '10.9.0.2' } });
    assert.equal(site.status, 200);
    assert.equal(stack.shield.metrics.adminLockouts, 1);
  } finally {
    await stack.stop();
  }
});

// ---------------------------------------------------------------- upstream behaviour

test('proxy: keep-alive agent reuses upstream connections', async () => {
  const sockets = new Set();
  const stack = await startStack({
    handler: (req, res) => { sockets.add(req.socket); res.end('ok'); },
  });
  try {
    for (let i = 0; i < 6; i++) {
      assert.equal((await (await fetch(`${stack.base}/plain/${i}`)).text()), 'ok');
      await sleep(15);
    }
    assert.ok(sockets.size <= 2, `expected connection reuse, saw ${sockets.size} upstream sockets for 6 requests`);
  } finally {
    await stack.stop();
  }
});

test('proxy: unresponsive upstream yields 504 and releases the request; dead upstream yields 502', async () => {
  const stack = await startStack({
    config: { upstream: { timeoutMs: 1000 } },
    handler: () => { /* never responds */ },
  });
  try {
    const t0 = Date.now();
    const r = await fetch(`${stack.base}/hang`);
    assert.equal(r.status, 504);
    assert.ok(Date.now() - t0 < 4000);
    assert.equal(stack.shield.metrics.upstreamTimeouts, 1);
  } finally {
    await stack.stop();
  }

  const dead = await startStack({ handler: (req, res) => res.end('ok'), config: { upstream: { port: 1 } } });
  try {
    assert.equal((await fetch(`${dead.base}/x`)).status, 502);
  } finally {
    await dead.stop();
  }
});

test('proxy: a stale pooled socket is retried once for GET, but never for POST', async () => {
  const mkHandler = (counter) => (req, res) => {
    counter.total += 1;
    req.socket._n = (req.socket._n ?? 0) + 1;
    if (req.socket._n === 2) return req.socket.destroy(); // simulate upstream closing an idle keep-alive socket
    req.resume();
    res.end('ok');
  };

  const c1 = { total: 0 };
  const getStack = await startStack({ handler: mkHandler(c1) });
  try {
    assert.equal((await fetch(`${getStack.base}/a`)).status, 200);
    await sleep(30);
    const second = await fetch(`${getStack.base}/b`);
    assert.equal(second.status, 200, 'GET must transparently retry on a fresh connection');
    assert.equal(c1.total, 3);
  } finally {
    await getStack.stop();
  }

  const c2 = { total: 0 };
  const postStack = await startStack({ handler: mkHandler(c2) });
  try {
    assert.equal((await fetch(`${postStack.base}/a`)).status, 200);
    await sleep(30);
    const post = await fetch(`${postStack.base}/orders`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"x":1}' });
    assert.equal(post.status, 502, 'POST must NOT be replayed (could duplicate an order)');
    assert.equal(c2.total, 2);
  } finally {
    await postStack.stop();
  }
});

// ---------------------------------------------------------------- logging + retention

test('events: repeated bot_blocked hits from one IP are logged once per window (no INSERT amplification)', async () => {
  const stack = await startStack({
    config: { botProtection: { enabled: true, powDifficulty: 2, cookieTtlMs: 3_600_000, exemptPaths: [] } },
    handler: (req, res) => res.end('ok'),
  });
  try {
    for (let i = 0; i < 8; i++) {
      const r = await fetch(`${stack.base}/api/data`, { headers: { accept: 'application/json', 'x-forwarded-for': '10.8.0.1' } });
      assert.equal(r.status, 403);
    }
    await sleep(50);
    const events = await stack.shield.blocklist.getEvents(100);
    assert.equal(events.filter((e) => e.eventType === 'bot_blocked').length, 1);
  } finally {
    await stack.stop();
  }
});

test('retention: MemoryStorage.purgeOld drops long-expired bans but keeps recent ones', async () => {
  const storage = new MemoryStorage();
  const now = Date.now();
  await storage.upsertBan({ ip: '1.1.1.1', reason: 'old', strikes: 1, blockedAt: now - 30 * 86_400_000, expiresAt: now - 29 * 86_400_000 });
  await storage.upsertBan({ ip: '2.2.2.2', reason: 'recent', strikes: 1, blockedAt: now - 3_600_000, expiresAt: now - 1_800_000 });
  const result = await storage.purgeOld({ bansOlderThanMs: 7 * 86_400_000 });
  assert.equal(result.bans, 1);
  assert.equal(storage.bans.has('1.1.1.1'), false);
  assert.equal(storage.bans.has('2.2.2.2'), true);
});
