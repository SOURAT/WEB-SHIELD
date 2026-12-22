// tests/security-fixes.test.mjs
// Regression tests for the 6 security & reliability fixes (v1.6.1):
//   1. CORS isolation (applyCors only on Shield-generated responses, never leaked onto proxied upstream responses)
//   2. Bounded WAFGuard.strikes and IPBlocklist.strikeHistory memory
//   3. Unified case-insensitive, path-boundary-aware route matching (cache, WAF bodyExemptPaths, rateLimiter)
//   4. IPBlocklist.load() race protection for in-flight / transiently failed async DB writes
//   5. Cache stampede singleflight coalescing (and non-storable isolation)
//   6. Per-route strict.noAccount override

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import { createShieldServer } from '../server.js';
import { WAFGuard } from '../modules/wafGuard.js';
import { IPBlocklist } from '../modules/ipBlocklist.js';
import { MemoryStorage } from '../modules/storage.js';

const ENV = {
  SHIELD_SECRET: 'fix-test-secret-0123456789abcdef',
  SHIELD_ADMIN_KEY: 'fix-admin-key-0123456789abcdef',
  SHIELD_STORAGE: 'memory',
};

async function startFixture({ config = {}, upstreamHandler } = {}) {
  const hits = [];
  const upstream = http.createServer((req, res) => {
    hits.push(`${req.method} ${req.url}`);
    if (upstreamHandler) return upstreamHandler(req, res);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, path: req.url }));
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));

  const shield = await createShieldServer({
    storage: new MemoryStorage(),
    env: ENV,
    config: {
      listenPort: 0,
      upstream: { host: '127.0.0.1', port: upstream.address().port },
      trustProxy: true,
      maxBodyBytes: 65536,
      maxCacheEntries: 50,
      rateLimits: {
        default: { windowMs: 60_000, maxRequests: 10_000 },
        strict: { windowMs: 60_000, maxRequests: 3, paths: [] },
      },
      cacheRoutes: [],
      botProtection: { enabled: false },
      waf: { enabled: true, strikesBeforeBan: 5 },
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

// 1. CORS isolation
test('CORS headers are applied only to Shield-generated responses, never leaked onto proxied upstream routes', async () => {
  const stack = await startFixture({
    config: {
      cors: { allowedOrigins: ['https://app.example'], allowCredentials: true },
      waf: { enabled: true, strikesBeforeBan: 10 },
    },
    upstreamHandler(req, res) {
      if (req.url === '/api/internal-no-cors') {
        // Upstream intentionally omits Access-Control-Allow-Origin
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ secret: false }));
      }
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': 'https://app.example',
      });
      res.end(JSON.stringify({ ok: true }));
    },
  });

  try {
    const internal = await fetch(`${stack.base}/api/internal-no-cors`, {
      headers: { origin: 'https://app.example', 'x-forwarded-for': '198.51.100.1' },
    });
    assert.equal(internal.status, 200);
    assert.equal(
      internal.headers.get('access-control-allow-origin'),
      null,
      'proxied route without upstream CORS must not get ACAO injected by Shield'
    );
    assert.equal(internal.headers.get('access-control-allow-credentials'), null);

    // Shield-generated 403 (WAF block) MUST still carry CORS headers for allowed origin
    const blocked = await fetch(`${stack.base}/.env`, {
      headers: { origin: 'https://app.example', 'x-forwarded-for': '198.51.100.1' },
    });
    assert.equal(blocked.status, 403);
    assert.equal(blocked.headers.get('access-control-allow-origin'), 'https://app.example');
    assert.equal(blocked.headers.get('access-control-allow-credentials'), 'true');
  } finally {
    await stack.stop();
  }
});

// 2. Bounded WAFGuard.strikes & IPBlocklist.strikeHistory
test('WAFGuard.strikes stays bounded at maxTracked and prunes expired strikes', () => {
  const waf = new WAFGuard({ enabled: true, strikesBeforeBan: 10, maxTracked: 100, strikeWindowMs: 5_000 });
  try {
    const t0 = 1_000_000;
    for (let i = 0; i < 250; i += 1) {
      waf.recordStrike(`10.0.${Math.floor(i / 256)}.${i % 256}`, 'scanner_probe', t0 + i);
    }
    assert.ok(waf.strikes.size <= 100, `expected <= 100 tracked IPs, got ${waf.strikes.size}`);

    // Prune after window expires
    waf.prune(t0 + 10_000);
    assert.equal(waf.strikes.size, 0, 'all expired strikes should be pruned');
  } finally {
    waf.stop();
  }
});

test('IPBlocklist.strikeHistory stays bounded at maxStrikeHistory', () => {
  const bl = new IPBlocklist(new MemoryStorage(), { maxStrikeHistory: 100 });
  for (let i = 0; i < 200; i += 1) {
    bl._rememberStrike(`10.1.0.${i}`, 1, Date.now() - 1000);
  }
  assert.ok(bl.strikeHistory.size <= 100, `expected <= 100 entries, got ${bl.strikeHistory.size}`);
});

// 3. Unified case-insensitive, path-boundary-aware route matching
test('route matching is case-insensitive for cache & WAF bodyExemptPaths and boundary-aware for strict rate limits', async () => {
  const stack = await startFixture({
    config: {
      cacheRoutes: [{ prefix: '/api/v1/public/bootstrap', ttlMs: 30_000, ignorePathCase: true }],
      waf: { enabled: true, strikesBeforeBan: 10, bodyExemptPaths: ['/api/v1/submissions'] },
      rateLimits: {
        default: { windowMs: 60_000, maxRequests: 100 },
        strict: { windowMs: 60_000, maxRequests: 2, paths: ['/api/v1/auth/mfa'], perAccount: false },
      },
    },
  });

  try {
    // Cache hit across different casing
    const r1 = await fetch(`${stack.base}/api/v1/public/bootstrap`, { headers: { 'x-forwarded-for': '198.51.100.2' } });
    assert.equal(r1.headers.get('x-shield-cache'), 'MISS');
    const r2 = await fetch(`${stack.base}/API/V1/PUBLIC/BOOTSTRAP`, { headers: { 'x-forwarded-for': '198.51.100.2' } });
    assert.equal(r2.headers.get('x-shield-cache'), 'HIT', 'uppercase path must hit the same cache entry');
    assert.equal(stack.hits.length, 1, 'upstream should only be called once across casing variants');

    // WAF bodyExemptPaths works case-insensitively
    const sub = await fetch(`${stack.base}/API/v1/Submissions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.2' },
      body: JSON.stringify({ note: 'How UNION SELECT works in SQLi' }),
    });
    assert.equal(sub.status, 200, 'bodyExemptPaths should match case-insensitively');

    // RateLimiter boundary-awareness: /api/v1/auth/mfa-status must NOT hit strict limit for /api/v1/auth/mfa
    for (let i = 0; i < 5; i += 1) {
      const ok = await fetch(`${stack.base}/api/v1/auth/mfa-status`, {
        headers: { 'x-forwarded-for': '198.51.100.3' },
      });
      assert.equal(ok.status, 200, `sibling route /mfa-status must stay in default tier (req ${i + 1})`);
    }
    // Actual strict route /api/v1/auth/mfa enforces limit of 2
    assert.equal((await fetch(`${stack.base}/api/v1/auth/mfa`, { headers: { 'x-forwarded-for': '198.51.100.4' } })).status, 200);
    assert.equal((await fetch(`${stack.base}/api/v1/auth/mfa`, { headers: { 'x-forwarded-for': '198.51.100.4' } })).status, 200);
    assert.equal((await fetch(`${stack.base}/api/v1/auth/mfa`, { headers: { 'x-forwarded-for': '198.51.100.4' } })).status, 429);
  } finally {
    await stack.stop();
  }
});

// 4. IPBlocklist.load() race protection
test('IPBlocklist.load() preserves active local bans whose async DB write is still in flight or failed', async () => {
  let releaseUpsert;
  const backing = new MemoryStorage();
  const slowStorage = {
    mode: 'mysql',
    loadActiveBans: () => backing.loadActiveBans(),
    loadRecentStrikes: (ms) => backing.loadRecentStrikes(ms),
    deleteBan: (ip) => backing.deleteBan(ip),
    logEvent: (e) => backing.logEvent(e),
    upsertBan: (ban) =>
      new Promise((resolve) => {
        releaseUpsert = async () => {
          await backing.upsertBan(ban);
          resolve();
        };
      }),
  };

  const bl = new IPBlocklist(slowStorage);
  bl.block('203.0.113.55', 'waf_sqli');
  assert.equal(bl.isBlocked('203.0.113.55'), true);

  // Sync runs BEFORE upsertBan has committed to DB
  await bl.load();
  assert.equal(bl.isBlocked('203.0.113.55'), true, 'in-flight ban must survive periodic load()');

  // Now commit the DB write and reload again
  await releaseUpsert();
  await bl.load();
  assert.equal(bl.isBlocked('203.0.113.55'), true);

  // Explicit unblock removes both RAM and pending state
  await bl.unblock('203.0.113.55');
  assert.equal(bl.isBlocked('203.0.113.55'), false);
});

// 5. Cache stampede singleflight coalescing
test('singleflight coalesces concurrent cold-cache GETs into one upstream request and never shares private responses', async () => {
  const stack = await startFixture({
    config: {
      cacheRoutes: [
        { prefix: '/api/public/hot', ttlMs: 30_000 },
        { prefix: '/api/public/private-cookie', ttlMs: 30_000 },
      ],
    },
    upstreamHandler(req, res) {
      setTimeout(() => {
        if (req.url === '/api/public/private-cookie') {
          res.writeHead(200, {
            'Content-Type': 'application/json',
            'Set-Cookie': `sid=${Math.random()}`,
          });
          return res.end(JSON.stringify({ secret: Math.random() }));
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ value: 'fresh-data' }));
      }, 120);
    },
  });

  try {
    // Fire 20 simultaneous requests at a cold cacheable route
    const responses = await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        fetch(`${stack.base}/api/public/hot`, { headers: { 'x-forwarded-for': `198.51.100.${10 + i}` } }).then(
          async (r) => ({ status: r.status, cache: r.headers.get('x-shield-cache'), body: await r.json() })
        )
      )
    );
    assert.equal(stack.hits.length, 1, 'only 1 upstream request should fire during a 20-way cache stampede');
    assert.ok(responses.every((r) => r.status === 200 && r.body.value === 'fresh-data'));
    assert.equal(responses.filter((r) => r.cache === 'MISS').length, 1);
    assert.equal(responses.filter((r) => r.cache === 'HIT').length, 19);
    assert.equal(stack.shield.metrics.cacheCoalesced, 19);

    // Non-storable route (Set-Cookie) must NOT share responses between concurrent callers
    const priv = await Promise.all(
      Array.from({ length: 4 }, (_, i) =>
        fetch(`${stack.base}/api/public/private-cookie`, { headers: { 'x-forwarded-for': `198.51.100.${50 + i}` } }).then(
          (r) => r.json()
        )
      )
    );
    const uniqueSecrets = new Set(priv.map((p) => p.secret));
    assert.equal(uniqueSecrets.size, 4, 'non-storable responses must each come from their own upstream call');
  } finally {
    await stack.stop();
  }
});

// 6. Per-route strict.noAccount override
test('strict.paths supports per-route noAccount override alongside global ceiling default', async () => {
  const stack = await startFixture({
    config: {
      rateLimits: {
        default: { windowMs: 60_000, maxRequests: 1000 },
        strict: {
          windowMs: 60_000,
          maxRequests: 2,
          noAccount: 'ceiling',
          ipMaxRequests: 50,
          paths: [
            '/api/v1/auth/login',
            { path: '/api/v1/auth/reset-password', noAccount: 'ip' },
          ],
        },
      },
    },
  });

  try {
    const sendAnon = (p, ip) =>
      fetch(`${stack.base}${p}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-forwarded-for': ip },
        body: JSON.stringify({ code: '123456' }), // no account field
      });

    // Global "ceiling" route allows more than 2 anonymous requests
    for (let i = 0; i < 4; i += 1) {
      assert.equal((await sendAnon('/api/v1/auth/login', '203.0.113.80')).status, 200);
    }

    // Per-route "ip" override throttles anonymous requests after maxRequests (2)
    assert.equal((await sendAnon('/api/v1/auth/reset-password', '203.0.113.81')).status, 200);
    assert.equal((await sendAnon('/api/v1/auth/reset-password', '203.0.113.81')).status, 200);
    assert.equal((await sendAnon('/api/v1/auth/reset-password', '203.0.113.81')).status, 429);
  } finally {
    await stack.stop();
  }
});
