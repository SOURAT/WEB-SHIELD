// tests/web-shield.test.mjs
// Comprehensive unit + end-to-end HTTP integration test suite for web-shield.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

import { LRUCache } from '../modules/cache.js';
import { MemoryStorage, MySQLStorage } from '../modules/storage.js';
import { IPBlocklist } from '../modules/ipBlocklist.js';
import { RateLimiter } from '../modules/rateLimiter.js';
import { BotChallenge } from '../modules/botChallenge.js';
import { WAFGuard } from '../modules/wafGuard.js';
import { createShieldServer } from '../server.js';
import { createDemoUpstream } from '../demo-upstream.js';

function solvePoW(token, difficulty) {
  const prefix = '0'.repeat(difficulty);
  let nonce = 0;
  while (true) {
    const hash = crypto.createHash('sha256').update(`${token}:${nonce}`).digest('hex');
    if (hash.startsWith(prefix)) return nonce;
    nonce += 1;
  }
}

// ---------- Unit Tests ----------

test('LRUCache: handles set/get, LRU eviction, TTL expiry, prefix purge, and stats', async () => {
  const cache = new LRUCache(2);
  cache.set('/api/products?a=1', { body: Buffer.from('one') }, 500);
  cache.set('/api/products?a=2', { body: Buffer.from('two') }, 500);

  assert.equal(cache.get('/api/products?a=1').body.toString(), 'one');

  cache.set('/api/public/about', { body: Buffer.from('three') }, 500);
  assert.equal(cache.get('/api/products?a=2'), null);
  assert.equal(cache.get('/api/products?a=1').body.toString(), 'one');

  const removed = cache.invalidatePrefix('/api/products');
  assert.equal(removed, 1);
  assert.equal(cache.get('/api/products?a=1'), null);
  assert.equal(cache.get('/api/public/about').body.toString(), 'three');

  cache.set('/api/short', { body: Buffer.from('bye') }, 30);
  await delay(50);
  assert.equal(cache.get('/api/short'), null);

  const stats = cache.stats();
  assert.equal(stats.evictions, 1);
  assert.ok(stats.hits >= 3);
  assert.ok(stats.misses >= 3);
});

test('MySQLStorage: uses parameterized queries for bans and security events', async () => {
  const calls = [];
  const mockPool = {
    async execute(sql, params) {
      calls.push({ method: 'execute', sql, params });
      if (sql.trim().startsWith('SELECT') && sql.includes('FROM blocked_ips')) {
        return [[{ ip: '1.2.3.4', reason: 'rate_limit', strikes: 2, blockedAt: 1000, expiresAt: Date.now() + 60_000 }]];
      }
      if (sql.includes('DELETE FROM blocked_ips')) {
        return [{ affectedRows: 1 }];
      }
      return [{ affectedRows: 1 }];
    },
    async query(sql, params) {
      calls.push({ method: 'query', sql, params });
      return [[{ id: 1, ip: '1.2.3.4', path: '/.env', eventType: 'waf_probe', details: 'Rule: scanner_probe', createdAt: new Date() }]];
    },
    async end() {
      calls.push({ method: 'end' });
    },
  };

  const mysqlStore = new MySQLStorage(mockPool);
  const bans = await mysqlStore.loadActiveBans();
  assert.equal(bans.length, 1);
  assert.equal(bans[0].ip, '1.2.3.4');

  await mysqlStore.upsertBan({ ip: '5.6.7.8', reason: 'waf_probe', strikes: 1, expiresAt: Date.now() + 60_000 });
  assert.equal(calls.at(-1).params[0], '5.6.7.8');

  const deleted = await mysqlStore.deleteBan('5.6.7.8');
  assert.equal(deleted, true);

  await mysqlStore.logEvent({ ip: '5.6.7.8', path: '/.env', eventType: 'waf_probe', details: 'test' });
  const events = await mysqlStore.listEvents(10);
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, 'waf_probe');

  await mysqlStore.close();
  assert.equal(calls.at(-1).method, 'end');
});

test('RateLimiter: enforces strict vs default tiers and triggers shouldBan on persistent abuse', () => {
  const limiter = new RateLimiter({
    default: { windowMs: 60_000, maxRequests: 5 },
    strict: { windowMs: 60_000, maxRequests: 2, paths: ['/api/mail', '/api/cloudinary/sign'] },
  });

  try {
    assert.equal(limiter.check('10.0.0.1', '/api/mail').allowed, true);
    assert.equal(limiter.check('10.0.0.1', '/api/mail').allowed, true);
    const r3 = limiter.check('10.0.0.1', '/api/mail');
    assert.equal(r3.allowed, false);
    assert.equal(r3.shouldBan, false);
    assert.equal(r3.tier, 'strict');

    limiter.check('10.0.0.1', '/api/mail');
    const r5 = limiter.check('10.0.0.1', '/api/mail');
    assert.equal(r5.shouldBan, true);

    assert.equal(limiter.check('10.0.0.1', '/api/products').allowed, true);
  } finally {
    limiter.stop();
  }
});

test('BotChallenge: verifies valid PoW, rejects tampered/wrong IP cookies, and checks form honeypot', async () => {
  const bot = new BotChallenge({ secret: 'test-secret-key-123456', difficulty: 2, cookieTtlMs: 60_000 });
  const ip = '203.0.113.10';
  const token = bot.createChallengeToken(ip);
  const nonce = solvePoW(token, 2);

  const cookieVal = bot.verifyChallenge(ip, { token, nonce });
  assert.ok(cookieVal);

  assert.equal(bot.hasValidClearance({ headers: { cookie: `__shield_ok=${encodeURIComponent(cookieVal)}` } }, ip), true);
  assert.equal(bot.hasValidClearance({ headers: { cookie: `__shield_ok=${encodeURIComponent(cookieVal)}` } }, '203.0.113.99'), false);
  assert.equal(bot.verifyChallenge(ip, { token, nonce: nonce + 999999 }), null);

  const formToken = bot.createFormToken();
  assert.equal(bot.isHumanFormSubmission({ formToken, honeypot: 'http://spam.example' }, 0), false);
  assert.equal(bot.isHumanFormSubmission({ formToken, honeypot: '' }, 5000), false);
  await delay(20);
  assert.equal(bot.isHumanFormSubmission({ formToken, honeypot: '' }, 10), true);
});

test('WAFGuard: blocks SQLi & scanner probes without false positives on normal input', () => {
  const waf = new WAFGuard({ enabled: true, strikesBeforeBan: 2 });

  assert.equal(waf.inspect('1.1.1.1', '/api/users', 'name=O%27Brien&note=select%20your%20plan').blocked, false);
  assert.equal(waf.inspect('1.1.1.1', '/api/contact', '', '{"message":"Please order by next week"}').blocked, false);

  const r1 = waf.inspect('2.2.2.2', '/api/products', 'id=1%20UNION%20SELECT%20password%20FROM%20users');
  assert.equal(r1.blocked, true);
  assert.equal(r1.rule, 'sqli_union_select');
  assert.equal(r1.shouldBan, false);

  const r2 = waf.inspect('2.2.2.2', '/.env', '');
  assert.equal(r2.blocked, true);
  assert.equal(r2.rule, 'scanner_probe');
  assert.equal(r2.shouldBan, true);
});

test('IPBlocklist: escalates bans, persists to storage, reloads on boot, and supports manual unblock', async () => {
  const storage = new MemoryStorage();
  const blocklist = new IPBlocklist(storage);

  const ban1 = blocklist.block('198.51.100.5', 'rate_limit');
  assert.equal(ban1.strikes, 1);
  assert.equal(blocklist.isBlocked('198.51.100.5'), true);

  await delay(10);

  const restarted = new IPBlocklist(storage);
  const loadedCount = await restarted.load();
  assert.equal(loadedCount, 1);
  assert.equal(restarted.isBlocked('198.51.100.5'), true);

  const ban2 = restarted.block('198.51.100.5', 'waf_probe');
  assert.equal(ban2.strikes, 2);
  assert.ok(ban2.expiresAt - ban2.blockedAt >= 60 * 60_000 - 1000);

  const removed = await restarted.unblock('198.51.100.5');
  assert.equal(removed, true);
  assert.equal(restarted.isBlocked('198.51.100.5'), false);
});

// ---------- End-to-End Integration Tests ----------

test('End-to-End Gateway: PoW challenge, caching + purge, rate limiting, WAF before PoW, body limit, and Admin API/UI', async () => {
  const upstream = createDemoUpstream();
  await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const upstreamPort = upstream.address().port;

  const storage = new MemoryStorage();
  const shield = await createShieldServer({
    storage,
    env: {
      SHIELD_SECRET: 'e2e-test-secret-0123456789abcdef',
      SHIELD_ADMIN_KEY: 'super-secret-admin',
    },
    config: {
      listenPort: 0,
      upstream: { host: '127.0.0.1', port: upstreamPort },
      trustProxy: true,
      maxBodyBytes: 256,
      maxCacheEntries: 100,
      maxCacheBodyBytes: 65536,
      rateLimits: {
        default: { windowMs: 60_000, maxRequests: 50 },
        strict: { windowMs: 60_000, maxRequests: 2, paths: ['/api/mail', '/api/cloudinary/sign'] },
      },
      cacheRoutes: [{ prefix: '/api/products', ttlMs: 30_000 }],
      botProtection: { enabled: true, powDifficulty: 2, cookieTtlMs: 3_600_000, exemptPaths: ['/health'] },
      waf: { enabled: true, strikesBeforeBan: 2 },
    },
  });

  await new Promise((resolve) => shield.server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${shield.server.address().port}`;

  try {
    // 1. Exempt /health bypasses PoW and proxies cleanly with security headers
    const healthRes = await fetch(`${baseUrl}/health`, { headers: { 'x-forwarded-for': '10.0.1.1' } });
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(healthRes.headers.get('x-frame-options'), 'SAMEORIGIN');

    // 2. Unverified browser gets HTML PoW challenge; unverified API client gets 403
    const apiBlocked = await fetch(`${baseUrl}/api/products`, {
      headers: { 'x-forwarded-for': '10.0.1.2', accept: 'application/json' },
    });
    assert.equal(apiBlocked.status, 403);

    const htmlChal = await fetch(`${baseUrl}/`, {
      headers: { 'x-forwarded-for': '10.0.1.2', accept: 'text/html' },
    });
    assert.equal(htmlChal.status, 200);
    const html = await htmlChal.text();
    const tokenMatch = html.match(/const token = "([^"]+)"/);
    assert.ok(tokenMatch, 'Challenge page must embed signed token');

    const nonce = solvePoW(tokenMatch[1], 2);
    const verifyRes = await fetch(`${baseUrl}/_shield/verify`, {
      method: 'POST',
      headers: { 'x-forwarded-for': '10.0.1.2', 'content-type': 'application/json' },
      body: JSON.stringify({ token: tokenMatch[1], nonce }),
    });
    assert.equal(verifyRes.status, 200);
    const setCookie = verifyRes.headers.get('set-cookie');
    assert.ok(setCookie && setCookie.includes('__shield_ok='));
    const cookieHeader = setCookie.split(';')[0];

    // 3. Caching: 1st GET is MISS, 2nd GET is HIT, then Purge -> MISS
    const p1 = await fetch(`${baseUrl}/api/products`, {
      headers: { 'x-forwarded-for': '10.0.1.2', cookie: cookieHeader },
    });
    assert.equal(p1.status, 200);
    assert.equal(p1.headers.get('x-shield-cache'), 'MISS');
    const data1 = await p1.json();

    const p2 = await fetch(`${baseUrl}/api/products`, {
      headers: { 'x-forwarded-for': '10.0.1.2', cookie: cookieHeader },
    });
    assert.equal(p2.status, 200);
    assert.equal(p2.headers.get('x-shield-cache'), 'HIT');
    const data2 = await p2.json();
    assert.equal(data2.upstreamHitCount, data1.upstreamHitCount);

    const purgeRes = await fetch(`${baseUrl}/_shield/purge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-shield-admin': 'super-secret-admin' },
      body: JSON.stringify({ prefix: '/api/products' }),
    });
    assert.equal(purgeRes.status, 200);

    const p3 = await fetch(`${baseUrl}/api/products`, {
      headers: { 'x-forwarded-for': '10.0.1.2', cookie: cookieHeader },
    });
    assert.equal(p3.headers.get('x-shield-cache'), 'MISS');
    const data3 = await p3.json();
    assert.ok(data3.upstreamHitCount > data1.upstreamHitCount);

    // 4. Payload Too Large (maxBodyBytes: 256)
    const bigRes = await fetch(`${baseUrl}/api/mail`, {
      method: 'POST',
      headers: { 'x-forwarded-for': '10.0.1.2', cookie: cookieHeader, 'content-type': 'application/json' },
      body: JSON.stringify({ text: 'A'.repeat(400) }),
    });
    assert.equal(bigRes.status, 413);

    // 5. Strict rate limit on /api/cloudinary/sign (limit 2, auto-ban > 4)
    const rlIp = '10.0.1.50';
    const rlToken = shield.botChallenge.createChallengeToken(rlIp);
    const rlCookie = `__shield_ok=${encodeURIComponent(
      shield.botChallenge.verifyChallenge(rlIp, { token: rlToken, nonce: solvePoW(rlToken, 2) })
    )}`;

    for (let i = 1; i <= 2; i++) {
      const r = await fetch(`${baseUrl}/api/cloudinary/sign`, {
        method: 'POST',
        headers: { 'x-forwarded-for': rlIp, cookie: rlCookie },
      });
      assert.equal(r.status, 200);
    }
    const r3 = await fetch(`${baseUrl}/api/cloudinary/sign`, {
      method: 'POST',
      headers: { 'x-forwarded-for': rlIp, cookie: rlCookie },
    });
    assert.equal(r3.status, 429);

    await fetch(`${baseUrl}/api/cloudinary/sign`, { method: 'POST', headers: { 'x-forwarded-for': rlIp, cookie: rlCookie } });
    await fetch(`${baseUrl}/api/cloudinary/sign`, { method: 'POST', headers: { 'x-forwarded-for': rlIp, cookie: rlCookie } });

    const rBanned = await fetch(`${baseUrl}/health`, { headers: { 'x-forwarded-for': rlIp } });
    assert.equal(rBanned.status, 403);

    // 6. Admin API auth + unbanning the auto-banned IP
    const unauth = await fetch(`${baseUrl}/_shield/api/stats`);
    assert.equal(unauth.status, 401);

    const unbanRes = await fetch(`${baseUrl}/_shield/api/blocked/${encodeURIComponent(rlIp)}`, {
      method: 'DELETE',
      headers: { 'x-shield-admin': 'super-secret-admin' },
    });
    assert.equal(unbanRes.status, 200);
    const unbanBody = await unbanRes.json();
    assert.equal(unbanBody.removed, true);

    const rAfterUnban = await fetch(`${baseUrl}/health`, { headers: { 'x-forwarded-for': rlIp } });
    assert.equal(rAfterUnban.status, 200);

    // 7. Scanner hitting /.env even WITHOUT a cookie is caught by WAF immediately (not served PoW) and auto-banned on strike 2
    const wafIp = '10.0.1.77';
    const sqli1 = await fetch(`${baseUrl}/api/products?id=1%20UNION%20SELECT%201,2,3`, {
      headers: { 'x-forwarded-for': wafIp, accept: 'text/html' },
    });
    assert.equal(sqli1.status, 403);
    const sqli2 = await fetch(`${baseUrl}/.env`, {
      headers: { 'x-forwarded-for': wafIp, accept: 'text/html' },
    });
    assert.equal(sqli2.status, 403);
    assert.equal(shield.blocklist.isBlocked(wafIp), true);

    // 8. Admin UI HTML serves 200 and stats/events reflect activity
    const uiRes = await fetch(`${baseUrl}/_shield/ui`);
    assert.equal(uiRes.status, 200);
    const uiHtml = await uiRes.text();
    assert.ok(uiHtml.includes('Web-Shield Admin'));

    const statsRes = await fetch(`${baseUrl}/_shield/api/stats`, {
      headers: { 'x-shield-admin': 'super-secret-admin' },
    });
    const stats = await statsRes.json();
    assert.ok(stats.requests.wafBlocked >= 2);
    assert.ok(stats.requests.rateLimited >= 1);
    assert.ok(stats.cache.hits >= 1);
  } finally {
    await shield.close();
    await new Promise((resolve) => upstream.close(resolve));
  }
});

// ---------- Security Regression Tests ----------

test('Regression: IPBlocklist escalates 15m -> 1h -> 24h across expired bans and persists strike history across reload', async () => {
  const storage = new MemoryStorage();
  const blocklist = new IPBlocklist(storage);
  const ip = '198.51.100.42';

  // Strike 1: 15 minutes
  const b1 = blocklist.block(ip, 'rate_limit_default');
  assert.equal(b1.strikes, 1);
  assert.equal(b1.expiresAt - b1.blockedAt, 15 * 60_000);

  // Expire Strike 1 and simulate a normal request hitting isBlocked()
  blocklist.map.get(ip).expiresAt = Date.now() - 1000;
  assert.equal(blocklist.isBlocked(ip), false);

  // Strike 2: must escalate to 1 hour
  const b2 = blocklist.block(ip, 'rate_limit_default');
  assert.equal(b2.strikes, 2);
  assert.equal(b2.expiresAt - b2.blockedAt, 60 * 60_000);

  // Expire Strike 2 and reload into a fresh IPBlocklist instance
  await delay(10);
  storage.bans.get(ip).expiresAt = Date.now() - 1000;
  const restarted = new IPBlocklist(storage);
  await restarted.load();
  assert.equal(restarted.isBlocked(ip), false);

  // Strike 3: must escalate to 24 hours
  const b3 = restarted.block(ip, 'rate_limit_default');
  assert.equal(b3.strikes, 3);
  assert.equal(b3.expiresAt - b3.blockedAt, 24 * 60 * 60_000);

  // Manual unblock resets strikes
  await restarted.unblock(ip);
  const bReset = restarted.block(ip, 'rate_limit_default');
  assert.equal(bReset.strikes, 1);
});

test('Regression: WAFGuard catches URL-encoded POST bodies (+ and %20), double-encoded traversal, and raw paths', () => {
  const waf = new WAFGuard({ enabled: true, strikesBeforeBan: 3 });

  assert.equal(waf.inspect('3.3.3.3', '', '', 'q=1%20UNION%20SELECT%20password%20FROM%20users').blocked, true);
  assert.equal(waf.inspect('3.3.3.4', '', '', 'q=1+UNION+SELECT+password+FROM+users').blocked, true);
  assert.equal(waf.inspect('3.3.3.5', '/%252e%252e/%252e%252e/secret', '', '').blocked, true);
  assert.equal(waf.inspect('3.3.3.6', '/a/b/../../secret', '', '', ['/secret']).blocked, true);
  assert.equal(waf.inspect('3.3.3.7', '/foo/../.env', '', '', ['/.env']).blocked, true);
});

test('Regression E2E: Proxy enforces form-spam rejection, blocks raw ../../ and URL-encoded SQLi bodies, and rate-limits shield visitor endpoints', async () => {
  const http = await import('node:http');
  const net = await import('node:net');

  const upstream = http.createServer((req, res) => {
    if (req.url === '/api/products/stream-large') {
      res.writeHead(200, { 'Content-Type': 'text/plain' }); // chunked, no content-length
      res.write('A'.repeat(600));
      res.write('B'.repeat(600));
      return res.end();
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, url: req.url }));
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const upstreamPort = upstream.address().port;

  const storage = new MemoryStorage();
  const shield = await createShieldServer({
    storage,
    env: { SHIELD_SECRET: 'regression-secret-key-0123456789', SHIELD_ADMIN_KEY: 'reg-admin' },
    config: {
      listenPort: 0,
      upstream: { host: '127.0.0.1', port: upstreamPort },
      trustProxy: true,
      maxBodyBytes: 65536,
      maxCacheEntries: 50,
      maxCacheBodyBytes: 1024,
      rateLimits: {
        default: { windowMs: 60_000, maxRequests: 10 },
        strict: { windowMs: 60_000, maxRequests: 3, paths: ['/api/contact'] },
      },
      cacheRoutes: [{ prefix: '/api/products', ttlMs: 30_000 }],
      botProtection: {
        enabled: true,
        powDifficulty: 2,
        cookieTtlMs: 3_600_000,
        exemptPaths: ['/health'],
        formPaths: ['/api/contact'],
        formMinMs: 50,
      },
      waf: { enabled: true, strikesBeforeBan: 2 },
    },
  });
  await new Promise((r) => shield.server.listen(0, '127.0.0.1', r));
  const shieldPort = shield.server.address().port;
  const baseUrl = `http://127.0.0.1:${shieldPort}`;

  function getCookie(ip) {
    const token = shield.botChallenge.createChallengeToken(ip);
    const val = shield.botChallenge.verifyChallenge(ip, { token, nonce: solvePoW(token, 2) });
    return `__shield_ok=${encodeURIComponent(val)}`;
  }

  try {
    // 1. Proxy auto-rejects spam form submission (honeypot filled & instant submit & missing token on formPaths)
    const ip1 = '10.10.0.1';
    const c1 = getCookie(ip1);
    const { formToken } = await (await fetch(`${baseUrl}/_shield/form-token`, { headers: { 'x-forwarded-for': ip1 } })).json();

    const rSpam1 = await fetch(`${baseUrl}/api/contact`, {
      method: 'POST',
      headers: { 'x-forwarded-for': ip1, cookie: c1, 'content-type': 'application/json' },
      body: JSON.stringify({ formToken, honeypot: 'http://spam.example', msg: 'hi' }),
    });
    assert.equal(rSpam1.status, 403);

    const rSpam2 = await fetch(`${baseUrl}/api/contact`, {
      method: 'POST',
      headers: { 'x-forwarded-for': ip1, cookie: c1, 'content-type': 'application/json' },
      body: JSON.stringify({ msg: 'missing token on protected form path' }),
    });
    assert.equal(rSpam2.status, 403);

    await delay(70);
    const rValid = await fetch(`${baseUrl}/api/contact`, {
      method: 'POST',
      headers: { 'x-forwarded-for': ip1, cookie: c1, 'content-type': 'application/json' },
      body: JSON.stringify({ formToken, honeypot: '', msg: 'legitimate message' }),
    });
    assert.equal(rValid.status, 200);

    // 2. Raw unencoded ../../ blocked with 403
    const ip2 = '10.10.0.2';
    const c2 = getCookie(ip2);
    const rawResp = await new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: '127.0.0.1', port: shieldPort }, () => {
        sock.write(`GET /a/b/../../secret HTTP/1.1\r\nHost: 127.0.0.1:${shieldPort}\r\nX-Forwarded-For: ${ip2}\r\nCookie: ${c2}\r\nConnection: close\r\n\r\n`);
      });
      let out = '';
      sock.on('data', (d) => (out += d.toString('utf8')));
      sock.on('end', () => resolve(out));
      sock.on('error', reject);
    });
    assert.ok(rawResp.startsWith('HTTP/1.1 403'), `Expected 403 on raw traversal, got ${rawResp.split('\r\n')[0]}`);

    // 3. URL-encoded form body SQLi blocked with 403
    const ip3 = '10.10.0.3';
    const c3 = getCookie(ip3);
    const rEncodedSqli = await fetch(`${baseUrl}/api/search`, {
      method: 'POST',
      headers: { 'x-forwarded-for': ip3, cookie: c3, 'content-type': 'application/x-www-form-urlencoded' },
      body: 'q=1%20UNION%20SELECT%20password%20FROM%20users',
    });
    assert.equal(rEncodedSqli.status, 403);

    // 4. Chunked oversized cacheable upstream response streams cleanly and is NOT cached
    const ip4 = '10.10.0.4';
    const c4 = getCookie(ip4);
    const streamRes1 = await fetch(`${baseUrl}/api/products/stream-large`, { headers: { 'x-forwarded-for': ip4, cookie: c4 } });
    assert.equal(streamRes1.status, 200);
    assert.equal(streamRes1.headers.get('x-shield-cache'), 'MISS');
    assert.equal((await streamRes1.text()).length, 1200);
    const streamRes2 = await fetch(`${baseUrl}/api/products/stream-large`, { headers: { 'x-forwarded-for': ip4, cookie: c4 } });
    assert.equal(streamRes2.headers.get('x-shield-cache'), 'MISS');

    // 5. Banned IP cannot access /_shield/form-token
    const ip5 = '10.10.0.5';
    shield.blocklist.block(ip5, 'manual_ban');
    const rBannedToken = await fetch(`${baseUrl}/_shield/form-token`, { headers: { 'x-forwarded-for': ip5 } });
    assert.equal(rBannedToken.status, 403);
  } finally {
    await shield.close();
    await new Promise((r) => upstream.close(r));
  }
});

test('Regression: WAFGuard catches single/non-adjacent traversal and malformed-% SQLi without breaking benign ellipsis', () => {
  const waf = new WAFGuard({ enabled: true, strikesBeforeBan: 10 });

  // Single-level & non-adjacent traversal (raw, URL-encoded, double-encoded)
  assert.equal(waf.inspect('4.4.4.1', '/api/../secret').blocked, true);
  assert.equal(waf.inspect('4.4.4.2', '/%2e%2e/secret').blocked, true);
  assert.equal(waf.inspect('4.4.4.3', '/%252e%252e/secret').blocked, true);
  assert.equal(waf.inspect('4.4.4.4', '/a/../b/../secret').blocked, true);

  // Stray invalid '%' must not disable percent-decoding of SQLi payloads
  assert.equal(waf.inspect('4.4.4.5', '/api/search', '', 'x=%&q=1%20UNION%20SELECT%201').blocked, true);
  assert.equal(waf.inspect('4.4.4.6', '/api/search', '', 'x=%&q=1%2520UNION%2520SELECT%25201').blocked, true);

  // Benign ellipsis and dots in normal text must not trigger false positives
  assert.equal(waf.inspect('4.4.4.7', '/api/notes', 'q=wait...%20what', '{"msg":"file..txt and ...hello"}').blocked, false);
});

test('Regression: RateLimiter enforces strict tier case-insensitively', () => {
  const limiter = new RateLimiter({
    default: { windowMs: 60_000, maxRequests: 50 },
    strict: { windowMs: 60_000, maxRequests: 2, paths: ['/api/auth', '/api/mail'] },
  });
  try {
    assert.equal(limiter.check('10.20.0.1', '/API/AUTH').tier, 'strict');
    assert.equal(limiter.check('10.20.0.1', '/api/Auth/login').tier, 'strict');
    const r3 = limiter.check('10.20.0.1', '/API/AUTH');
    assert.equal(r3.tier, 'strict');
    assert.equal(r3.allowed, false);
  } finally {
    limiter.stop();
  }
});
