// tests/fixes.test.mjs
// Regression tests for the three previously "not fixed" items:
//   1. WebSocket / Socket.IO passthrough
//   2. Crawlers & webhooks vs. the PoW gate (verified-crawler exemption, webhook path rules)
//   3. Shared IPs: strict-tier limits per ACCOUNT instead of per IP

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';

import { createShieldServer } from '../server.js';
import { MemoryStorage } from '../modules/storage.js';
import { RateLimiter } from '../modules/rateLimiter.js';
import { CrawlerVerifier } from '../modules/crawlerVerifier.js';
import { extractAccountKey } from '../modules/accountKey.js';

const ADMIN = 'fixes-admin-key-0123456789';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function solvePoW(token, difficulty) {
  const prefix = '0'.repeat(difficulty);
  for (let nonce = 0; ; nonce += 1) {
    if (crypto.createHash('sha256').update(`${token}:${nonce}`).digest('hex').startsWith(prefix)) return nonce;
  }
}

function clearanceCookie(shield, ip, difficulty = 1) {
  const token = shield.botChallenge.createChallengeToken(ip);
  const nonce = solvePoW(token, difficulty);
  const value = shield.botChallenge.verifyChallenge(ip, { token, nonce });
  return `__shield_ok=${encodeURIComponent(value)}`;
}

async function startStack({ config = {}, dnsResolver, upstreamHandler, onUpgrade } = {}) {
  const sockets = new Set();
  const upstream = http.createServer(
    upstreamHandler ??
      ((req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, path: req.url, xff: req.headers['x-forwarded-for'] ?? null }));
      })
  );
  upstream.on('connection', (s) => {
    sockets.add(s);
    s.on('close', () => sockets.delete(s));
  });
  upstream.on('upgrade', (req, socket) => {
    onUpgrade?.(req);
    const accept = crypto.createHash('sha1').update(req.headers['sec-websocket-key'] + GUID).digest('base64');
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    socket.on('data', (d) => socket.write(Buffer.concat([Buffer.from('echo:'), d])));
    socket.on('error', () => {});
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));

  const { rateLimits, botProtection, ...rest } = config;
  const shield = await createShieldServer({
    storage: new MemoryStorage(),
    dnsResolver,
    env: { SHIELD_SECRET: 'fixes-test-secret-0123456789abcdef', SHIELD_ADMIN_KEY: ADMIN },
    config: {
      listenPort: 0,
      upstream: { host: '127.0.0.1', port: upstream.address().port },
      trustProxy: true,
      maxBodyBytes: 65536,
      maxCacheEntries: 50,
      rateLimits: {
        default: { windowMs: 60_000, maxRequests: 10_000 },
        strict: { windowMs: 60_000, maxRequests: 10_000, paths: [] },
        ...rateLimits,
      },
      cacheRoutes: [],
      botProtection: { enabled: false, powDifficulty: 1, ...botProtection },
      waf: { enabled: true, strikesBeforeBan: 3 },
      ...rest,
    },
  });
  await new Promise((r) => shield.server.listen(0, '127.0.0.1', r));
  const port = shield.server.address().port;
  return {
    port,
    base: `http://127.0.0.1:${port}`,
    shield,
    upstream,
    async stop() {
      await shield.close();
      for (const s of sockets) s.destroy();
      await new Promise((r) => upstream.close(r));
    },
  };
}

// Minimal raw WebSocket handshake client (no external dependency).
function wsConnect(port, { path = '/socket.io/?EIO=4&transport=websocket', headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1');
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('ws handshake timeout'));
    }, 4000);
    socket.on('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    socket.on('data', function onData(chunk) {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf('\r\n\r\n');
      if (end === -1) return;
      socket.off('data', onData);
      clearTimeout(timer);
      const headText = buf.subarray(0, end).toString();
      const status = Number(headText.split(' ')[1]);
      const rest = buf.subarray(end + 4);
      resolve({ status, headText, socket, rest, body: rest.toString() });
    });
    const h = {
      Host: '127.0.0.1',
      Upgrade: 'websocket',
      Connection: 'Upgrade',
      'Sec-WebSocket-Key': crypto.randomBytes(16).toString('base64'),
      'Sec-WebSocket-Version': '13',
      ...headers,
    };
    socket.write(
      `GET ${path} HTTP/1.1\r\n${Object.entries(h)
        .map(([k, v]) => `${k}: ${v}`)
        .join('\r\n')}\r\n\r\n`
    );
  });
}

function nextData(socket) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('no data')), 3000);
    socket.once('data', (d) => {
      clearTimeout(t);
      resolve(d.toString());
    });
  });
}

// ============================================================ 1. WebSocket passthrough

test('websocket: handshake is tunnelled, bytes flow both ways, spoofed X-Forwarded-For is replaced', async () => {
  let seen = null;
  const stack = await startStack({ onUpgrade: (req) => (seen = req.headers) });
  try {
    const r = await wsConnect(stack.port, { headers: { 'X-Forwarded-For': '6.6.6.6, 203.0.113.9' } });
    assert.equal(r.status, 101);
    assert.match(r.headText, /sec-websocket-accept/i);
    r.socket.write('hello');
    assert.equal(await nextData(r.socket), 'echo:hello');
    assert.equal(seen['x-forwarded-for'], '203.0.113.9', 'upstream sees the resolved client IP only');
    assert.equal(seen.upgrade.toLowerCase(), 'websocket');
    assert.equal(stack.shield.wsProxy.active, 1);
    r.socket.destroy();
    await sleep(450);
    assert.equal(stack.shield.wsProxy.active, 0, 'tunnel bookkeeping is released on close');
    assert.equal(stack.shield.metrics.wsProxied, 1);
  } finally {
    await stack.stop();
  }
});

test('websocket: blocked IPs, WAF probes, non-websocket upgrades and operator paths are rejected', async () => {
  const stack = await startStack();
  try {
    stack.shield.blocklist.block('198.51.100.1', 'test');
    const blocked = await wsConnect(stack.port, { headers: { 'X-Forwarded-For': '198.51.100.1' } });
    assert.equal(blocked.status, 403);

    const waf = await wsConnect(stack.port, { path: '/socket.io/?q=1%20union%20select%20password', headers: { 'X-Forwarded-For': '198.51.100.2' } });
    assert.equal(waf.status, 403);

    const h2c = await wsConnect(stack.port, { headers: { Upgrade: 'h2c', 'X-Forwarded-For': '198.51.100.3' } });
    assert.equal(h2c.status, 400);

    const admin = await wsConnect(stack.port, { path: '/_shield/api/stats', headers: { 'X-Forwarded-For': '198.51.100.4' } });
    assert.equal(admin.status, 403);
    assert.ok(stack.shield.metrics.wsRejected >= 4);
  } finally {
    await stack.stop();
  }
});

test('websocket: PoW clearance cookie is required when bot protection is on', async () => {
  const stack = await startStack({ config: { botProtection: { enabled: true, powDifficulty: 1, exemptPaths: ['/health'] } } });
  try {
    const ip = '198.51.100.20';
    const denied = await wsConnect(stack.port, { headers: { 'X-Forwarded-For': ip } });
    assert.equal(denied.status, 403);

    const ok = await wsConnect(stack.port, { headers: { 'X-Forwarded-For': ip, Cookie: clearanceCookie(stack.shield, ip) } });
    assert.equal(ok.status, 101);
    ok.socket.destroy();

    const wrongIp = await wsConnect(stack.port, { headers: { 'X-Forwarded-For': '198.51.100.21', Cookie: clearanceCookie(stack.shield, ip) } });
    assert.equal(wrongIp.status, 403, 'cookie is bound to the IP that earned it');
  } finally {
    await stack.stop();
  }
});

test('websocket: per-IP concurrency cap, rate limit and origin allow-list', async () => {
  const stack = await startStack({
    config: {
      websocket: { maxPerIp: 1, allowedOrigins: ['https://app.example.com'] },
      rateLimits: { default: { windowMs: 60_000, maxRequests: 4 } },
    },
  });
  try {
    const ip = '198.51.100.30';
    const first = await wsConnect(stack.port, { headers: { 'X-Forwarded-For': ip, Origin: 'https://app.example.com' } });
    assert.equal(first.status, 101);

    const second = await wsConnect(stack.port, { headers: { 'X-Forwarded-For': ip, Origin: 'https://app.example.com' } });
    assert.equal(second.status, 429, 'second concurrent socket from the same IP is refused');

    first.socket.destroy();
    await sleep(450);
    const third = await wsConnect(stack.port, { headers: { 'X-Forwarded-For': ip, Origin: 'https://app.example.com' } });
    assert.equal(third.status, 101, 'slot is freed when the first socket closes');
    third.socket.destroy();

    const badOrigin = await wsConnect(stack.port, { headers: { 'X-Forwarded-For': '198.51.100.31', Origin: 'https://evil.example' } });
    assert.equal(badOrigin.status, 403);

    const rlIp = '198.51.100.32';
    const statuses = [];
    for (let i = 0; i < 6; i += 1) {
      const r = await wsConnect(stack.port, { headers: { 'X-Forwarded-For': rlIp, Origin: 'https://app.example.com' } });
      statuses.push(r.status);
      r.socket.destroy();
      await sleep(30);
    }
    assert.ok(statuses.includes(429), `handshakes are rate limited (got ${statuses.join(',')})`);
  } finally {
    await stack.stop();
  }
});

test('websocket: unreachable upstream gives 502 and shield.close() tears down live tunnels', async () => {
  const dead = await startStack();
  const deadPort = dead.upstream.address().port;
  await new Promise((r) => dead.upstream.close(r)); // keep shield, kill upstream
  try {
    const r = await wsConnect(dead.port);
    assert.equal(r.status, 502);
  } finally {
    await dead.shield.close();
  }

  const live = await startStack();
  const r = await wsConnect(live.port);
  assert.equal(r.status, 101);
  const closed = new Promise((resolve) => r.socket.once('close', resolve));
  const started = Date.now();
  await live.stop();
  await closed;
  assert.ok(Date.now() - started < 3000, 'close() does not hang on open WebSockets');
  assert.ok(deadPort > 0);
});

test('websocket: can be disabled with websocket.enabled=false', async () => {
  const stack = await startStack({ config: { websocket: { enabled: false } } });
  try {
    assert.equal((await wsConnect(stack.port)).status, 501);
  } finally {
    await stack.stop();
  }
});

// ============================================================ 2. Crawlers & webhooks

function fakeResolver() {
  const ptr = {
    '66.249.66.1': ['crawl-66-249-66-1.googlebot.com'],
    '40.77.167.1': ['msnbot-40-77-167-1.search.msn.com'],
    '203.0.113.50': ['host.attacker.example'],
    '203.0.113.51': ['crawl.googlebot.com.evil.net'],
    '203.0.113.52': ['evilgooglebot.com'],
    '203.0.113.53': ['fake.googlebot.com'], // right domain, but forward DNS does not point back
  };
  const a = {
    'crawl-66-249-66-1.googlebot.com': ['66.249.66.1'],
    'msnbot-40-77-167-1.search.msn.com': ['40.77.167.1'],
    'fake.googlebot.com': ['9.9.9.9'],
    'evilgooglebot.com': ['203.0.113.52'],
    'crawl.googlebot.com.evil.net': ['203.0.113.51'],
  };
  const calls = { reverse: 0, forward: 0 };
  return {
    calls,
    reverse: async (ip) => {
      calls.reverse += 1;
      if (!ptr[ip]) throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
      return ptr[ip];
    },
    resolve4: async (host) => {
      calls.forward += 1;
      if (!a[host]) throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' });
      return a[host];
    },
    resolve6: async () => {
      throw Object.assign(new Error('ENODATA'), { code: 'ENODATA' });
    },
  };
}

const GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
const BINGBOT = 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)';

test('CrawlerVerifier: forward-confirmed reverse DNS, dot-anchored suffixes, caching, no DNS for non-bot UAs', async () => {
  const resolver = fakeResolver();
  const v = new CrawlerVerifier({ resolver });

  assert.equal(await v.verify('66.249.66.1', GOOGLEBOT), 'googlebot');
  assert.equal(await v.verify('40.77.167.1', BINGBOT), 'bingbot');
  assert.equal(await v.verify('66.249.66.1', BINGBOT), null, 'a Googlebot IP cannot pass as bingbot');
  assert.equal(await v.verify('203.0.113.50', GOOGLEBOT), null, 'PTR outside the official domain');
  assert.equal(await v.verify('203.0.113.51', GOOGLEBOT), null, 'googlebot.com.evil.net is not googlebot.com');
  assert.equal(await v.verify('203.0.113.52', GOOGLEBOT), null, 'evilgooglebot.com is not a subdomain of googlebot.com');
  assert.equal(await v.verify('203.0.113.53', GOOGLEBOT), null, 'forward DNS must map back to the same IP');
  assert.equal(await v.verify('192.0.2.77', GOOGLEBOT), null, 'no PTR record');

  const before = resolver.calls.reverse;
  assert.equal(await v.verify('66.249.66.1', GOOGLEBOT), 'googlebot');
  assert.equal(await v.verify('203.0.113.50', GOOGLEBOT), null);
  assert.equal(resolver.calls.reverse, before, 'positive and negative results are cached');

  const noBot = resolver.calls.reverse;
  assert.equal(await v.verify('66.249.66.1', 'Mozilla/5.0 Chrome/120'), null);
  assert.equal(await v.verify('66.249.66.1', undefined), null);
  assert.equal(resolver.calls.reverse, noBot, 'no DNS lookups unless the UA claims to be a known crawler');

  assert.equal(await new CrawlerVerifier({ resolver, enabled: false }).verify('66.249.66.1', GOOGLEBOT), null);
  assert.equal(await new CrawlerVerifier({ resolver, allow: ['bingbot'] }).verify('66.249.66.1', GOOGLEBOT), null, 'allow-list narrows the crawlers');
});

test('CrawlerVerifier: slow DNS times out and a flood of lookups fails closed', async () => {
  const slow = {
    reverse: () => new Promise((r) => setTimeout(() => r(['crawl.googlebot.com']), 400)),
    resolve4: async () => ['66.249.66.1'],
    resolve6: async () => [],
  };
  const timeoutV = new CrawlerVerifier({ resolver: slow, lookupTimeoutMs: 200 });
  assert.equal(await timeoutV.verify('66.249.66.1', GOOGLEBOT), null);

  const busyV = new CrawlerVerifier({ resolver: slow, maxPending: 1, lookupTimeoutMs: 1000 });
  const [a, b] = await Promise.all([busyV.verify('66.249.66.2', GOOGLEBOT), busyV.verify('66.249.66.3', GOOGLEBOT)]);
  assert.equal(b, null, 'second concurrent lookup is refused while the resolver is saturated');
  assert.equal(busyV.stats.skippedBusy, 1);
  assert.ok(a === null || a === 'googlebot');
});

test('gateway: verified Googlebot skips the PoW gate; spoofed UAs, lookalike hosts and normal clients do not', async () => {
  const resolver = fakeResolver();
  const stack = await startStack({
    dnsResolver: resolver,
    config: { botProtection: { enabled: true, powDifficulty: 1, exemptPaths: [] } },
  });
  const get = (ip, ua, path = '/page', accept = '*/*') =>
    fetch(`${stack.base}${path}`, { headers: { 'x-forwarded-for': ip, 'user-agent': ua, accept } });
  try {
    const good = await get('66.249.66.1', GOOGLEBOT);
    assert.equal(good.status, 200);
    assert.equal((await good.json()).ok, true);

    const goodHtml = await get('66.249.66.1', GOOGLEBOT, '/page', 'text/html');
    assert.ok(!(await goodHtml.text()).includes('Verifying your browser'), 'crawler is proxied, not shown the challenge page');

    assert.equal((await get('203.0.113.50', GOOGLEBOT)).status, 403, 'spoofed UA from a random host');
    assert.equal((await get('203.0.113.51', GOOGLEBOT)).status, 403);
    assert.equal((await get('203.0.113.52', GOOGLEBOT)).status, 403);
    assert.equal((await get('203.0.113.53', GOOGLEBOT)).status, 403);

    const reverseBefore = resolver.calls.reverse;
    assert.equal((await get('66.249.66.1', 'Mozilla/5.0 Chrome/120')).status, 403, 'real Google IP with a browser UA still gets the gate');
    assert.equal(resolver.calls.reverse, reverseBefore);

    // Verified crawlers are exempt from PoW only: the WAF still applies.
    assert.equal((await get('66.249.66.1', GOOGLEBOT, '/.env')).status, 403);
    assert.ok(stack.shield.metrics.crawlersVerified >= 2);
  } finally {
    await stack.stop();
  }
});

test('gateway: verified crawlers are still rate limited and blockable', async () => {
  const stack = await startStack({
    dnsResolver: fakeResolver(),
    config: {
      botProtection: { enabled: true, powDifficulty: 1 },
      rateLimits: { default: { windowMs: 60_000, maxRequests: 3 } },
    },
  });
  try {
    const hit = () => fetch(`${stack.base}/page`, { headers: { 'x-forwarded-for': '66.249.66.1', 'user-agent': GOOGLEBOT } });
    const statuses = [];
    for (let i = 0; i < 5; i += 1) statuses.push((await hit()).status);
    assert.deepEqual(statuses.slice(0, 3), [200, 200, 200]);
    assert.equal(statuses[3], 429);

    stack.shield.blocklist.block('40.77.167.1', 'manual');
    const blocked = await fetch(`${stack.base}/page`, { headers: { 'x-forwarded-for': '40.77.167.1', 'user-agent': BINGBOT } });
    assert.equal(blocked.status, 403);
  } finally {
    await stack.stop();
  }
});

test('gateway: webhookPaths exempt only the configured path/method/header/source range from PoW', async () => {
  const stack = await startStack({
    config: {
      botProtection: {
        enabled: true,
        powDifficulty: 1,
        webhookPaths: [
          { path: '/api/webhooks/stripe', requireHeader: 'Stripe-Signature', allowedCidrs: ['198.51.100.0/24'] },
          '/api/webhooks/github',
        ],
      },
    },
  });
  const post = (path, ip, headers = {}, method = 'POST') =>
    fetch(`${stack.base}${path}`, {
      method,
      headers: { 'x-forwarded-for': ip, 'content-type': 'application/json', ...headers },
      body: method === 'GET' ? undefined : '{"event":"ping"}',
    });
  try {
    assert.equal((await post('/api/webhooks/stripe', '198.51.100.7', { 'stripe-signature': 't=1,v1=abc' })).status, 200);
    assert.equal((await post('/api/webhooks/stripe', '198.51.100.7')).status, 403, 'missing signature header');
    assert.equal((await post('/api/webhooks/stripe', '203.0.113.9', { 'stripe-signature': 'x' })).status, 403, 'outside allowed CIDR');
    assert.equal((await post('/api/webhooks/stripe', '198.51.100.7', { 'stripe-signature': 'x' }, 'GET')).status, 403, 'GET is not a webhook');
    assert.equal((await post('/api/webhooks/stripe-evil', '198.51.100.7', { 'stripe-signature': 'x' })).status, 403, 'path boundary');
    assert.equal((await post('/api/webhooks/github', '192.0.2.44')).status, 200, 'string rule = any source, POST only');
    assert.equal(stack.shield.metrics.webhooksExempted, 2);
  } finally {
    await stack.stop();
  }
});

// ============================================================ 3. Shared IPs: per-account strict tier

const STRICT = { windowMs: 60_000, maxRequests: 3, paths: ['/api/auth'] };
const login = (base, ip, body, headers = {}) =>
  fetch(`${base}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-forwarded-for': ip, ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });

test('shared IP: one account\'s failed logins throttle that account only, never the IP', async () => {
  const stack = await startStack({ config: { rateLimits: { strict: STRICT } } });
  const college = '10.1.1.1';
  try {
    for (let i = 0; i < 3; i += 1) assert.equal((await login(stack.base, college, { email: 'victim@college.edu', password: 'x' })).status, 200);
    assert.equal((await login(stack.base, college, { email: 'victim@college.edu', password: 'x' })).status, 429);

    // Far beyond the old ">2x limit => IP ban" threshold.
    for (let i = 0; i < 40; i += 1) {
      const r = await login(stack.base, college, { email: 'victim@college.edu', password: 'x' });
      assert.equal(r.status, 429, 'always throttled, never escalated to a 403 IP ban');
    }
    assert.equal(stack.shield.blocklist.isBlocked(college), false, 'shared IP is NOT banned');

    // Everybody else behind the same IP is unaffected.
    assert.equal((await login(stack.base, college, { email: 'other@college.edu', password: 'y' })).status, 200);
    assert.equal((await fetch(`${stack.base}/api/products`, { headers: { 'x-forwarded-for': college } })).status, 200);

    assert.ok(stack.shield.metrics.accountRateLimited >= 41);
  } finally {
    await stack.stop();
  }
});

test('shared IP: the account key is case-insensitive, format-independent and follows the account across IPs', async () => {
  const stack = await startStack({ config: { rateLimits: { strict: STRICT } } });
  try {
    for (let i = 0; i < 3; i += 1) await login(stack.base, '10.1.2.1', { email: 'Target@Example.com' });

    assert.equal((await login(stack.base, '10.1.2.1', { email: ' target@example.COM ' })).status, 429, 'case/whitespace');
    assert.equal((await login(stack.base, '10.9.9.9', { email: 'target@example.com' })).status, 429, 'rotating IPs does not reset the account budget');
    assert.equal((await login(stack.base, '10.1.2.2', { user: { email: 'target@example.com' } })).status, 429, 'nested JSON');
    assert.equal(
      (await login(stack.base, '10.1.2.3', 'email=target%40example.com&password=z', { 'content-type': 'application/x-www-form-urlencoded' })).status,
      429,
      'urlencoded form'
    );
    const basic = Buffer.from('target@example.com:pw').toString('base64');
    assert.equal((await login(stack.base, '10.1.2.4', '{}', { authorization: `Basic ${basic}` })).status, 429, 'HTTP Basic username');
    assert.equal((await login(stack.base, '10.1.2.5', { email: 'someone-else@example.com' })).status, 200);
  } finally {
    await stack.stop();
  }
});

test('shared IP: the per-IP ceiling only throttles (no ban) unless strict.ipBan is enabled', async () => {
  const stack = await startStack({ config: { rateLimits: { strict: { ...STRICT, ipMaxRequests: 6 } } } });
  const ip = '10.2.0.1';
  try {
    const statuses = [];
    for (let i = 0; i < 12; i += 1) statuses.push((await login(stack.base, ip, { email: `user${i}@college.edu` })).status);
    assert.deepEqual(statuses.slice(0, 6), [200, 200, 200, 200, 200, 200], 'many distinct accounts fit under the ceiling');
    assert.ok(statuses.slice(6).every((s) => s === 429), 'beyond the ceiling: throttled');
    assert.equal(stack.shield.blocklist.isBlocked(ip), false);
  } finally {
    await stack.stop();
  }

  const banning = await startStack({ config: { rateLimits: { strict: { ...STRICT, ipMaxRequests: 4, ipBan: true } } } });
  try {
    for (let i = 0; i < 12; i += 1) await login(banning.base, ip, { email: `user${i}@college.edu` });
    assert.equal(banning.shield.blocklist.isBlocked(ip), true, 'opt-in ipBan restores IP bans for flooding');
  } finally {
    await banning.stop();
  }
});

test('strict tier: requests with no account identifier keep the legacy per-IP limit and ban; perAccount:false disables the feature', async () => {
  const legacy = await startStack({ config: { rateLimits: { strict: STRICT } } });
  try {
    const ip = '10.3.0.1';
    for (let i = 0; i < 3; i += 1) assert.equal((await login(legacy.base, ip, { note: 'no account here' })).status, 200);
    assert.equal((await login(legacy.base, ip, { note: 'x' })).status, 429);
    for (let i = 0; i < 3; i += 1) await login(legacy.base, ip, { note: 'x' });
    assert.equal((await login(legacy.base, ip, { note: 'x' })).status, 403, 'anonymous strict abuse is still banned per IP');
  } finally {
    await legacy.stop();
  }

  const off = await startStack({ config: { rateLimits: { strict: { ...STRICT, perAccount: false } } } });
  try {
    const ip = '10.3.0.2';
    for (let i = 0; i < 3; i += 1) await login(off.base, ip, { email: `u${i}@x.com` });
    assert.equal((await login(off.base, ip, { email: 'fresh@x.com' })).status, 429, 'per-IP behaviour when perAccount is off');
  } finally {
    await off.stop();
  }
});

// ---------------------------------------------------------------- unit: limiter + account key

test('RateLimiter: checkAccount never bans, checkIpCeiling is generous, buckets are bounded', () => {
  const limiter = new RateLimiter(
    { default: { windowMs: 60_000, maxRequests: 5 }, strict: { windowMs: 60_000, maxRequests: 2, paths: ['/api/auth'], ipMaxRequests: 5 } },
    { maxBuckets: 1000 }
  );
  try {
    for (let i = 0; i < 20; i += 1) {
      const v = limiter.checkAccount('abc');
      assert.equal(v.shouldBan, false);
      assert.equal(v.allowed, i < 2);
    }
    for (let i = 0; i < 30; i += 1) assert.equal(limiter.checkIpCeiling('1.2.3.4').shouldBan, false);
    assert.equal(limiter.tierFor('/API/auth/x'), 'strict');

    for (let i = 0; i < 5000; i += 1) limiter.checkAccount(`key-${i}`);
    assert.ok(limiter.buckets.size <= 1000, `bucket map stays bounded (size ${limiter.buckets.size})`);
  } finally {
    limiter.stop();
  }
});

test('extractAccountKey: hashes identifiers, ignores passwords/oversized/invalid bodies', () => {
  const mk = (body, type = 'application/json', headers = {}) => [
    { headers: { 'content-type': type, ...headers } },
    Buffer.from(typeof body === 'string' ? body : JSON.stringify(body)),
  ];
  const a = extractAccountKey(...mk({ email: 'A@B.com', password: 'secret' }));
  assert.match(a, /^[0-9a-f]{32}$/);
  assert.equal(a, extractAccountKey(...mk({ EMAIL: 'a@b.com' })));
  assert.notEqual(a, extractAccountKey(...mk({ email: 'c@d.com' })));
  assert.equal(extractAccountKey(...mk({ password: 'only-password' })), null);
  assert.equal(extractAccountKey(...mk('not json')), null);
  assert.equal(extractAccountKey(...mk({ email: 'x'.repeat(300) })), null);
  assert.equal(extractAccountKey({ headers: {} }, Buffer.alloc(0)), null);
  assert.equal(extractAccountKey(...mk({ login: 'bob' }), undefined) !== null, true);
  assert.equal(extractAccountKey(...mk({ handle: 'bob' }), undefined), null);
  assert.ok(extractAccountKey(...mk({ handle: 'bob' }), undefined) === null);
  assert.ok(!String(a).includes('a@b.com'), 'raw identifier is never exposed');
});
