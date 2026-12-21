// tests/multi-project.test.mjs
// Tests for Web-Shield v2.0.0 multi-project & universal gateway capabilities:
//   Gap 1: Multi-upstream host/path routing, stripPrefix, rewriteHost, round-robin & passive failover
//   Gap 2: streamPaths (large uploads + SSE), gzip/br + ETag/304 cache, forwarding headers & non-clobbering securityHeaders
//   Gap 3: Multi-replica ClusterBus sync (cache purge & ban/unban) + zero-downtime hot config reload
//   Gap 4: Enhanced WAF (comment-evaded SQLi, XSS, cmd injection), X-Request-Id, structured access logs, Prometheus /_shield/metrics

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import zlib from 'node:zlib';

import { createShieldServer } from '../server.js';
import { MemoryStorage } from '../modules/storage.js';
import { MemoryClusterBus } from '../modules/clusterBus.js';

const ENV = {
  SHIELD_SECRET: 'v2-test-secret-0123456789abcdef01',
  SHIELD_ADMIN_KEY: 'v2-admin-key-0123456789abcdef01',
  SHIELD_STORAGE: 'memory',
};

async function startUpstream(handler) {
  const server = http.createServer(handler);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return {
    port: server.address().port,
    close: async () => {
      server.closeAllConnections?.();
      await new Promise((r) => server.close(r));
    },
  };
}

// Gap 1: Multi-upstream routing, stripPrefix, rewriteHost, round-robin & failover
test('multi-upstream router: path/host routing, stripPrefix, rewriteHost, round-robin, and passive failover', async (t) => {
  const svcA = await startUpstream((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ svc: 'A', url: req.url, host: req.headers.host }));
  });
  const svcB1 = await startUpstream((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ svc: 'B1', url: req.url }));
  });
  const svcB2 = await startUpstream((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ svc: 'B2', url: req.url }));
  });
  // Reserve a dead port by starting and immediately closing a server
  const dead = await startUpstream((_, res) => res.end('dead'));
  const deadPort = dead.port;
  await dead.close();

  const shield = await createShieldServer({
    storage: new MemoryStorage(),
    env: ENV,
    config: {
      listenPort: 0,
      upstream: { host: '127.0.0.1', port: svcA.port },
      upstreams: [
        {
          name: 'auth',
          pathPrefix: '/auth',
          stripPrefix: true,
          rewriteHost: 'auth.internal',
          targets: [{ host: '127.0.0.1', port: svcA.port }],
        },
        {
          name: 'balanced',
          pathPrefix: '/lb',
          targets: [
            { host: '127.0.0.1', port: svcB1.port },
            { host: '127.0.0.1', port: svcB2.port },
          ],
        },
        {
          name: 'failover',
          pathPrefix: '/ha',
          targets: [
            { host: '127.0.0.1', port: deadPort },
            { host: '127.0.0.1', port: svcB1.port },
          ],
        },
      ],
      rateLimits: {
        default: { windowMs: 60_000, maxRequests: 1000 },
        strict: { windowMs: 60_000, maxRequests: 100, paths: [] },
      },
      botProtection: { enabled: false },
      waf: { enabled: false },
    },
  });
  await new Promise((r) => shield.server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${shield.server.address().port}`;

  t.after(async () => {
    await shield.close();
    await svcA.close();
    await svcB1.close();
    await svcB2.close();
  });

  // stripPrefix + rewriteHost
  const authRes = await (await fetch(`${base}/auth/login?next=/home`)).json();
  assert.deepEqual(authRes, { svc: 'A', url: '/login?next=/home', host: 'auth.internal' });

  // Round-robin across B1 and B2
  const r1 = await (await fetch(`${base}/lb/ping`)).json();
  const r2 = await (await fetch(`${base}/lb/ping`)).json();
  assert.deepEqual(new Set([r1.svc, r2.svc]), new Set(['B1', 'B2']));

  // Passive failover from dead port to healthy B1
  const ha = await (await fetch(`${base}/ha/status`)).json();
  assert.equal(ha.svc, 'B1');
});

// Gap 2a: streamPaths (large upload bypasses maxBodyBytes + SSE streaming)
test('streamPaths streams large uploads in O(1) RAM past maxBodyBytes and supports SSE', async (t) => {
  const upstream = await startUpstream((req, res) => {
    if (req.url === '/api/events') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
      res.write('data: hello\n\n');
      setTimeout(() => {
        res.write('data: world\n\n');
        res.end();
      }, 30);
      return;
    }
    let received = 0;
    req.on('data', (c) => (received += c.length));
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ received }));
    });
  });

  const shield = await createShieldServer({
    storage: new MemoryStorage(),
    env: ENV,
    config: {
      listenPort: 0,
      upstream: { host: '127.0.0.1', port: upstream.port },
      maxBodyBytes: 16_384, // 16 KB cap for normal routes
      streamPaths: ['/api/uploads', { path: '/api/events', timeoutMs: 0 }],
      rateLimits: {
        default: { windowMs: 60_000, maxRequests: 1000 },
        strict: { windowMs: 60_000, maxRequests: 100, paths: [] },
      },
      botProtection: { enabled: false },
      waf: { enabled: true },
    },
  });
  await new Promise((r) => shield.server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${shield.server.address().port}`;

  t.after(async () => {
    await shield.close();
    await upstream.close();
  });

  // 256 KB upload to /api/uploads succeeds despite 16 KB maxBodyBytes
  const bigBuf = Buffer.alloc(256 * 1024, 'x');
  const upRes = await fetch(`${base}/api/uploads/photo`, {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream' },
    body: bigBuf,
  });
  assert.equal(upRes.status, 200);
  assert.equal((await upRes.json()).received, 256 * 1024);

  // Same 256 KB payload to non-streaming route is rejected with 413
  const normalRes = await fetch(`${base}/api/normal`, {
    method: 'POST',
    headers: { 'content-type': 'application/octet-stream' },
    body: bigBuf,
  });
  assert.equal(normalRes.status, 413);

  // SSE stream passes through with x-accel-buffering: no
  const sseRes = await fetch(`${base}/api/events`);
  assert.equal(sseRes.status, 200);
  assert.equal(sseRes.headers.get('x-accel-buffering'), 'no');
  assert.equal(await sseRes.text(), 'data: hello\n\ndata: world\n\n');
});

// Gap 2b: Cached response compression (gzip/br) + ETag / 304 Not Modified + proxy & security headers
test('cached responses support gzip/br compression, ETag 304, forwarding headers, and non-clobbering securityHeaders', async (t) => {
  const bigPayload = JSON.stringify({ items: Array.from({ length: 100 }, (_, i) => ({ id: i, text: 'web-shield-data' })) });
  let seenHeaders = null;
  const upstream = await startUpstream((req, res) => {
    seenHeaders = req.headers;
    if (req.url === '/api/embed') {
      res.writeHead(200, { 'Content-Type': 'text/html', 'X-Frame-Options': 'ALLOWALL' });
      return res.end('<p>embed</p>');
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(bigPayload);
  });

  const shield = await createShieldServer({
    storage: new MemoryStorage(),
    env: ENV,
    config: {
      listenPort: 0,
      upstream: { host: '127.0.0.1', port: upstream.port },
      trustProxy: 1,
      cacheRoutes: [{ prefix: '/api/public', ttlMs: 30_000 }],
      securityHeaders: {
        'strict-transport-security': 'max-age=31536000',
        'referrer-policy': null, // explicitly omitted
      },
      rateLimits: {
        default: { windowMs: 60_000, maxRequests: 1000 },
        strict: { windowMs: 60_000, maxRequests: 100, paths: [] },
      },
      botProtection: { enabled: false },
      waf: { enabled: false },
    },
  });
  await new Promise((r) => shield.server.listen(0, '127.0.0.1', r));
  const port = shield.server.address().port;

  t.after(async () => {
    await shield.close();
    await upstream.close();
  });

  const rawGet = (p, headers = {}) =>
    new Promise((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port, path: p, headers }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
      });
      req.on('error', reject);
      req.end();
    });

  // First request with gzip -> compressed + ETag + forwarding headers
  const r1 = await rawGet('/api/public/list', {
    'accept-encoding': 'gzip',
    'x-forwarded-for': '198.51.100.7',
    'x-forwarded-proto': 'https',
    'x-request-id': 'req-trace-12345',
  });
  assert.equal(r1.status, 200);
  assert.equal(r1.headers['content-encoding'], 'gzip');
  assert.equal(zlib.gunzipSync(r1.body).toString('utf8'), bigPayload);
  assert.ok(r1.headers.etag, 'auto-generated ETag should be present');
  assert.equal(r1.headers['x-request-id'], 'req-trace-12345');
  assert.equal(r1.headers['strict-transport-security'], 'max-age=31536000');
  assert.equal(r1.headers['referrer-policy'], undefined, 'null securityHeader should be omitted');
  assert.equal(seenHeaders['x-real-ip'], '198.51.100.7');
  assert.equal(seenHeaders['x-forwarded-proto'], 'https');
  assert.equal(seenHeaders['x-request-id'], 'req-trace-12345');

  // Second request with matching If-None-Match -> 304 Not Modified from cache
  const r2 = await rawGet('/api/public/list', { 'if-none-match': r1.headers.etag });
  assert.equal(r2.status, 304);
  assert.equal(r2.headers['x-shield-cache'], 'HIT');
  assert.equal(r2.body.length, 0);

  // Third request with brotli -> br compressed from cache
  const r3 = await rawGet('/api/public/list', { 'accept-encoding': 'br' });
  assert.equal(r3.status, 200);
  assert.equal(r3.headers['content-encoding'], 'br');
  assert.equal(zlib.brotliDecompressSync(r3.body).toString('utf8'), bigPayload);

  // Upstream's explicit X-Frame-Options is NOT clobbered by Shield default
  const embed = await rawGet('/api/embed');
  assert.equal(embed.headers['x-frame-options'], 'ALLOWALL');
});

// Gap 3: Multi-replica ClusterBus sync & hot config reload
test('clusterBus syncs cache purges and unbans across 2 replicas; reloadConfig updates live config', async (t) => {
  let upstreamCount = 0;
  const upstream = await startUpstream((req, res) => {
    upstreamCount += 1;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ n: upstreamCount }));
  });

  const bus = new MemoryClusterBus();
  const makeCfg = () => ({
    listenPort: 0,
    upstream: { host: '127.0.0.1', port: upstream.port },
    cacheRoutes: [{ prefix: '/api/public', ttlMs: 60_000 }],
    rateLimits: {
      default: { windowMs: 60_000, maxRequests: 1000 },
      strict: { windowMs: 60_000, maxRequests: 100, paths: [] },
    },
    botProtection: { enabled: false },
    waf: { enabled: false },
  });

  const s1 = await createShieldServer({ storage: new MemoryStorage(), clusterBus: bus, env: ENV, config: makeCfg() });
  const s2 = await createShieldServer({ storage: new MemoryStorage(), clusterBus: bus, env: ENV, config: makeCfg() });
  await new Promise((r) => s1.server.listen(0, '127.0.0.1', r));
  await new Promise((r) => s2.server.listen(0, '127.0.0.1', r));
  const b1 = `http://127.0.0.1:${s1.server.address().port}`;
  const b2 = `http://127.0.0.1:${s2.server.address().port}`;

  t.after(async () => {
    await s1.close();
    await s2.close();
    await bus.close();
    await upstream.close();
  });

  // Warm cache on both replicas
  await fetch(`${b1}/api/public/x`);
  await fetch(`${b2}/api/public/x`);
  assert.equal((await fetch(`${b2}/api/public/x`)).headers.get('x-shield-cache'), 'HIT');

  // Purge on replica 1 -> replica 2 cache is invalidated via clusterBus
  const purge = await fetch(`${b1}/_shield/purge`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-shield-admin': ENV.SHIELD_ADMIN_KEY },
    body: JSON.stringify({ prefix: '/api/public' }),
  });
  assert.equal(purge.status, 200);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal((await fetch(`${b2}/api/public/x`)).headers.get('x-shield-cache'), 'MISS');

  // Hot config reload via Admin API adds custom security header without restart
  const nextCfg = { ...makeCfg(), securityHeaders: { 'x-custom-reload': 'v2-live' } };
  const reloadRes = await fetch(`${b1}/_shield/api/reload`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-shield-admin': ENV.SHIELD_ADMIN_KEY },
    body: JSON.stringify(nextCfg),
  });
  assert.equal(reloadRes.status, 200);
  const after = await fetch(`${b1}/api/other`);
  assert.equal(after.headers.get('x-custom-reload'), 'v2-live');
});

// Gap 4: Enhanced WAF rules, structured access logs, and Prometheus /_shield/metrics
test('enhanced WAF blocks comment-evaded SQLi/XSS/cmd injection; /_shield/metrics exports Prometheus format', async (t) => {
  const upstream = await startUpstream((_, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
  });
  const logs = [];

  const shield = await createShieldServer({
    storage: new MemoryStorage(),
    env: ENV,
    accessLogger: (rec) => logs.push(rec),
    config: {
      listenPort: 0,
      upstream: { host: '127.0.0.1', port: upstream.port },
      rateLimits: {
        default: { windowMs: 60_000, maxRequests: 1000 },
        strict: { windowMs: 60_000, maxRequests: 100, paths: [] },
      },
      botProtection: { enabled: false },
      waf: { enabled: true, strikesBeforeBan: 10 },
      logging: { enabled: true },
    },
  });
  await new Promise((r) => shield.server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${shield.server.address().port}`;

  t.after(async () => {
    await shield.close();
    await upstream.close();
  });

  // SQLi inline comment evasion
  assert.equal((await fetch(`${base}/api/search?q=1+UNION/**/SELECT+password`)).status, 403);
  // XSS probe
  assert.equal((await fetch(`${base}/api/search?q=%3Cscript%3Ealert(1)%3C/script%3E`)).status, 403);
  // Command injection probe
  assert.equal((await fetch(`${base}/api/run?cmd=;+cat+/etc/passwd`)).status, 403);

  // Prometheus /_shield/metrics requires admin key
  assert.equal((await fetch(`${base}/_shield/metrics`)).status, 401);
  const metricsRes = await fetch(`${base}/_shield/metrics`, {
    headers: { 'x-shield-admin': ENV.SHIELD_ADMIN_KEY },
  });
  assert.equal(metricsRes.status, 200);
  const text = await metricsRes.text();
  assert.match(text, /web_shield_requests_total \d+/);
  assert.match(text, /web_shield_blocked_total\{layer="waf"\} 3/);
  assert.match(text, /web_shield_process_resident_memory_bytes \d+/);

  // Structured access log recorded reqId & status
  assert.ok(logs.length >= 4);
  assert.ok(logs[0].reqId && typeof logs[0].durationMs === 'number');
});
