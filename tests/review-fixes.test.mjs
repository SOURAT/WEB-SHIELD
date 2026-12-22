// Regression tests for the proxy, cache, WAF and admin defects found in review.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import { createShieldServer } from '../server.js';
import { WAFGuard } from '../modules/wafGuard.js';

const KEY = 'k'.repeat(32);
const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));

async function fixture(config = {}) {
  const hits = [];
  const upstream = http.createServer((req, res) => {
    let body = '';
    req.on('data', (d) => (body += d));
    req.on('end', () => {
      hits.push({ url: req.url, body });
      res.end(`${req.headers.host} ${req.url} ${body}`);
    });
  });
  const upstreamPort = await listen(upstream);
  const shield = await createShieldServer({
    env: { SHIELD_STORAGE: 'memory', SHIELD_SECRET: 's'.repeat(32), SHIELD_ADMIN_KEY: KEY },
    config: {
      upstream: { host: '127.0.0.1', port: upstreamPort },
      rateLimits: { default: { windowMs: 60_000, maxRequests: 1000 }, strict: { windowMs: 60_000, maxRequests: 5, paths: [] } },
      ...config,
    },
  });
  const port = await listen(shield.server);
  const close = async () => {
    await shield.close();
    upstream.closeAllConnections();
    upstream.close();
  };
  return { port, hits, close };
}

function request(port, { path = '/', method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ port, host: '127.0.0.1', path, method, headers, agent: false }, (res) => {
      let text = '';
      res.on('data', (d) => (text += d));
      res.on('end', () => resolve({ status: res.statusCode, text, headers: res.headers }));
    });
    req.on('error', reject);
    req.setTimeout(3000, () => req.destroy(new Error('timeout')));
    req.end(body);
  });
}

test('a refused upgrade never becomes a raw tunnel, even with pipelined bytes', async () => {
  const s = await fixture();
  try {
    const smuggled = 'GET /?q=%3Cscript%3E HTTP/1.1\r\nHost: x\r\n\r\n';
    const upgrade = 'GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n';
    await new Promise((resolve) => {
      const c = net.connect(s.port, '127.0.0.1', () => c.write(upgrade + smuggled));
      c.on('data', () => {});
      c.on('error', () => {});
      setTimeout(() => c.write(smuggled), 200);
      setTimeout(() => { c.destroy(); resolve(); }, 500);
    });
    assert.ok(!s.hits.some((h) => h.url.includes('script')));
  } finally {
    await s.close();
  }
});

test('cached pages are not shared between hosts or between path casings', async () => {
  const s = await fixture({ cacheRoutes: [{ prefix: '/', ttlMs: 60_000 }] });
  try {
    await request(s.port, { path: '/Home', headers: { host: 'a.test' } });
    assert.match((await request(s.port, { path: '/Home', headers: { host: 'b.test' } })).text, /^b\.test/);
    assert.match((await request(s.port, { path: '/home', headers: { host: 'a.test' } })).text, /\/home/);
  } finally {
    await s.close();
  }
});

test('GET with a body is forwarded and inspected instead of hanging', async () => {
  const s = await fixture();
  try {
    const ok = await request(s.port, { headers: { 'content-length': '5' }, body: 'hello' });
    assert.equal(ok.status, 200);
    assert.equal(s.hits[0].body, 'hello');
    const bad = await request(s.port, { headers: { 'content-length': '8' }, body: '<script>' });
    assert.equal(bad.status, 403);
  } finally {
    await s.close();
  }
});

test('the admin events endpoint answers', async () => {
  const s = await fixture();
  try {
    const res = await request(s.port, { path: '/_shield/api/events', headers: { 'x-shield-admin': KEY } });
    assert.equal(res.status, 200);
    assert.ok(Array.isArray(JSON.parse(res.text).items));
  } finally {
    await s.close();
  }
});

test('the shipped config does not trust forwarded headers', () => {
  const shipped = JSON.parse(fs.readFileSync(new URL('../config.json', import.meta.url)));
  assert.equal(shipped.trustProxy, false);
});

test('WAF sees JSON escapes and padded payloads, and stays fast on hostile comments', () => {
  const waf = new WAFGuard({ strikesBeforeBan: 100 });
  try {
    const check = (body) => waf.inspect('203.0.113.1', '/', '', body).blocked;
    assert.ok(check('{"c":"\\u003cscript>"}'));
    assert.ok(check(JSON.stringify({ pad: 'a'.repeat(200_000), c: '<script>' })));
    assert.ok(check('1 UNION/**/ALL/**/SELECT password'));
    const started = Date.now();
    check('union/*'.repeat(150_000));
    assert.ok(Date.now() - started < 1000, 'inspection must not backtrack quadratically');
  } finally {
    waf.stop();
  }
});

test('WAF blocks the attack variants found against a live PostgreSQL app and leaves normal text alone', () => {
  const waf = new WAFGuard({ strikesBeforeBan: 1000 });
  try {
    const hit = (q) => waf.inspect('203.0.113.9', '/x', q).blocked;
    for (const q of [
      "q=' OR '1'='1", "q=' OR 2>1--", "email=admin@shop.test'--", "q='; SELECT pg_sleep(1)--",
      'name=<details open ontoggle=alert(1)>', 'name=../private.txt', 'name=%2e%2e%2fprivate.txt',
    ]) assert.ok(hit(q), q);
    for (const q of [
      'q=credit union members', 'online=true&version=2', 'q=wait... what', "name=o'brien", 'q=I need to sleep in', 'q=rock and roll',
    ]) assert.ok(!hit(q), q);
  } finally {
    waf.stop();
  }
});
