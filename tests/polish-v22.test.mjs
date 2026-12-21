import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import http2 from 'node:http2';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

import { createShieldServer } from '../server.js';
import { createStorage, MemoryStorage } from '../modules/storage.js';
import { AcmeManager } from '../modules/acmeClient.js';

const ADMIN_KEY = 'polish-v22-admin-key-123456789012';

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

function close(server) {
  return new Promise((resolve) => {
    server.close(resolve);
    server.closeAllConnections?.();
  });
}

function httpReq(port, reqPath, { method = 'GET', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, path: reqPath, method, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') }));
    });
    r.on('error', reject);
    if (body) r.write(body);
    r.end();
  });
}

test('ACME v2 HTTP-01 client issues and saves a certificate end-to-end against an RFC 8555 directory', async (t) => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ws-acme-v22-'));
  const webroot = path.join(workDir, 'webroot');
  const certPath = path.join(workDir, 'certs', 'cert.pem');
  const keyPath = path.join(workDir, 'certs', 'key.pem');
  t.after(() => fs.rmSync(workDir, { recursive: true, force: true }));

  // Generate a valid X.509 PEM cert that our mock ACME CA returns
  const caCertPath = path.join(workDir, 'ca-cert.pem');
  const caKeyPath = path.join(workDir, 'ca-key.pem');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', caKeyPath, '-out', caCertPath, '-days', '90', '-subj', '/CN=acme.example.com',
  ], { stdio: 'ignore' });
  const issuedPem = fs.readFileSync(caCertPath, 'utf8');

  let baseUrl = '';
  let seenChallengeToken = '';
  let challengeVerified = false;

  const acmeSrv = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      res.setHeader('Replay-Nonce', 'nonce-123456');
      if (req.url === '/directory') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({
          newNonce: `${baseUrl}/new-nonce`,
          newAccount: `${baseUrl}/new-acct`,
          newOrder: `${baseUrl}/new-order`,
        }));
      }
      if (req.url === '/new-nonce') {
        res.writeHead(200);
        return res.end();
      }
      if (req.url === '/new-acct') {
        res.writeHead(201, { Location: `${baseUrl}/acct/1`, 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ status: 'valid' }));
      }
      if (req.url === '/new-order') {
        res.writeHead(201, { Location: `${baseUrl}/order/1`, 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({
          status: 'pending',
          authorizations: [`${baseUrl}/authz/1`],
          finalize: `${baseUrl}/order/1/finalize`,
        }));
      }
      if (req.url === '/authz/1') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({
          status: challengeVerified ? 'valid' : 'pending',
          challenges: [{ type: 'http-01', token: 'tok_acme_test_1', url: `${baseUrl}/chall/1` }],
        }));
      }
      if (req.url === '/chall/1') {
        const challFile = path.join(webroot, '.well-known', 'acme-challenge', 'tok_acme_test_1');
        assert.ok(fs.existsSync(challFile), 'ACME HTTP-01 challenge file must exist on disk during validation');
        seenChallengeToken = fs.readFileSync(challFile, 'utf8');
        challengeVerified = true;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ status: 'valid' }));
      }
      if (req.url === '/order/1/finalize' || req.url === '/order/1') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ status: 'valid', certificate: `${baseUrl}/cert/1` }));
      }
      if (req.url === '/cert/1') {
        res.writeHead(200, { 'Content-Type': 'application/pem-certificate-chain' });
        return res.end(issuedPem);
      }
      res.writeHead(404);
      res.end();
    });
  });

  const acmePort = await listen(acmeSrv);
  baseUrl = `http://127.0.0.1:${acmePort}`;
  t.after(() => close(acmeSrv));

  let reloadedCallback = false;
  const acme = new AcmeManager({
    domains: ['acme.example.com'],
    email: 'ops@example.com',
    directoryUrl: `${baseUrl}/directory`,
    acmeWebroot: webroot,
    certPath,
    keyPath,
    onCertificateRenewed: () => { reloadedCallback = true; },
  });

  const res = await acme.issueOrRenew({ force: true });
  assert.equal(res.renewed, true);
  assert.equal(reloadedCallback, true);
  assert.ok(seenChallengeToken.startsWith('tok_acme_test_1.'));
  assert.ok(fs.readFileSync(certPath, 'utf8').includes('BEGIN CERTIFICATE'));
  assert.ok(fs.readFileSync(keyPath, 'utf8').includes('BEGIN PRIVATE KEY'));
  // Fresh 90-day cert should not need renewal
  assert.equal(acme.needsRenewal(), false);
});

test('SQLiteStorage persists bans, strikes, and security events to a real SQLite 3 database', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ws-sqlite-'));
  const dbPath = path.join(dir, 'shield.sqlite');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));

  const store = await createStorage({ SHIELD_STORAGE: 'sqlite', SHIELD_DB_PATH: dbPath });
  assert.equal(store.mode, 'sqlite');

  await store.upsertBan({
    ip: '198.51.100.42',
    reason: 'sqlite_test',
    strikes: 2,
    blockedAt: Date.now(),
    expiresAt: Date.now() + 60_000,
  });
  await store.logEvent({ ip: '198.51.100.42', path: '/api/x', eventType: 'waf_probe', details: 'sqli' });

  const bans = await store.loadActiveBans();
  assert.equal(bans.length, 1);
  assert.equal(bans[0].ip, '198.51.100.42');
  assert.equal(bans[0].strikes, 2);

  const events = await store.listEvents(10);
  assert.equal(events.length, 1);
  assert.equal(events[0].eventType, 'waf_probe');

  assert.equal(await store.deleteBan('198.51.100.42'), true);
  assert.equal((await store.loadActiveBans()).length, 0);
  await store.close();
});

test('centralized route-level CORS preflight (OPTIONS) and HTTP/2 (h2c) upstream proxying', async (t) => {
  let h2Hits = 0;
  const h2Backend = http2.createServer((req, res) => {
    h2Hits++;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ proto: req.httpVersion, path: req.url }));
  });
  const h2Port = await listen(h2Backend);

  const cfg = {
    listenPort: 0,
    upstream: { host: '127.0.0.1', port: h2Port, protocol: 'http', http2: true },
    cors: {
      routes: [
        {
          path: '/api',
          allowedOrigins: ['https://app.example.com'],
          allowedMethods: ['GET', 'POST', 'OPTIONS'],
          allowCredentials: true,
          handlePreflight: true,
          proxyResponses: true,
        },
      ],
    },
    rateLimits: { default: { windowMs: 60_000, maxRequests: 200 } },
    botProtection: { enabled: false },
    waf: { enabled: false },
  };
  const shield = await createShieldServer({
    config: cfg,
    storage: new MemoryStorage(),
    env: { SHIELD_ADMIN_KEY: ADMIN_KEY, SHIELD_SECRET: 'secret-1234567890123456' },
  });
  const port = await listen(shield.server);
  t.after(async () => { await shield.close(); await close(h2Backend); });

  // 1) OPTIONS preflight handled directly by Web-Shield (204, never hits h2Backend)
  const rPre = await httpReq(port, '/api/items', {
    method: 'OPTIONS',
    headers: {
      origin: 'https://app.example.com',
      'access-control-request-method': 'POST',
      'access-control-request-headers': 'Content-Type, X-Custom',
    },
  });
  assert.equal(rPre.status, 204);
  assert.equal(rPre.headers['access-control-allow-origin'], 'https://app.example.com');
  assert.equal(rPre.headers['access-control-allow-credentials'], 'true');
  assert.equal(h2Hits, 0);

  // 2) Proxied GET goes over real HTTP/2 (2.0) to h2Backend and gets CORS headers
  const rGet = await httpReq(port, '/api/items', {
    headers: { origin: 'https://app.example.com' },
  });
  assert.equal(rGet.status, 200);
  assert.equal(rGet.headers['access-control-allow-origin'], 'https://app.example.com');
  assert.equal(JSON.parse(rGet.text).proto, '2.0');
  assert.equal(h2Hits, 1);
});

test('alert webhooks, GET /_shield/api/upstreams health API, and TCP maxConnectionsPerIp guard', async (t) => {
  const receivedAlerts = [];
  const webhookSrv = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      receivedAlerts.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      res.writeHead(200);
      res.end('ok');
    });
  });

  let backendHealthy = true;
  const backend = http.createServer((req, res) => {
    if (req.url === '/health') {
      res.writeHead(backendHealthy ? 200 : 503);
      return res.end(backendHealthy ? 'ok' : 'down');
    }
    res.writeHead(200);
    res.end('ok');
  });

  const [webhookPort, backendPort] = await Promise.all([listen(webhookSrv), listen(backend)]);
  t.after(async () => {
    await close(webhookSrv);
    await close(backend);
  });

  const cfg = {
    listenPort: 0,
    upstream: {
      host: '127.0.0.1',
      port: backendPort,
      healthCheck: { path: '/health', intervalMs: 120, timeoutMs: 400, expectedStatus: 200 },
    },
    alerts: {
      cooldownMs: 50,
      webhooks: [{ url: `http://127.0.0.1:${webhookPort}/hook`, format: 'json', events: ['upstream_down', 'upstream_up', 'auto_ban'] }],
    },
    tcp: { maxConnectionsPerIp: 2 },
    rateLimits: { default: { windowMs: 60_000, maxRequests: 200 } },
    botProtection: { enabled: false },
    waf: { enabled: true, strikesBeforeBan: 1 },
  };
  const shield = await createShieldServer({
    config: cfg,
    storage: new MemoryStorage(),
    env: { SHIELD_ADMIN_KEY: ADMIN_KEY, SHIELD_SECRET: 'secret-1234567890123456' },
  });
  const port = await listen(shield.server);
  t.after(() => shield.close());

  // 1) Upstreams API shows healthy, then flips to down & triggers upstream_down webhook
  await new Promise((r) => setTimeout(r, 150));
  const rUp1 = await httpReq(port, '/_shield/api/upstreams', { headers: { 'x-shield-admin': ADMIN_KEY } });
  assert.equal(rUp1.status, 200);
  assert.equal(JSON.parse(rUp1.text).items[0].targets[0].healthy, true);

  backendHealthy = false;
  await new Promise((r) => setTimeout(r, 220));
  const rUp2 = await httpReq(port, '/_shield/api/upstreams', { headers: { 'x-shield-admin': ADMIN_KEY } });
  assert.equal(JSON.parse(rUp2.text).items[0].targets[0].healthy, false);
  assert.ok(receivedAlerts.some((a) => a.event === 'upstream_down'), 'Expected upstream_down webhook alert');

  // 2) TCP maxConnectionsPerIp=2 drops 3rd simultaneous raw TCP connection
  const s1 = net.connect(port, '127.0.0.1');
  const s2 = net.connect(port, '127.0.0.1');
  await new Promise((r) => setTimeout(r, 50));
  const thirdClosed = await new Promise((resolve) => {
    const s3 = net.connect(port, '127.0.0.1');
    s3.on('close', () => resolve(true));
    s3.on('error', () => resolve(true));
    setTimeout(() => { s3.destroy(); resolve(false); }, 300);
  });
  s1.destroy();
  s2.destroy();
  assert.equal(thirdClosed, true, '3rd concurrent TCP connection should be dropped by maxConnectionsPerIp=2');
});
