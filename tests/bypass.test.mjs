// Regression tests for ways the Turnstile gate, per-account limit and body WAF could be skipped.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import zlib from 'node:zlib';
import { createShieldServer } from '../server.js';

const ADMIN = 'a'.repeat(32);
const LOGIN = '/api/v1/auth/login';
const J = JSON.stringify;

async function setup(t) {
  const upstream = http.createServer((req, res) => {
    req.resume();
    req.on('end', () => res.end('ok'));
  });
  await new Promise((r) => upstream.listen(0, r));
  const shield = await createShieldServer({
    config: {
      upstream: { host: '127.0.0.1', port: upstream.address().port },
      maxBodyBytes: 131072,
      rateLimits: {
        default: { windowMs: 60_000, maxRequests: 1000 },
        strict: {
          windowMs: 900_000,
          maxRequests: 3,
          paths: [LOGIN, '/api/v1/auth/mfa'],
          accountFields: ['email', 'senderEmail', 'challengeToken'],
          noAccount: 'ceiling',
        },
      },
      turnstile: { enabled: true, routes: [{ path: '/api/v1/auth/register' }] },
      waf: { enabled: true, strikesBeforeBan: 100 },
    },
    env: { SHIELD_ADMIN_KEY: ADMIN, SHIELD_SECRET: 's'.repeat(32), SHIELD_STORAGE: 'memory', TURNSTILE_SECRET: 'x' },
  });
  await new Promise((r) => shield.server.listen(0, r));
  t.after(async () => {
    await shield.close();
    upstream.close();
  });

  return (path, body, headers = {}, method = 'POST') =>
    new Promise((resolve, reject) => {
      const req = http.request(
        { port: shield.server.address().port, path, method, headers: { 'content-type': 'application/json', ...headers } },
        (res) => {
          res.resume();
          res.on('end', () => resolve(res.statusCode));
        }
      );
      req.on('error', reject);
      req.end(body);
    });
}

async function statuses(count, fn) {
  const out = [];
  for (let i = 0; i < count; i++) out.push(await fn(i));
  return out;
}

const LIMITED = [200, 200, 200, 429, 429];

test('Turnstile routes match regardless of letter case', async (t) => {
  const send = await setup(t);
  for (const path of ['/api/v1/auth/register', '/api/v1/auth/Register', '/API/V1/AUTH/REGISTER']) {
    assert.equal(await send(path, '{}'), 403, path);
  }
});

test('account limit holds for padded, decoy-field and BOM-prefixed bodies', async (t) => {
  const send = await setup(t);
  const padded = J({ email: 'a@x.com', pad: 'p'.repeat(40_000) });
  assert.deepEqual(await statuses(5, () => send(LOGIN, padded)), LIMITED);
  assert.deepEqual(await statuses(5, (i) => send(LOGIN, J({ email: 'b@x.com', Email: `r${i}@x.com` }))), LIMITED);
  assert.deepEqual(
    await statuses(5, (i) => send('/api/v1/auth/mfa', J({ challengeToken: 'tok', email: `m${i}@x.com` }))),
    LIMITED
  );
  assert.deepEqual(await statuses(5, () => send(LOGIN, `\uFEFF${J({ email: 'c@x.com' })}`)), LIMITED);
});

test('bodies Web-Shield cannot inspect are refused', async (t) => {
  const send = await setup(t);
  const body = J({ email: 'd@x.com' });
  assert.equal(await send(LOGIN, zlib.gzipSync(body), { 'content-encoding': 'gzip' }), 415);
  assert.equal(await send(LOGIN, Buffer.from(body, 'utf16le'), { 'content-type': 'application/json; charset=utf-16le' }), 415);
  assert.equal(await send(LOGIN, body, { 'content-type': 'application/json; charset=UTF-8' }), 200);
});

test('too many account fields are rejected', async (t) => {
  const send = await setup(t);
  const body = Object.fromEntries(['email', 'Email', 'eMail', 'emAil', 'emaIl', 'emaiL', 'EMail', 'EMAil', 'EMAIl'].map((k, i) => [k, `u${i}@x.com`]));
  assert.equal(await send(LOGIN, J(body)), 400);
});

test('body WAF inspects past 32 KB', async (t) => {
  const send = await setup(t);
  assert.equal(await send('/api/v1/contact', J({ pad: 'p'.repeat(40_000), q: '1 UNION SELECT password' })), 403);
});

test('a malformed unban path returns 400', async (t) => {
  const send = await setup(t);
  assert.equal(await send('/_shield/api/blocked/%', undefined, { 'x-shield-admin': ADMIN }, 'DELETE'), 400);
});
