// tests/ci-db-smoke.mjs
// Real-database & real-backend E2E smoke test used in GitHub Actions CI and local verification.
// Exercises Web-Shield against live MariaDB/MySQL, live PostgreSQL, and SQLite 3,
// verifying persistence across restarts + live Prometheus /_shield/metrics exposition.

import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createShieldServer } from '../server.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const baseConfig = JSON.parse(fs.readFileSync(path.resolve(__dirname, '..', 'config.json'), 'utf8'));

const ADMIN_KEY = 'ci-smoke-admin-key-1234567890';
const READONLY_KEY = 'ci-smoke-readonly-key-1234567890';
const SECRET = 'ci-smoke-secret-key-1234567890';

function listenServer(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

async function startUpstream() {
  let hits = 0;
  const server = http.createServer((req, res) => {
    hits += 1;
    if (req.url === '/health') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'public, max-age=60' });
    res.end(JSON.stringify({ ok: true, hits, path: req.url }));
  });
  const port = await listenServer(server);
  return { server, port, getHits: () => hits };
}

async function runEngineCheck(label, dbEnv, upstreamPort) {
  const config = {
    ...baseConfig,
    listenHost: '127.0.0.1',
    listenPort: 0,
    trustProxy: true,
    upstream: { host: '127.0.0.1', port: upstreamPort },
    botProtection: { ...(baseConfig.botProtection || {}), enabled: false },
    waf: { ...(baseConfig.waf || {}), enabled: true, mode: 'block', strikesBeforeBan: 2 },
    cache: { ...(baseConfig.cache || {}), enabled: true, defaultTtlMs: 30000, maxEntries: 100 },
    cacheRoutes: [{ prefix: '/api/items', ttlMs: 30000 }],
  };

  const env = {
    ...dbEnv,
    SHIELD_SECRET: SECRET,
    SHIELD_ADMIN_KEY: ADMIN_KEY,
    SHIELD_READONLY_KEY: READONLY_KEY,
  };

  const gw1 = await createShieldServer({ config, env });
  const gw1Port = await listenServer(gw1.server);
  const baseUrl = `http://127.0.0.1:${gw1Port}`;
  const attackerIp = `198.51.100.${Math.floor(Math.random() * 200) + 10}`;

  try {
    // 1. Proxy + cache hit verification
    const r1 = await fetch(`${baseUrl}/api/items`);
    assert.equal(r1.status, 200, `[${label}] first GET failed`);
    const r2 = await fetch(`${baseUrl}/api/items`);
    assert.equal(r2.status, 200, `[${label}] second GET failed`);
    assert.equal(r2.headers.get('x-shield-cache'), 'HIT', `[${label}] expected cache HIT`);

    // 2. Trigger WAF strike -> ban persisted to real DB
    const sqli1 = await fetch(`${baseUrl}/api/items?id=1%20UNION%20SELECT%201,2,3`, {
      headers: { 'x-forwarded-for': attackerIp },
    });
    assert.equal(sqli1.status, 403, `[${label}] expected WAF 403 #1`);
    const sqli2 = await fetch(`${baseUrl}/.env`, {
      headers: { 'x-forwarded-for': attackerIp },
    });
    assert.equal(sqli2.status, 403, `[${label}] expected WAF 403 #2`);
    assert.equal(gw1.blocklist.isBlocked(attackerIp), true, `[${label}] attacker should be banned`);

    // 3. Scrape Prometheus /_shield/metrics with readonly key & verify Grafana metrics exist
    const mRes = await fetch(`${baseUrl}/_shield/metrics`, {
      headers: { 'x-shield-admin': READONLY_KEY },
    });
    assert.equal(mRes.status, 200, `[${label}] /_shield/metrics failed`);
    const metricsText = await mRes.text();
    for (const metric of [
      'web_shield_uptime_seconds',
      'web_shield_requests_total',
      'web_shield_proxied_requests_total',
      'web_shield_blocked_total{layer="waf"}',
      'web_shield_cache_requests_total{result="hit"}',
      'web_shield_active_bans',
      'web_shield_process_resident_memory_bytes',
    ]) {
      assert.ok(metricsText.includes(metric), `[${label}] missing metric: ${metric}`);
    }
  } finally {
    await gw1.close();
  }

  // 4. Restart gateway against the SAME real database & verify ban survived restart
  const gw2 = await createShieldServer({ config, env });
  const gw2Port = await listenServer(gw2.server);
  try {
    assert.equal(
      gw2.blocklist.isBlocked(attackerIp),
      true,
      `[${label}] ban for ${attackerIp} did not persist across restart`
    );
    const blocked = await fetch(`http://127.0.0.1:${gw2Port}/api/items`, {
      headers: { 'x-forwarded-for': attackerIp },
    });
    assert.equal(blocked.status, 403, `[${label}] persisted ban should reject with 403`);
  } finally {
    await gw2.close();
  }

  console.log(`PASS [${label}]: proxy, cache, WAF auto-ban, DB persistence across restart, and /_shield/metrics`);
}

async function main() {
  const upstream = await startUpstream();
  const tmpSqlite = path.join(os.tmpdir(), `web-shield-ci-${Date.now()}.sqlite`);

  try {
    // Always test SQLite
    await runEngineCheck(
      'SQLite 3',
      { SHIELD_STORAGE: 'sqlite', SHIELD_DB_PATH: tmpSqlite },
      upstream.port
    );

    // Test MariaDB / MySQL when configured
    if (process.env.CI_MYSQL_HOST) {
      await runEngineCheck(
        'MariaDB / MySQL InnoDB',
        {
          SHIELD_STORAGE: 'mysql',
          SHIELD_DB_HOST: process.env.CI_MYSQL_HOST,
          SHIELD_DB_PORT: process.env.CI_MYSQL_PORT || '3306',
          SHIELD_DB_USER: process.env.CI_MYSQL_USER || 'shield_app',
          SHIELD_DB_PASSWORD: process.env.CI_MYSQL_PASSWORD || '',
          SHIELD_DB_NAME: process.env.CI_MYSQL_DATABASE || 'web_shield',
        },
        upstream.port
      );
    }

    // Test PostgreSQL when configured
    if (process.env.CI_PG_URL) {
      await runEngineCheck(
        'PostgreSQL',
        {
          SHIELD_STORAGE: 'postgres',
          SHIELD_DB_URL: process.env.CI_PG_URL,
        },
        upstream.port
      );
    }
  } finally {
    await new Promise((resolve) => upstream.server.close(resolve));
    if (fs.existsSync(tmpSqlite)) fs.unlinkSync(tmpSqlite);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
