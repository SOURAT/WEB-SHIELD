// tests/ci-observability.test.mjs
// Validates GitHub Actions CI workflow, Prometheus scrape config, and Grafana dashboard JSON
// against live /_shield/metrics output from a running Web-Shield gateway.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createShieldServer } from '../server.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const baseConfig = JSON.parse(fs.readFileSync(path.join(repoRoot, 'config.json'), 'utf8'));

function listenServer(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

test('GitHub Actions CI workflow covers Node matrix, npm test, Admin UI build, and DB integration', () => {
  const ciPath = path.join(repoRoot, '.github', 'workflows', 'ci.yml');
  assert.ok(fs.existsSync(ciPath), '.github/workflows/ci.yml must exist');
  const yaml = fs.readFileSync(ciPath, 'utf8');

  assert.ok(yaml.includes('push:') && yaml.includes('pull_request:'), 'CI must trigger on push and pull_request');
  assert.ok(yaml.includes('node-version: [18, 20, 22]'), 'CI should test Node 18, 20, 22');
  assert.ok(yaml.includes('npm test'), 'CI must run npm test');
  assert.ok(yaml.includes('admin-ui') && yaml.includes('npm run build'), 'CI must verify Admin UI build');
  assert.ok(yaml.includes('mariadb:10.11') && yaml.includes('postgres:15'), 'CI must run real MariaDB and PostgreSQL services');
  assert.ok(yaml.includes('tests/ci-db-smoke.mjs'), 'CI must execute real DB smoke test');
});

test('Grafana dashboard JSON and Prometheus config match every live /_shield/metrics series', async () => {
  const dashPath = path.join(repoRoot, 'deploy', 'grafana-dashboard.json');
  const promPath = path.join(repoRoot, 'deploy', 'prometheus.yml');
  assert.ok(fs.existsSync(dashPath), 'deploy/grafana-dashboard.json must exist');
  assert.ok(fs.existsSync(promPath), 'deploy/prometheus.yml must exist');

  const dash = JSON.parse(fs.readFileSync(dashPath, 'utf8'));
  assert.equal(dash.uid, 'web-shield-overview');
  assert.ok(Array.isArray(dash.panels) && dash.panels.length >= 10, 'Dashboard should have all core panels');

  const promYaml = fs.readFileSync(promPath, 'utf8');
  assert.ok(promYaml.includes('/_shield/metrics'), 'Prometheus config must scrape /_shield/metrics');
  assert.ok(promYaml.includes('X-Shield-Admin'), 'Prometheus config must pass X-Shield-Admin header');

  // Extract every web_shield_* metric name referenced in Grafana PromQL targets
  const referencedMetrics = new Set();
  for (const panel of dash.panels) {
    assert.ok(Array.isArray(panel.targets) && panel.targets.length > 0, `Panel ${panel.title} missing targets`);
    for (const target of panel.targets) {
      const matches = String(target.expr || '').match(/web_shield_[a-z0-9_]+/g) || [];
      for (const m of matches) referencedMetrics.add(m);
    }
  }
  assert.ok(referencedMetrics.size >= 10, 'Expected at least 10 distinct web_shield_* metrics in dashboard');

  // Boot a real gateway + upstream and scrape live /_shield/metrics
  const upstream = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain', 'cache-control': 'public, max-age=60' });
    res.end('ok');
  });
  const upstreamPort = await listenServer(upstream);

  const gw = await createShieldServer({
    config: {
      ...baseConfig,
      listenHost: '127.0.0.1',
      listenPort: 0,
      upstream: { host: '127.0.0.1', port: upstreamPort },
      botProtection: { ...(baseConfig.botProtection || {}), enabled: false },
      cache: { ...(baseConfig.cache || {}), enabled: true },
    },
    env: {
      SHIELD_STORAGE: 'memory',
      SHIELD_SECRET: 'obs-test-secret-1234567890',
      SHIELD_ADMIN_KEY: 'obs-test-admin-1234567890',
      SHIELD_READONLY_KEY: 'obs-test-readonly-1234567890',
    },
  });
  const gwPort = await listenServer(gw.server);

  try {
    const baseUrl = `http://127.0.0.1:${gwPort}`;
    await fetch(`${baseUrl}/hello`);
    await fetch(`${baseUrl}/hello`); // cache hit

    const res = await fetch(`${baseUrl}/_shield/metrics`, {
      headers: { 'x-shield-admin': 'obs-test-readonly-1234567890' },
    });
    assert.equal(res.status, 200);
    const body = await res.text();

    // Parse all exported metric names from Prometheus exposition
    const exportedMetrics = new Set();
    for (const line of body.split('\n')) {
      if (!line || line.startsWith('#')) continue;
      const m = line.match(/^([a-zA-Z_:][a-zA-Z0-9_:]*)/);
      if (m) exportedMetrics.add(m[1]);
    }

    for (const metric of referencedMetrics) {
      assert.ok(
        exportedMetrics.has(metric),
        `Grafana dashboard references "${metric}" which is NOT exported by /_shield/metrics`
      );
    }
  } finally {
    await gw.close();
    await new Promise((resolve) => upstream.close(resolve));
  }
});
