// load-test.mjs — Exercises Web-Shield cache, Turnstile, strict per-account limits,
// WAF detection + auto-ban, and concurrent burst throughput.
// Run: node load-test.mjs

const BASE = process.env.SHIELD_URL || 'http://127.0.0.1:8080';
const CONCURRENCY = Number(process.env.CONCURRENCY || 40);
const BURST_REQUESTS = Number(process.env.BURST_REQUESTS || 1000);

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[idx].toFixed(1);
}

async function hit(path, { method = 'GET', ip = '10.10.0.1', body = null, headers = {} } = {}) {
  const start = performance.now();
  const res = await fetch(BASE + path, {
    method,
    headers: {
      'CF-Connecting-IP': ip,
      ...(body ? { 'Content-Type': 'application/json' } : {}),
      ...headers,
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  await res.text();
  return {
    status: res.status,
    cache: res.headers.get('x-shield-cache') || '-',
    ms: performance.now() - start,
  };
}

function summarize(title, results, elapsedMs) {
  const statuses = {};
  const caches = {};
  const lats = results.map((r) => r.ms).sort((a, b) => a - b);
  for (const r of results) {
    statuses[r.status] = (statuses[r.status] || 0) + 1;
    if (r.cache !== '-') caches[r.cache] = (caches[r.cache] || 0) + 1;
  }
  const rps = elapsedMs ? ((results.length / elapsedMs) * 1000).toFixed(0) : '-';
  console.log(`\n=== ${title} ===`);
  console.log(`Requests: ${results.length} | Time: ${(elapsedMs / 1000).toFixed(2)}s | Throughput: ${rps} req/s`);
  console.log(`Status codes:`, statuses);
  if (Object.keys(caches).length) console.log(`X-Shield-Cache:`, caches);
  console.log(`Latency (ms): p50=${percentile(lats, 50)}  p95=${percentile(lats, 95)}  p99=${percentile(lats, 99)}  max=${lats[lats.length - 1]?.toFixed(1)}`);
}

async function runPool(total, concurrency, fn) {
  const results = new Array(total);
  let next = 0;
  const start = performance.now();
  await Promise.all(
    Array.from({ length: concurrency }, async () => {
      while (true) {
        const i = next++;
        if (i >= total) break;
        results[i] = await fn(i);
      }
    })
  );
  return { results, elapsedMs: performance.now() - start };
}

console.log(`Testing Web-Shield at ${BASE}`);

// 1. Cache MISS -> HIT test (uses Moriarty public cached routes)
{
  const routes = ['/api/v1/public/notices', '/api/v1/public/faqs', '/api/v1/public/bootstrap'];
  const { results, elapsedMs } = await runPool(60, 10, (i) =>
    hit(routes[i % routes.length], { ip: '10.10.0.1' })
  );
  summarize('1. Cache MISS -> HIT (public routes)', results, elapsedMs);
}

// 2. Turnstile gate test (no token on login -> expects 403)
{
  const { results, elapsedMs } = await runPool(10, 5, () =>
    hit('/api/v1/auth/login', {
      method: 'POST',
      ip: '10.10.0.2',
      body: { email: 'bot@example.com', password: 'wrong' },
    })
  );
  summarize('2. Turnstile Gate (missing token -> 403)', results, elapsedMs);
}

// 3. Per-account strict rate limit (15 / 15m -> expects 429 after 15)
{
  const results = [];
  const start = performance.now();
  for (let i = 0; i < 20; i++) {
    results.push(
      await hit('/api/v1/auth/change-password', {
        method: 'POST',
        ip: '10.10.0.3',
        body: { email: 'stress-user@gcettb.in' },
      })
    );
  }
  summarize('3. Per-Account Strict Limit (20 hits -> 429 after 15)', results, performance.now() - start);
}

// 4. WAF probes + auto-ban (20 strikes -> bans 10.10.0.99)
{
  const probes = [
    "/api/v1/public/notices?id=1' UNION SELECT * FROM users--",
    '/.env',
    '/wp-admin/index.php',
    '/api/v1/public/faqs?q=<script>alert(1)</script>',
  ];
  const results = [];
  const start = performance.now();
  for (let i = 0; i < 22; i++) {
    results.push(await hit(probes[i % probes.length], { ip: '10.10.0.99' }));
  }
  summarize('4. WAF Probes & Auto-Ban (IP 10.10.0.99)', results, performance.now() - start);
}

// 5. High-concurrency cached burst (simulated college Wi-Fi / launch traffic)
{
  const { results, elapsedMs } = await runPool(BURST_REQUESTS, CONCURRENCY, (i) =>
    hit('/api/v1/public/bootstrap', { ip: `10.10.1.${(i % 20) + 1}` })
  );
  summarize(`5. Load Burst (${BURST_REQUESTS} reqs, ${CONCURRENCY} concurrent)`, results, elapsedMs);
}

console.log('\nDone! Open http://127.0.0.1:8080/_shield/ui and refresh to inspect stats, bans, cache, and events.');