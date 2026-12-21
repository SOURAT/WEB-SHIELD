# Web-Shield v2.2.0

An independent, self-hosted **reverse proxy, WAF, bot-defense, and edge gateway** written in pure Node.js (ESM) with minimal dependencies. Drop it in front of any web application or API (Node.js, Next.js, Python, Go, PHP, Ruby, Java, or Docker services) to get edge security, multi-upstream routing, TLS termination, caching, rate limiting, and live observability without vendor lock-in.

---

## Request Pipeline

```
Client (HTTP/1.1, HTTP/2, WebSocket, SSE)
  │
  ▼
[L4 Socket Guard] ──► Per-IP concurrent TCP connection cap + optional Linux nftables
  │
  ▼
[TLS / HTTP-2 Termination] ──► Standalone TLS, cert hot-reload, HTTP→HTTPS 308, ACME HTTP-01
  │
  ▼
[IP Banlist & Rate Limiter] ──► Tiered IP + per-account limits (local RAM or Redis/Valkey)
  │
  ▼
[WAF Engine] ──► SQLi, XSS, path traversal, Log4Shell, header & body inspection (block or audit)
  │
  ▼
[Bot Protection] ──► SHA-256 Proof-of-Work challenge or Cloudflare Turnstile + signed cookies
  │
  ▼
[Route & CORS Engine] ──► Host/path routing, centralized CORS preflight, weighted canary, failover
  │
  ▼
[Cache & Streaming] ──► Gzip/Brotli + ETag/304 LRU cache, or O(1)-RAM SSE/upload pass-through
  │
  ▼
Upstream Pool (HTTP/1.1, HTTPS, HTTP/2 h2/h2c, WebSocket) + Active /health Checks
```

---

## Key Capabilities

### Routing, Protocols & Edge Delivery
- **Multi-project & multi-upstream routing**: Route by `host` (exact or wildcard `*.example.com`) and `pathPrefix`, with optional `stripPrefix`, weighted canary traffic splitting, and automatic failover across backup upstreams.
- **Standalone TLS + Auto-HTTPS (ACME v2)**: Native `http2.createSecureServer({ allowHTTP1: true })` termination, automatic HTTP→HTTPS `308` redirector, zero-downtime certificate hot-reload (`setSecureContext`), and a built-in zero-dependency **RFC 8555 ACME v2 HTTP-01** client (Let's Encrypt / ZeroSSL / Pebble).
- **Modern upstream protocols**: Proxy to HTTP/1.1, HTTPS, and HTTP/2 (`h2` / `h2c`) backends, plus bidirectional **WebSocket** upgrades and **O(1)-RAM streaming pass-through** for SSE (`text/event-stream`), LLM token streams, and large file uploads/downloads.
- **Centralized CORS**: Route-level `OPTIONS` preflight handling and origin allowlists so individual microservices do not need to duplicate CORS logic.
- **Compression & caching**: Bounded LRU response cache with `gzip`/`br` negotiation and weak `ETag` `304 Not Modified` validation.

### Security & Abuse Protection
- **Layered WAF**: Inspects URLs, query parameters, request headers, and bodies for SQLi, XSS, path traversal, command injection, and Log4Shell/JNDI patterns. Supports global or per-route **audit (dry-run) mode** and per-route rule overrides (`disabledRules`, `extraRules`).
- **Tiered & distributed rate limiting**: Fixed-window IP limits plus per-account strict-tier limits (for login/OTP/password-reset endpoints). Works standalone in memory or horizontally across replicas via built-in zero-dependency **Redis / Valkey / Dragonfly** RESP2 counters.
- **Persistent IP banlist & auto-ban**: Strike-based automatic banning with TTLs, CIDR/IP management, and instant cross-node ban sync over Redis Pub/Sub.
- **Bot protection**: Built-in browser **SHA-256 Proof-of-Work** interstitial or **Cloudflare Turnstile**, backed by HMAC-signed clearance cookies.
- **L4 TCP socket guard + `nftables`**: In-process `maxConnectionsPerIp` TCP limit plus a companion Linux `deploy/nftables.web-shield.conf` template for kernel-level SYN/conn-rate defense.
- **Non-clobbering security headers**: Injects `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `CSP` without overwriting headers intentionally set by your backend.

### Operations, Storage & Observability
- **Multi-database persistence**: Runs on **MySQL / MariaDB**, **PostgreSQL** (Supabase, Neon, RDS, CockroachDB), **SQLite** (zero-ops file DB with `better-sqlite3` or built-in `sql.js` WASM fallback), or **in-memory** mode for local testing.
- **Hot config reload**: Edit `config.json` and send `SIGHUP` or `POST /_shield/api/reload` — strictly validated before swapping so a bad edit never crashes the live gateway.
- **Scoped Admin API & React Dashboard (`/_shield/ui`)**: Separate `admin` (read/write) and `readonly` operator keys, actor audit logging, live traffic metrics, ban/unban controls, cache purge, and an **Upstreams** health monitor (`GET /_shield/api/upstreams`).
- **Alert webhooks & Prometheus**: Push ban, WAF spike, and upstream-down alerts to **Discord, Slack, or custom JSON webhooks** (`modules/alerts.js`), and scrape `/_shield/metrics` with Prometheus/Grafana.

---

## Supported Databases

| Mode (`SHIELD_STORAGE`) | Engines | Schema File | Best For |
| --- | --- | --- | --- |
| `mysql` | MySQL 8+, MariaDB 10+, PlanetScale, TiDB, AWS RDS | `schema.sql` | Existing MySQL/MariaDB stacks & multi-node clusters |
| `postgres` | PostgreSQL 14+, Supabase, Neon, CockroachDB, RDS | `schema.postgres.sql` | Postgres-native stacks & managed cloud DBs |
| `sqlite` | Embedded SQLite 3 (`better-sqlite3` or `sql.js` WASM) | `schema.sqlite.sql` | Single-VPS deployments & zero-ops self-hosting |
| `memory` | Process RAM (ephemeral) | None | Local development, CI, and quick demos |

> Note: Web-Shield's database is completely independent of your application's database. Your app can use MongoDB, DynamoDB, Firebase, Postgres, or anything else while Web-Shield stores its bans, metrics, and audit logs in SQLite, MySQL, or Postgres.

---

## Quick Start (2 Minutes Locally)

```bash
# 1. Install dependencies (Node.js >= 18)
npm install

# 2. Start the included demo upstream on :3000 (in terminal 1)
npm run demo

# 3. Start Web-Shield in zero-config SQLite or memory mode (in terminal 2)
SHIELD_STORAGE=memory \
SHIELD_SECRET=dev-secret-change-me-1234567890 \
SHIELD_ADMIN_KEY=dev-admin-key-change-me-1234567890 \
npm start
```

Open:
- **Proxied app**: `http://127.0.0.1:8080/`
- **Admin Dashboard**: `http://127.0.0.1:8080/_shield/ui` (enter `SHIELD_ADMIN_KEY`)
- **Prometheus Metrics**: `http://127.0.0.1:8080/_shield/metrics` (header `X-Shield-Admin`)

### Run the Test Suite

```bash
npm test
```

---

## Documentation

- **[Implementation Guide (`docs/IMPLEMENTATION_GUIDE.md`)](docs/IMPLEMENTATION_GUIDE.md)** — Step-by-step guide to placing Web-Shield in front of any website or API (Node/Next.js, Python, Go, PHP, Docker), choosing a database, enabling Auto-HTTPS (ACME) vs Cloudflare, rolling out WAF via audit mode, Redis clustering, alerts, and `nftables`.
- **[Docker & Cloudflare Tunnel Deployment (`docs/DEPLOY.md`)](docs/DEPLOY.md)** — Production deployment with Docker Compose and Cloudflare Tunnel.
- **[Technical Decisions (`docs/TECHNICAL_DECISIONS.md`)](docs/TECHNICAL_DECISIONS.md)** — Architecture and security rationale behind the gateway design.
- **Example configs**: `config.json`, `config.api.example.json`, `config.event.example.json`, `config.moriarty.example.json`, `.env.example`, and `deploy/nftables.web-shield.conf`.

---

## Project Structure

```
server.js                 # Core HTTP/HTTPS/HTTP2/WS gateway & Admin API
modules/
  acmeClient.js           # Zero-dependency RFC 8555 ACME v2 HTTP-01 auto-TLS client
  alerts.js               # Discord / Slack / JSON webhook alerting with cooldowns
  botProtection.js        # SHA-256 PoW challenge, Turnstile, signed clearance cookies
  cache.js                # Bounded LRU response cache with gzip/br & ETag/304
  clusterBus.js           # Redis/Valkey RESP2 Pub/Sub sync across gateway nodes
  configValidator.js      # Strict schema validation for startup & hot reload
  metricsExport.js        # Prometheus text exposition (/ _shield/metrics)
  rateLimiter.js          # Tiered IP + per-account rate limiting
  rateStore.js            # Local RAM & distributed Redis/Valkey RESP2 rate counters
  router.js               # Multi-host/path routing, canary weights, failover, health checks
  storage.js              # MySQL, PostgreSQL, SQLite (native + WASM), and Memory adapters
  waf.js                  # Layered WAF rules, audit mode, per-route overrides
admin-ui/                 # React + Vite Admin Dashboard (built into admin-ui/dist)
deploy/                   # Grafana dashboard JSON, Prometheus scrape config, Linux nftables
.github/workflows/ci.yml  # GitHub Actions CI (Node 18/20/22 tests, UI build, MariaDB+PG+SQLite E2E)
tests/                    # 84 automated tests + multi-DB CI smoke suite
```
