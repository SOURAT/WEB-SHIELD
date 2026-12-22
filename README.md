# 🛡️ Web-Shield

### Independent, Self-Hosted Reverse Proxy, WAF, Bot-Defense & Edge Gateway

[![Version](https://img.shields.io/badge/version-2.2.0-blue)](https://github.com/SOURAT/WEB-SHIELD/releases)
[![Web-Shield CI](https://github.com/SOURAT/WEB-SHIELD/actions/workflows/ci.yml/badge.svg)](https://github.com/SOURAT/WEB-SHIELD/actions/workflows/ci.yml)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18-339933)](https://nodejs.org/)
[![Databases](https://img.shields.io/badge/db-MySQL%20%7C%20PostgreSQL%20%7C%20SQLite-informational)](docs/IMPLEMENTATION_GUIDE.md#2-choose-your-storage-mode)

*Drop Web-Shield in front of any web app or API — Node.js, Next.js, Python, Go, PHP, Ruby, Java, or Docker — for edge security, multi-upstream routing, auto-HTTPS, caching, rate limiting, and live observability with zero vendor lock-in.*

[Quick Start](#-quick-start-2-minutes) ·
[Attacks Prevented](#-attacks-web-shield-prevents) ·
[Capabilities](#-key-capabilities) ·
[Databases](#-supported-databases) ·
[Implementation Guide](docs/IMPLEMENTATION_GUIDE.md)


---

## 🔄 Request Pipeline

```mermaid
flowchart TD
    C["🌐 Client (HTTP/1.1 · HTTP/2 · WebSocket · SSE)"] --> L4["🧱 L4 Socket Guard<br/>Per-IP TCP cap + Linux nftables"]
    L4 --> TLS["🔒 TLS & HTTP/2 Termination<br/>Auto-HTTPS (ACME v2) · Hot Cert Reload · 308 Redirect"]
    TLS --> RL["🚦 IP Banlist & Rate Limiter<br/>Tiered IP + Per-Account Limits · RAM or Redis/Valkey"]
    RL --> WAF["🛡️ Layered WAF Engine<br/>SQLi · XSS · Traversal · Cmd Injection · Log4Shell (Block / Audit)"]
    WAF --> BOT["🤖 Bot Protection<br/>SHA-256 PoW · Cloudflare Turnstile · Verified Crawlers"]
    BOT --> RT["🧭 Route & CORS Engine<br/>Multi-Host/Path · Canary Weights · Failover · CORS Preflight"]
    RT --> CACHE["⚡ Cache & Streaming<br/>Gzip/Brotli · ETag 304 · Singleflight · O(1)-RAM SSE/Uploads"]
    CACHE --> UP["🖥️ Upstream Pool<br/>HTTP/1.1 · HTTPS · HTTP/2 (h2/h2c) · WebSocket + /health Checks"]
```

---

## ⚔️ Attacks Web-Shield Prevents

| Category | Threats Mitigated |
| :--- | :--- |
| **Injection & WAF (L7)** | SQL Injection (including URL-encoded & comment-evaded), XSS, Path Traversal (`../`, raw & double-encoded), Command Injection, Log4Shell / JNDI (headers & bodies), `.env` / `.git` scanner probes |
| **Brute Force & Abuse** | Credential stuffing & login/OTP brute force (per-account limits that follow attackers across IPs without banning shared Wi-Fi), API scraping, cache stampedes (singleflight coalescing), form spam, escalating persistent bans (`15m → 1h → 24h`) |
| **Bots & Impersonation** | Headless scrapers & bot floods (SHA-256 PoW or Turnstile + IP-bound signed cookies), fake Googlebot/Bingbot UAs (forward-confirmed reverse DNS), `X-Forwarded-For` IP spoofing |
| **Bypass & Cache Attacks** | Oversized/uninspectable/BOM-padded payload bypasses, web cache poisoning & private-data leaks (`Set-Cookie`/`private`/`Authorization` isolation), Cross-Site WebSocket Hijacking (CSWSH), Admin API brute force |
| **Connection & Browser** | Per-IP TCP connection exhaustion (`maxConnectionsPerIp`), kernel SYN/conn-rate floods (`deploy/nftables.web-shield.conf`), clickjacking, MIME-sniffing, and HTTP downgrade attacks |

> **Scope note:** Web-Shield stops L7 attacks, bot floods, and moderate L4 connection floods on its own. Massive multi-Gbps volumetric L3/L4 DDoS floods that saturate your server's network pipe still require upstream network scrubbing (e.g., Cloudflare or your host's DDoS shield).

---

## ✨ Key Capabilities

### 🌐 Routing, Protocols & Edge Delivery
- **Multi-Project & Multi-Upstream Routing** — Route by `host` (exact or `*.example.com`) and `pathPrefix`, with `stripPrefix`, weighted canary rollouts, passive/active `/health` checks, and automatic failover.
- **Standalone TLS + Auto-HTTPS (ACME v2)** — Native HTTP/2 (`allowHTTP1: true`) termination, HTTP→HTTPS `308` redirector, zero-downtime certificate hot-reload, and a built-in zero-dependency **RFC 8555 ACME v2 HTTP-01** client (Let's Encrypt / ZeroSSL).
- **Modern Upstream Protocols** — Proxies HTTP/1.1, HTTPS, HTTP/2 (`h2` / `h2c`), bidirectional **WebSockets**, and **O(1)-RAM streaming pass-through** for SSE (`text/event-stream`), AI token streams, and large file uploads.
- **Centralized CORS & Smart Caching** — Route-level `OPTIONS` preflight handling plus a bounded LRU cache with `gzip`/`br` negotiation, weak `ETag` `304` validation, and singleflight stampede protection.

### 🔒 Security & Operations
- **Safe WAF Rollout** — Global or per-route **audit (dry-run) mode** plus per-route `disabledRules` / `extraRules` overrides so you can tune before enforcing.
- **Horizontal Scaling via Redis / Valkey** — Point replicas to `SHIELD_REDIS_URL` for shared atomic rate-limit counters and real-time ban/cache-flush Pub/Sub sync (zero external Redis npm package required).
- **Zero-Downtime Hot Reload** — Edit `config.json` and send `SIGHUP` or `POST /_shield/api/reload`; `configValidator.js` rejects broken configs before touching live traffic.
- **Built-In Admin Dashboard & Observability** — Pre-built React dashboard at `/_shield/ui` with scoped `admin` / `readonly` keys, live **Upstreams** health panel, Discord/Slack/JSON alert webhooks, Prometheus `/_shield/metrics`, and an import-ready **Grafana dashboard** (`deploy/grafana-dashboard.json`).

---

## 🗄️ Supported Databases

Web-Shield's database is completely independent of your application's database.

| Mode (`SHIELD_STORAGE`) | Supported Engines | Schema | Best For |
| :---: | :--- | :---: | :--- |
| `sqlite` | Embedded SQLite 3 (`better-sqlite3` or built-in `sql.js` WASM) | `schema.sqlite.sql` | Single-VPS & zero-ops self-hosting |
| `postgres` | PostgreSQL 14+, Supabase, Neon, CockroachDB, AWS RDS | `schema.postgres.sql` | Postgres stacks & managed cloud DBs |
| `mysql` | MySQL 8+, MariaDB 10+, PlanetScale, TiDB, AWS RDS | `schema.sql` | MySQL/MariaDB stacks & clusters |
| `memory` | Process RAM (ephemeral) | — | Local development, demos, and CI |

---

## ⚡ Quick Start (2 Minutes)

```bash
# 1. Install dependencies (Node.js >= 18)
npm install

# 2. Start the included demo backend on :3000 (Terminal 1)
npm run demo

# 3. Start Web-Shield in zero-config mode (Terminal 2)
SHIELD_STORAGE=memory \
SHIELD_SECRET=dev-secret-change-me-1234567890 \
SHIELD_ADMIN_KEY=dev-admin-key-change-me-1234567890 \
npm start
```

| Endpoint | URL |
| :--- | :--- |
| **Proxied Application** | `http://127.0.0.1:8080/` |
| **Admin Dashboard** | `http://127.0.0.1:8080/_shield/ui` *(sign in with `SHIELD_ADMIN_KEY`)* |
| **Prometheus Metrics** | `http://127.0.0.1:8080/_shield/metrics` *(header: `X-Shield-Admin`)* |

### Run the Test Suite

```bash
npm test
```

---

## 📊 Monitoring & CI Included

- **Grafana Dashboard**: Import `deploy/grafana-dashboard.json` (**Dashboards → Import**) for instant panels covering RPS, blocks by security layer, WAF audits, cache hit ratio, active bans, open WebSockets, upstream errors, and RSS memory.
- **Prometheus Scrape Config**: Ready-to-use `deploy/prometheus.yml` pre-wired to `/_shield/metrics` with `X-Shield-Admin`.
- **GitHub Actions CI**: `.github/workflows/ci.yml` automatically runs `npm test` across Node `18 / 20 / 22`, builds the Admin UI, and executes real multi-database E2E tests against live **MariaDB 10.11**, **PostgreSQL 15**, and **SQLite 3**.

---

## 📚 Documentation

- 📘 **[Implementation Guide](docs/IMPLEMENTATION_GUIDE.md)** — Step-by-step guide to placing Web-Shield in front of any stack (Node/Next.js, Python, Go, PHP, Docker), choosing a database, Auto-HTTPS (ACME) vs Cloudflare, WAF audit-to-block rollout, Redis clustering, alerts, Grafana, and `nftables`.
- 🐳 **[Docker \& Cloudflare Tunnel Guide](docs/DEPLOY.md)** — Production deployment with Docker Compose and Cloudflare Tunnel.
- 🧠 **[Technical Decisions](docs/TECHNICAL_DECISIONS.md)** — Architecture and security rationale behind Web-Shield.

---

## 🗂️ Project Structure

```text
server.js                     # Core HTTP/HTTPS/HTTP2/WS gateway & Admin API
modules/
  acmeClient.js               # Zero-dependency RFC 8555 ACME v2 HTTP-01 auto-TLS client
  accountKey.js               # Privacy-preserving per-account keys for strict rate limits
  adminApi.js / adminGuard.js # Admin API (scoped keys) and admin brute-force lockout
  alerts.js                   # Discord / Slack / JSON webhook alerting with cooldowns
  botChallenge.js             # SHA-256 PoW challenge, form tokens, signed clearance cookies
  cache.js                    # Bounded LRU response cache with gzip/br & ETag/304
  clusterBus.js               # Redis/Valkey RESP2 Pub/Sub sync across gateway nodes
  configValidator.js          # Strict schema validation for startup & hot reload
  crawlerVerifier.js          # Forward-confirmed reverse-DNS check for Googlebot/Bingbot
  ipBlocklist.js              # RAM blocklist with DB persistence and escalating bans
  metricsExport.js            # Prometheus text exposition (/_shield/metrics)
  rateLimiter.js              # Tiered IP + per-account rate limiting
  rateStore.js                # Local RAM & distributed Redis/Valkey RESP2 rate counters
  router.js                   # Multi-host/path routing, canary weights, failover, health checks
  storage.js                  # MySQL, PostgreSQL, SQLite (native + WASM), and Memory adapters
  turnstile.js                # Cloudflare Turnstile verification for selected routes
  wafGuard.js                 # Layered WAF rules, audit mode, per-route overrides
  wsProxy.js                  # WebSocket proxy with the same gates as HTTP traffic
admin-ui/                     # React + Vite Admin Dashboard (pre-built in admin-ui/dist)
deploy/                       # Grafana dashboard JSON, Prometheus scrape config, Linux nftables
.github/workflows/ci.yml      # GitHub Actions CI (Node 18/20/22, UI build, MariaDB+PG+SQLite E2E)
tests/                        # Automated tests (unit, security regressions, local-CA ACME, WebSocket) + multi-DB CI smoke suite
```
