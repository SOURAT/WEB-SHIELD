# Web-Shield — API Gateway & Security Layer

**Web-Shield** (`v1.6.0`) is a lightweight, zero-Nginx reverse proxy gateway built on **Node.js (vanilla `node:http`) + MySQL 8 InnoDB (`mysql2`) + React 19**. It sits directly in front of the **Moriarty Hackathon API** (`moriarty.gcettb.in`) to handle caching, rate limiting, persistent IP bans, WAF probe blocking, and Cloudflare Turnstile verification—with **zero open inbound ports** on the server.

## Architecture

```mermaid
flowchart LR
    U["Visitor Browser<br/>(moriarty.gcettb.in)"] -->|"HTTPS + Turnstile Token"| FE["React / Vite Frontend<br/>(Hostinger)"]
    FE -->|"fetch https://api.moriarty.gcettb.in"| CF["Cloudflare Edge<br/>(TLS, DDoS, CF-Connecting-IP)"]
    CF -->|"Outbound Tunnel"| CFD["cloudflared<br/>(Docker)"]

    subgraph PRIV["Docker Private Network ('internal' — no open inbound ports)"]
        CFD -->|"HTTP :8080"| WS["Web-Shield<br/>(shield:8080)"]
        WS -->|"Bans & Events (web_shield)"| DB[("MySQL 8.4 InnoDB<br/>(mysql:3306)")]
        WS -->|"Allowed Traffic :4000"| API["Moriarty Node API<br/>(api:4000)"]
        API -->|"App Data (moriarty_hackathon)"| DB
        API -.->|"POST /_shield/purge"| WS
    end

    ADMIN["Admin Browser<br/>(allow-listed IP only)"] -->|"/_shield/ui"| WS
```

## Request Pipeline (What Runs Before the Backend)

Every incoming request to `api.moriarty.gcettb.in` passes through these layers in order:

1. **Real Client IP Resolution** — Reads `CF-Connecting-IP` (`trustProxy: 1`).
2. **RAM + MySQL IP Blocklist** — Drops banned IPs immediately (`403`) with escalating ban durations (15m → 1h → 24h).
3. **Tiered Sliding-Window Rate Limiter**
   - **Default tier:** `900 req / 60s` per IP (tuned for shared college Wi-Fi).
   - **Strict tier:** `15 req / 15m` per **account** (hashed `email`, `senderEmail`, `challengeToken`, or `moriarty_sid` cookie) with a `600 req / 15m` throttle-only IP ceiling (`ipBan: false`) so one student never gets the entire campus blocked.
4. **WAF Probe Detector** — Blocks SQLi and scanner probes (`/.env`, `/wp-admin`, `UNION SELECT`) and auto-bans after `20` strikes. Skips request-body inspection on `waf.bodyExemptPaths` (CMS, team descriptions, submissions) so legitimate write-ups are never flagged.
5. **Cloudflare Turnstile Verification** — Verifies single-use `cf-turnstile-response` tokens against `moriarty.gcettb.in` before forwarding auth and contact forms (`register`, `signup`, `login`, `forgot-password`, `resend-otp`, `inquiries`). Fails closed (`403`).
6. **In-House LRU + TTL Cache** — Caches public `GET` routes with `Vary: Origin` awareness (`bootstrap`, `notices`, `faqs`, `gallery`, `terms`). Private, authenticated, and mutating routes are never cached.
7. **Reverse Proxy → `api:4000`** — Pooled keep-alive forwarding with timeout protection (`30s` → `504`) and throttled security event logging to MySQL.

## Local Load Test Benchmark

Tested locally in MySQL mode (`storage: mysql`) against a mock upstream on port `4000`:

| Scenario | Requests | Throughput | Latency (`p50` / `p95` / `max`) | Result |
| --- | --- | --- | --- | --- |
| Public cache burst (`bootstrap`) | 1,000 (40 concurrent) | **5,976 req/s** | 6.1 ms / 13.1 ms / 18.1 ms | **1,000/1,000 cache `HIT`** |
| Mixed public routes (`MISS → HIT`) | 60 (10 concurrent) | **618 req/s** | 3.5 ms / 47.0 ms / 72.5 ms | 50 `HIT` / 10 `MISS` |
| Turnstile gate (missing token) | 10 (5 concurrent) | **508 req/s** | 4.9 ms / 15.1 ms / 15.1 ms | 10/10 blocked (`403`) |
| Per-account strict limit | 20 sequential | 66 req/s | 15.7 ms / 16.2 ms / 16.2 ms | 15 allowed, 5 throttled (`429`) |
| WAF probes & auto-ban | 22 sequential | 73 req/s | 15.6 ms / 16.5 ms / 17.3 ms | Blocked (`403`) & auto-banned at 20 strikes |

Across **2,224 total requests**, Web-Shield achieved a **99.1% cache hit rate** (`2,105 hits · 20 misses`)—only **35 requests** ever touched the upstream API.

## Cached Public Endpoints

| Endpoint | TTL | Notes |
| --- | --- | --- |
| `GET /api/v1/public/bootstrap` | `30s` | Initial app bootstrap data (`varyOrigin: true`) |
| `GET /api/v1/public/notices` | `15s` | Short TTL so live announcements update fast |
| `GET /api/v1/public/faqs` | `60s` | Rarely changes |
| `GET /api/v1/public/gallery` | `60s` | Rarely changes |
| `GET /api/v1/public/terms` | `60s` | Rarely changes |

> **Never cached:** `/api/v1/auth/*`, `/api/v1/user/*`, `/api/v1/teams/*`, `/api/v1/submissions/*`, `/api/v1/payments/*`, `/api/v1/judge/*`, `/api/v1/admin/*`, `/api/v1/superadmin/*`, `/api/v1/public/teams/lookup`, and all `POST`/`PUT`/`PATCH`/`DELETE` routes (including Contact Us `/api/v1/public/inquiries`, which is protected by Turnstile + strict rate limits instead).

## Repository Layout

```text
web-shield/
├── server.js                    # Core HTTP proxy, middleware pipeline & graceful shutdown
├── modules/
│   ├── storage.js               # MySQL InnoDB (with optional TLS via SHIELD_DB_SSL) & memory adapters
│   ├── cache.js                 # LRU + TTL HTTP cache with Vary: Origin & prefix purge
│   ├── rateLimiter.js           # Sliding-window IP & per-account rate limiter
│   ├── accountKey.js            # Hashed account key extraction (body fields + session cookie)
│   ├── wafGuard.js              # SQLi / scanner probe detection with body-exempt paths
│   ├── turnstile.js             # Cloudflare Turnstile siteverify integration
│   ├── ipBlocklist.js           # RAM + MySQL persistent IP bans with escalation
│   ├── adminGuard.js            # Admin IP allow-list & brute-force lockout
│   ├── adminApi.js              # /_shield/api/* endpoints
│   └── wsProxy.js               # WebSocket passthrough (disabled in Moriarty config)
├── public/admin/index.html      # Built-in Admin Dashboard served at /_shield/ui
├── admin-ui/                    # React 19 + Vite + Tailwind CSS v4 dashboard source
├── schema.sql                   # web_shield MySQL schema (blocked_ips, security_events)
├── docker-compose.yml           # mysql:8.4 + shield + cloudflared + Moriarty api stack
├── Dockerfile                   # Hardened read-only container image for Web-Shield
├── config.api.json              # Production config for moriarty.gcettb.in
├── config.moriarty.example.json # Template for Moriarty integration
├── .env.example                 # Environment variable template (never commit .env!)
└── docs/
    ├── senior_deploy_guide.md   # Step-by-step VPS + Hostinger deployment handover
    ├── DEPLOY.md                # General Cloudflare Tunnel + Docker guide
    ├── MORIARTY_INTEGRATION.md  # Moriarty-specific route & config notes
    └── LAUNCH_STATUS.md         # Build status & test checklist
```

## Quick Start (Local Development)

1. **Install dependencies and run tests:**
   ```bash
   npm install
   npm test
   ```
   All `62/62` automated tests should pass.

2. **Initialize MySQL (local testing):**
   Run `schema.sql` against your local MySQL 8 instance (PowerShell example):
   ```powershell
   Get-Content .\schema.sql -Raw | & "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe" -u root -p
   ```

3. **Configure `.env`:**
   Copy `.env.example` to `.env` and fill in `SHIELD_SECRET`, `SHIELD_ADMIN_KEY`, `SHIELD_DB_*`, `SHIELD_DB_SSL=self-signed` (for MySQL 8 `caching_sha256_password` TLS), and `SHIELD_UPSTREAM_HOST=127.0.0.1` / `SHIELD_UPSTREAM_PORT=4000`.

4. **Run:**
   ```bash
   npm start
   ```
   - Gateway: `http://127.0.0.1:8080`
   - Admin Dashboard: `http://127.0.0.1:8080/_shield/ui` (sign in with `SHIELD_ADMIN_KEY`)

## Production Deployment

Full step-by-step instructions for deploying **Web-Shield + Moriarty Backend + MySQL 8.4 + Cloudflare Tunnel** on a Linux VPS and rebuilding the **Hostinger** frontend are in [docs/senior_deploy_guide.md](docs/senior_deploy_guide.md).

## Security Notes

- **Never commit `.env` files**—use `.gitignore` to exclude `.env`, `.env.*` (except `.env.example`), and `node_modules/`.
- **Admin UI Lockdown:** `/_shield/ui`, `/_shield/api/*`, and `/_shield/purge` return `404` to any IP not listed in `admin.allowedIps`.
- **Database Isolation:** Web-Shield uses its own `web_shield` database and `shield_app` user, separate from `moriarty_hackathon` (`moriarty_app`). The Docker MySQL image grants `shield_app` all privileges on `web_shield`; for least privilege (`SELECT, INSERT, UPDATE, DELETE`), apply the grant shown in `schema.sql`.
- **Automatic Retention:** `security_events` older than `14` days and expired bans are pruned hourly in bounded batches.
- **No Unprotected Origin:** Neither port `8080`, `4000`, nor `3306` is published publicly in `docker-compose.yml`—all public traffic enters exclusively through `cloudflared`.

## License / Ownership

Private project repository for Moriarty Hackathon (`moriarty.gcettb.in`). Built on Node.js 20/22+ ESM.
