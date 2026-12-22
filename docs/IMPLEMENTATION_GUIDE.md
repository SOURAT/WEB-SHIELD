# Web-Shield v2.2.0 — Implementation Guide

This guide walks through placing **Web-Shield** in front of any new or existing website, API, or multi-service stack.

---

## 1. How Web-Shield Sits in Your Architecture

Web-Shield is an HTTP/HTTPS/HTTP2/WebSocket reverse proxy. Your backend application stays private on `127.0.0.1` (or an internal Docker network) while Web-Shield handles public traffic:

```
Internet ──► Web-Shield (:80 / :443) ──► Your App(s) (127.0.0.1:3000, :8000, etc.)
                 │
                 ├──► Storage DB (SQLite / MySQL / PostgreSQL)
                 └──► Optional Redis / Valkey (for multi-node clusters)
```

Your backend needs **zero SDKs and zero code changes** — just bind it to localhost/private network so users cannot bypass Web-Shield.

---

## 2. Choose Your Storage Mode

Copy `.env.example` to `.env` and generate two strong secrets:

```bash
node -e "console.log('SHIELD_SECRET=' + require('crypto').randomBytes(32).toString('hex'))"
node -e "console.log('SHIELD_ADMIN_KEY=' + require('crypto').randomBytes(32).toString('hex'))"
```

Then pick the storage backend that matches your deployment:

### Option A: SQLite (Fastest for Single VPS / Sidecar)
Zero external database setup. Uses `better-sqlite3` if compiled, or automatically falls back to built-in `sql.js` (WASM) with schema auto-initialization:
```env
SHIELD_STORAGE=sqlite
SHIELD_DB_PATH=./data/web-shield.sqlite
```

### Option B: PostgreSQL (Supabase, Neon, RDS, Self-Hosted)
```env
SHIELD_STORAGE=postgres
SHIELD_DB_URL=postgres://shield_app:strongpassword@127.0.0.1:5432/web_shield
# Or set SHIELD_DB_HOST, SHIELD_DB_PORT=5432, SHIELD_DB_USER, SHIELD_DB_PASSWORD, SHIELD_DB_NAME
SHIELD_DB_SSL=require
```
Tables are created automatically on first boot (`SHIELD_DB_AUTO_INIT=true`), or you can apply `schema.postgres.sql` manually.

### Option C: MySQL / MariaDB (InnoDB)
Apply `schema.sql` once, then configure:
```env
SHIELD_STORAGE=mysql
SHIELD_DB_HOST=127.0.0.1
SHIELD_DB_PORT=3306
SHIELD_DB_USER=shield_app
SHIELD_DB_PASSWORD=strongpassword
SHIELD_DB_NAME=web_shield
```

---

## 3. Configure Routing for Your Website or Multi-Project Stack

Edit `config.json` (or point `SHIELD_CONFIG=/path/to/config.json`).

### Single Website / API Example
```json
{
  "listenHost": "0.0.0.0",
  "listenPort": 8080,
  "upstream": { "host": "127.0.0.1", "port": 3000 },
  "trustProxy": false,
  "streamPaths": ["/api/chat/stream", "/api/uploads"]
}
```
Works identically regardless of stack:
- **Node.js / Express / Next.js**: bind app to `127.0.0.1:3000`
- **Python / FastAPI / Django**: `uvicorn main:app --host 127.0.0.1 --port 8000`
- **Go / Rust / Java**: listen on `127.0.0.1:8081`
- **PHP / Laravel / Nginx-FPM**: proxy to local Nginx/FrankenPHP on `127.0.0.1:8082`

### Multi-Project & Microservices Routing Example
Route multiple domains, subpaths, canary rollouts, and backup servers through one Web-Shield instance:

```json
{
  "routes": [
    {
      "name": "main-api",
      "host": "api.example.com",
      "pathPrefix": "/v1",
      "stripPrefix": false,
      "cors": {
        "enabled": true,
        "origins": ["https://app.example.com"],
        "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        "headers": ["Authorization", "Content-Type"],
        "credentials": true,
        "maxAge": 600
      },
      "upstreams": [
        { "host": "127.0.0.1", "port": 4001, "weight": 90, "healthPath": "/health" },
        { "host": "127.0.0.1", "port": 4002, "weight": 10, "healthPath": "/health" }
      ]
    },
    {
      "name": "grpc-or-h2-service",
      "host": "api.example.com",
      "pathPrefix": "/h2",
      "upstreams": [
        { "host": "127.0.0.1", "port": 50051, "protocol": "h2c" }
      ]
    },
    {
      "name": "marketing-site",
      "host": "example.com",
      "pathPrefix": "/",
      "upstreams": [
        { "host": "127.0.0.1", "port": 3000 }
      ]
    }
  ],
  "healthCheck": {
    "enabled": true,
    "intervalMs": 10000,
    "timeoutMs": 3000,
    "unhealthyThreshold": 2
  }
}
```

---

## 4. Choose How You Terminate HTTPS (TLS)

### Mode 1: Standalone Auto-HTTPS (Built-In Let's Encrypt ACME v2)
Best when running directly on a VPS with ports 80 and 443 open:
```json
{
  "listenHost": "0.0.0.0",
  "listenPort": 443,
  "trustProxy": false,
  "tls": {
    "enabled": true,
    "redirectHttpPort": 80,
    "acmeWebroot": "./certs/acme-webroot",
    "certPath": "./certs/fullchain.pem",
    "keyPath": "./certs/privkey.pem",
    "acme": {
      "enabled": true,
      "email": "ops@example.com",
      "domains": ["example.com", "api.example.com"],
      "staging": false
    }
  }
}
```
Port 80 must be reachable from the internet and each domain's DNS must point at this server (Let's Encrypt connects to it). Start with `"staging": true` to avoid production rate limits (staging certificates are not trusted by browsers). The account key is saved next to `certPath`. Web-Shield serves HTTP-01 challenges from `acmeWebroot` on port 80, redirects other HTTP traffic with `308 Permanent Redirect`, provisions/renews certificates, and hot-reloads them with zero dropped connections.

### Mode 2: Existing Certificates (Certbot / Manual)
Set `SHIELD_TLS_CERT` and `SHIELD_TLS_KEY` (or `tls.certPath` / `tls.keyPath`). Web-Shield watches the cert files and hot-reloads them automatically when Certbot renews.

### Mode 3: Behind Cloudflare Tunnel / Cloud Load Balancer
Keep `tls.enabled: false` and set `trustProxy` to the number of proxies in front of Web-Shield (`1` for a single Cloudflare Tunnel, ALB or Nginx) and, for Cloudflare, `trustProxyHeader` to `"cf-connecting-ip"`. The default is `false`: forwarded headers are ignored, so a visitor cannot fake their IP. Only turn it on when Web-Shield is reachable *only* through your proxy. See `docs/DEPLOY.md` for the full Cloudflare Tunnel Docker Compose setup.

---

## 5. Roll Out WAF & Rate Limiting Safely

Never turn on strict blocking blindly on an existing production site. Roll out in two phases:

### Phase 1: Audit (Dry-Run) Mode
```json
{
  "waf": {
    "enabled": true,
    "mode": "audit",
    "inspectHeaders": true,
    "maxBodyInspectBytes": 65536
  }
}
```
In `"audit"` mode, Web-Shield logs matched rules and records metrics without blocking legitimate users.

### Phase 2: Enforce + Route-Specific Exceptions
Once you verify no false positives, switch to `"mode": "block"`. If a specific route (like a CMS rich-text editor) legitimately sends HTML or SQL-like strings, override only that route:
```json
{
  "waf": {
    "enabled": true,
    "mode": "block",
    "routeOverrides": [
      { "pathPrefix": "/api/cms/articles", "mode": "audit", "disabledRules": ["xss"] }
    ]
  }
}
```

### Protecting Auth Endpoints (Strict Tier)
Configure `rateLimits.strictPaths` (e.g. `["/api/login", "/api/auth", "/api/reset-password"]`) so credential-stuffing attacks are throttled both per IP and per targeted account identifier.

---

## 6. Alerts, Metrics, & Admin Dashboard

### Alert Webhooks (Discord, Slack, or Generic JSON)
```json
{
  "alerts": {
    "enabled": true,
    "cooldownMs": 60000,
    "webhooks": [
      { "url": "https://discord.com/api/webhooks/...", "format": "discord", "events": ["ban", "upstream_down", "waf_spike"] },
      { "url": "https://hooks.slack.com/services/...", "format": "slack", "events": ["upstream_down"] }
    ]
  }
}
```

### Admin Dashboard & Scoped Keys
- Access the React dashboard at `/_shield/ui`.
- Use `SHIELD_ADMIN_KEY` for full operator actions (ban/unban, cache flush, config reload).
- Use `SHIELD_READONLY_KEY` (or `admin.keys` in `config.json`) for monitoring tools and read-only operators.
- Check live upstream health anytime via the **Upstreams** tab or `GET /_shield/api/upstreams`.

### Prometheus Scraping & Grafana Dashboard
- Use the pre-wired scrape config in `deploy/prometheus.yml` (set `X-Shield-Admin` to your `SHIELD_READONLY_KEY`).
- Import `deploy/grafana-dashboard.json` directly into Grafana (**Dashboards → Import**) and select your Prometheus datasource to get instant panels for RPS, blocks by security layer, WAF audits, cache hit ratio, active bans, WebSockets, upstream errors, and RSS memory.

### Zero-Downtime Config Reload
After editing `config.json`:
```bash
# Option 1: Send SIGHUP
kill -HUP $(pgrep -f "node server.js")

# Option 2: Call Admin API
curl -X POST http://127.0.0.1:8080/_shield/api/reload \
  -H "X-Shield-Admin: $SHIELD_ADMIN_KEY"
```
Invalid configs are rejected by `configValidator.js` before touching the live gateway.

---

## 7. Scaling Horizontally & Hardening L4

### Multi-Node Cluster (Redis / Valkey / Dragonfly)
Run multiple Web-Shield instances behind DNS round-robin or an L4 load balancer and set:
```env
SHIELD_REDIS_URL=redis://10.0.0.10:6379
```
All replicas automatically share atomic rate-limit counters and synchronize IP bans and cache flushes in real time.

### L4 Socket Guard + Linux `nftables`
1. Enable the built-in per-IP concurrent TCP connection cap in `config.json`:
   ```json
   { "network": { "maxConnectionsPerIp": 100 } }
   ```
2. On a public Linux VPS, apply the companion kernel firewall template in `deploy/nftables.web-shield.conf` (review SSH port and interface rules before loading):
   ```bash
   sudo nft -c -f deploy/nftables.web-shield.conf   # syntax check first
   sudo nft -f deploy/nftables.web-shield.conf      # apply
   ```
