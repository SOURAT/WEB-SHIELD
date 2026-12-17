# Senior Deployment & Handover Guide — Web-Shield + Moriarty

This guide covers deploying **Web-Shield** (`api.moriarty.gcettb.in`) together with the **Moriarty backend** (`Moriarty-patched`) on a Linux VPS using Docker Compose, and updating the **Hostinger** static frontend (`moriarty.gcettb.in`).

---

## 1. What Is Already Done & Verified

- **Cloudflare Turnstile widget** created for `moriarty.gcettb.in` (Managed mode).
- **Cloudflare Tunnel** created (`moriarty-api`) with published application route:
  - `api.moriarty.gcettb.in` → `http://shield:8080`
- **Web-Shield (`web-shield/`):**
  - `modules/storage.js` patched with optional MySQL 8 TLS (`SHIELD_DB_SSL=self-signed`) to resolve `PUBLIC_KEY_RETRIEVAL_NOT_ALLOWED`.
  - `config.api.json` configured for `moriarty.gcettb.in` (`errorFormat: "envelope"`, `trustProxyHeader: "cf-connecting-ip"`, `botProtection.enabled: false`, Turnstile enabled on all 6 sensitive routes, `varyOrigin: true` caching on 5 public GET routes, `admin.allowedIps` set).
  - `docker-compose.yml` updated with `SHIELD_DB_SSL: self-signed`, `DB_SSL: self-signed`, and the Moriarty `api` service block.
  - Verified locally with `storage: mysql` (**99.1% cache hit rate**, **5,976 req/s** cached burst, Turnstile `403`, per-account `429`, WAF `403` + auto-ban at 20 strikes).
- **Moriarty (`Moriarty-main/` from `Moriarty-patched.zip`):**
  - `backend/Dockerfile` included (Node 22 Alpine, healthcheck on `/api/v1/health`).
  - `backend/src/core/db.js` patched with optional TLS (`DB_SSL=self-signed`).
  - `RATE_LIMIT_SCALE` wired and tested (`3/3` passing in `tests/rate-limit-scale.test.js`).
  - Turnstile helper (`frontend/src/lib/turnstile.jsx`) wired into Login, Register, Forgot Password, and Contact forms (sends `cf-turnstile-response` in the JSON body, so no CORS header change is required).
  - `frontend` production build verified (`vite build` completed in `834 ms`, `0` errors).

---

## 2. Required Server Layout (Sibling Folders)

Place both repositories **side by side** inside the same parent directory (do **not** nest `web-shield` inside `Moriarty-main`):

```text
/opt/moriarty/
├── web-shield/
└── Moriarty-main/
```

`web-shield/docker-compose.yml` builds the backend from `../Moriarty-main/backend` and loads `../Moriarty-main/backend/.env`.

---

## 3. Secrets & Environment Checklist (Share Privately — Never via GitHub)

### A. `/opt/moriarty/web-shield/.env`
- `SHIELD_SECRET` — 64-char random hex (generate with `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`)
- `SHIELD_ADMIN_KEY` — 64-char random hex (used to sign into `/_shield/ui`)
- `SHIELD_STORAGE=mysql`
- `SHIELD_DB_HOST=mysql`, `SHIELD_DB_PORT=3306`, `SHIELD_DB_USER=shield_app`, `SHIELD_DB_NAME=web_shield`, `SHIELD_DB_SSL=self-signed`
- `SHIELD_DB_PASSWORD` — strong random password (**must match `MYSQL_PASSWORD`**; rotate from any local test password)
- `MYSQL_ROOT_PASSWORD` — strong random root password for the Docker MySQL 8.4 container
- `MYSQL_USER=shield_app`, `MYSQL_PASSWORD` — same as `SHIELD_DB_PASSWORD`
- `CLOUDFLARE_TUNNEL_TOKEN` — token from Cloudflare Tunnel (`eyJhIjoi...`)
- `TURNSTILE_SECRET` — **Secret Key** from Cloudflare Turnstile (`moriarty.gcettb.in` widget)
- `SHIELD_UPSTREAM_HOST=api`, `SHIELD_UPSTREAM_PORT=4000`

### B. `/opt/moriarty/Moriarty-main/backend/.env`
- `NODE_ENV=production`
- `PORT=4000`, `HOST=0.0.0.0`
- `CORS_ALLOWED_ORIGINS=https://moriarty.gcettb.in`
- `COOKIE_SECURE=true`, `COOKIE_SAME_SITE=Lax`
- `RATE_LIMIT_SCALE=20` *(prevents shared college Wi-Fi lockouts)*
- `DB_HOST=mysql`, `DB_PORT=3306`, `DB_USER=moriarty_app`, `DB_NAME=moriarty_hackathon`, `DB_SSL=self-signed`
- `DB_PASSWORD` — strong random password for `moriarty_app`
- Real `TOTP_ENCRYPTION_KEY`, `SUPERADMIN_EMAIL`, `SUPERADMIN_PASSWORD`, SMTP credentials, and Cloudinary keys.

### C. Hostinger Frontend (`Moriarty-main/frontend/.env` — build time)
- `VITE_API_BASE_URL=https://api.moriarty.gcettb.in/api/v1`
- `VITE_TURNSTILE_SITE_KEY=<public Turnstile Site Key>`

> **Rollout order matters:** Do **not** upload the new Hostinger `dist/` until Step 4 & Step 6 below succeed. Conversely, keep the old frontend off the Turnstile-protected endpoint until the new `dist/` is uploaded, otherwise logins/signups/inquiries will receive `403`.

---

## 4. Deploy on the Linux VPS (Docker Compose)

> Requires a **VPS with Docker & Docker Compose** (Hostinger shared web hosting cannot run Docker).

```bash
cd /opt/moriarty/web-shield

# Validate YAML & required env vars
docker compose config --quiet

# Build and start mysql, shield, api, and cloudflared
docker compose up -d --build

# Check container health
docker compose ps
```

All four services (`mysql`, `shield`, `api`, `cloudflared`) should report `running` / `healthy`.

---

## 5. Initialize Moriarty's Database (First Deploy Only)

Web-Shield's `web_shield` database and `shield_app` user are created automatically by `schema.sql` on first MySQL boot. Create Moriarty's separate database and user manually, then migrate and seed:

```bash
# Replace <MORIARTY_DB_PASSWORD> with the value in Moriarty-main/backend/.env
docker compose exec mysql mysql -uroot -p -e "
  CREATE DATABASE IF NOT EXISTS moriarty_hackathon CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
  CREATE USER IF NOT EXISTS 'moriarty_app'@'%' IDENTIFIED BY '<MORIARTY_DB_PASSWORD>';
  GRANT ALL PRIVILEGES ON moriarty_hackathon.* TO 'moriarty_app'@'%';
  FLUSH PRIVILEGES;
"

# Run migrations and seed super admin
docker compose run --rm api npm run migrate
docker compose run --rm api npm run seed:superadmin
```

---

## 6. Rebuild & Upload Frontend on Hostinger

1. In `Moriarty-main/frontend/`, confirm `.env` has `VITE_API_BASE_URL` and `VITE_TURNSTILE_SITE_KEY`.
2. Run:
   ```bash
   npm install
   npm run build
   ```
3. In **Hostinger hPanel → Websites → `moriarty.gcettb.in` → File Manager → `public_html/`**:
   - Remove the old build files (keep `.htaccess` if present).
   - Upload **all files inside `dist/`** directly into `public_html/`.

*(No extra DNS records are needed in Hostinger for `api.moriarty.gcettb.in`—Cloudflare Tunnel manages it.)*

---

## 7. Live Verification Checklist

```bash
# 1. HTTPS + Cloudflare Tunnel + Web-Shield health (expect {"ok":true,...})
curl -s https://api.moriarty.gcettb.in/_shield/health

# 2. Turnstile gate active (expect 403 turnstile_required)
curl -s -X POST https://api.moriarty.gcettb.in/api/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"test@example.com"}'

# 3. Admin UI locked down from non-allowlisted IPs (expect 404)
curl -s -o /dev/null -w '%{http_code}\n' https://api.moriarty.gcettb.in/_shield/ui
```

Then:
- Open `https://api.moriarty.gcettb.in/_shield/ui` from an allow-listed IP (update `admin.allowedIps` in `config.api.json` if needed) and verify visitor IPs show real client IPs (not Docker or Cloudflare IPs).
- Test **Register → OTP Verify → Login → Forgot Password → Contact Us** on `https://moriarty.gcettb.in` (ideally using two phones on college Wi-Fi).

---

## 8. Common Operations & Troubleshooting

| Task / Issue | Command / Fix |
| --- | --- |
| View live logs | `docker compose logs -f shield` or `docker compose logs -f api` |
| Apply config change (`config.api.json`) | `docker compose restart shield` |
| Update code | Pull latest changes in both repos, then `docker compose up -d --build` |
| `ERR_SSL_VERSION_OR_CIPHER_MISMATCH` on `api.moriarty.gcettb.in` | If `gcettb.in` (not `moriarty.gcettb.in`) is the root Cloudflare zone, free Universal SSL only covers one level. Change the tunnel hostname to `moriarty-api.gcettb.in` and update `VITE_API_BASE_URL`. |
| `PUBLIC_KEY_RETRIEVAL_NOT_ALLOWED` | Confirm `SHIELD_DB_SSL=self-signed` (in `web-shield/.env`) and `DB_SSL=self-signed` (in `api` env) are set. |
| Admin UI returns `404` | Add your current public IP to `admin.allowedIps` in `config.api.json` and run `docker compose restart shield`. |
| Stale notice/FAQ after admin edit | Wait 15–60s for TTL expiry, or click **Purge** in `/_shield/ui` → **Cache Inspector**. |
