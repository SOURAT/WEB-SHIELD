# Senior Deployment & Handover Guide — Web-Shield + Moriarty

This guide documents **all 3 ways** to deploy **Web-Shield** (`api.moriarty.gcettb.in`) and the **Moriarty backend** (`Moriarty-patched`), plus how to update the static React frontend hosted on **Hostinger** (`moriarty.gcettb.in`).

---

## 1. What Is Already Done & Verified

- **Cloudflare Turnstile widget** created for `moriarty.gcettb.in` (Managed mode).
- **Cloudflare Tunnel** created (`moriarty-api`) with published application route:
  - `api.moriarty.gcettb.in` → `http://shield:8080`
- **Web-Shield (`web-shield/`):**
  - `modules/storage.js` patched with optional MySQL 8 TLS (`SHIELD_DB_SSL=self-signed` or `true`) to resolve `PUBLIC_KEY_RETRIEVAL_NOT_ALLOWED`.
  - `config.api.json` configured for `moriarty.gcettb.in` (`errorFormat: "envelope"`, `trustProxyHeader: "cf-connecting-ip"`, `botProtection.enabled: false`, Turnstile enabled on all 6 sensitive routes, `varyOrigin: true` caching on 5 public `GET` routes, `admin.allowedIps` set).
  - `docker-compose.yml` updated with `SHIELD_DB_SSL: self-signed`, `DB_SSL: self-signed`, and the Moriarty `api` service block.
  - Verified locally with `storage: mysql` (**99.1% cache hit rate**, **5,976 req/s** cached burst, Turnstile `403`, per-account `429`, WAF `403` + auto-ban at 20 strikes).
- **Moriarty (`Moriarty-main/` from `Moriarty-patched.zip`):**
  - `backend/Dockerfile` included (Node 22 Alpine, healthcheck on `/api/v1/health`).
  - `backend/src/core/db.js` patched with optional TLS (`DB_SSL=self-signed`).
  - `RATE_LIMIT_SCALE` wired and tested (`3/3` passing in `tests/rate-limit-scale.test.js`).
  - Turnstile helper (`frontend/src/lib/turnstile.jsx`) wired into Login, Register, Forgot Password, and Contact forms (sends `cf-turnstile-response` in the JSON body, so no CORS header change is required).
  - `frontend` production build verified (`vite build` completed in `834 ms`, `0` errors).

---

## 2. Choose Your Deployment Path

Hostinger **shared Web Hosting** only serves static frontend files (`dist/`) and **cannot** run Docker. Pick whichever option matches your infrastructure and budget:

| Option | Infrastructure Needed | Cost | Uses `cloudflared`? | Difficulty |
| --- | --- | --- | --- | --- |
| **Option 1: Linux VPS + Docker Compose** *(Recommended)* | Hostinger VPS, DigitalOcean, Hetzner, or Oracle Cloud Always Free (Ubuntu, 2 vCPU / 4 GB RAM) | Free (Student Pack / Oracle Free) or small monthly VPS | **Yes** (zero open inbound ports) | Easiest / cleanest |
| **Option 2: Managed PaaS (No VPS)** | Render, Railway, or Fly.io + managed MySQL (Railway MySQL, Aiven Free, or TiDB Serverless) | Free tier or pay-as-you-go | **No** (uses platform HTTPS URL) | Medium |
| **Option 3: Hostinger Node.js Web App (No Docker)** | Hostinger Business/Cloud plan with **Node.js Web App** support + Hostinger MySQL | Included if plan supports Node.js | **No** | Manual |

---

## 3. Secrets & Environment Variables (Share Privately — Never via GitHub)

### A. Web-Shield (`web-shield/.env`)
- `SHIELD_SECRET` — 64-char random hex (`node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`)
- `SHIELD_ADMIN_KEY` — 64-char random hex (used to sign into `/_shield/ui`)
- `SHIELD_STORAGE=mysql`
- `SHIELD_DB_HOST` — `mysql` (Option 1) or your managed MySQL host (Options 2/3)
- `SHIELD_DB_PORT=3306`
- `SHIELD_DB_USER=shield_app`
- `SHIELD_DB_NAME=web_shield`
- `SHIELD_DB_SSL` — `self-signed` (Docker MySQL 8.4) or `true` (CA-signed cloud MySQL)
- `SHIELD_DB_PASSWORD` — strong random password (**must match `MYSQL_PASSWORD`** in Option 1; rotate from any local test password)
- `TURNSTILE_SECRET` — **Secret Key** from Cloudflare Turnstile (`moriarty.gcettb.in` widget)
- `SHIELD_UPSTREAM_HOST` — `api` (Option 1) or backend internal host (Options 2/3)
- `SHIELD_UPSTREAM_PORT=4000`
- **Option 1 only:** `MYSQL_ROOT_PASSWORD`, `MYSQL_USER=shield_app`, `MYSQL_PASSWORD`, `CLOUDFLARE_TUNNEL_TOKEN`

### B. Moriarty Backend (`Moriarty-main/backend/.env`)
- `NODE_ENV=production`
- `PORT=4000`, `HOST=0.0.0.0`
- `CORS_ALLOWED_ORIGINS=https://moriarty.gcettb.in`
- `COOKIE_SECURE=true`, `COOKIE_SAME_SITE=Lax`
- `RATE_LIMIT_SCALE=20` *(prevents shared college Wi-Fi lockouts)*
- `DB_HOST` — `mysql` (Option 1) or managed MySQL host (Options 2/3)
- `DB_PORT=3306`, `DB_USER=moriarty_app`, `DB_NAME=moriarty_hackathon`
- `DB_SSL=self-signed` *(or leave empty if your managed MySQL handles TLS externally)*
- `DB_PASSWORD` — strong random password for `moriarty_app`
- Real `TOTP_ENCRYPTION_KEY`, `SUPERADMIN_EMAIL`, `SUPERADMIN_PASSWORD`, SMTP credentials, and Cloudinary keys.

### C. Hostinger Frontend (`Moriarty-main/frontend/.env` — build time)
- `VITE_API_BASE_URL=https://api.moriarty.gcettb.in/api/v1`
- `VITE_TURNSTILE_SITE_KEY=<public Turnstile Site Key>`

> **Rollout order matters:** Do **not** upload the new Hostinger `dist/` until the backend + Web-Shield are live at `https://api.moriarty.gcettb.in`. Conversely, do not point the old frontend at Web-Shield while `turnstile.enabled: true`, or logins/signups/inquiries will return `403`.

---

## 4. Option 1 — Linux VPS with Docker Compose (Recommended)

Works on **Hostinger VPS**, DigitalOcean, Hetzner, AWS EC2, or **Oracle Cloud Always Free** (Ubuntu 22.04/24.04).

### Step 1: Connect and install Docker (skip if pre-installed)
```bash
ssh root@<VPS_IP>
curl -fsSL https://get.docker.com | sh
docker --version && docker compose version
```

### Step 2: Clone both repositories side by side (sibling folders)
Do **not** nest `web-shield` inside `Moriarty-main`. `docker-compose.yml` references `../Moriarty-main/backend`.
```bash
mkdir -p /opt/moriarty && cd /opt/moriarty
git clone <WEB_SHIELD_PRIVATE_REPO_URL> web-shield
git clone <MORIARTY_REPO_URL> Moriarty-main
```

### Step 3: Place both real `.env` files on the VPS
Upload/create:
- `/opt/moriarty/web-shield/.env`
- `/opt/moriarty/Moriarty-main/backend/.env`

### Step 4: Validate and start all 4 services
```bash
cd /opt/moriarty/web-shield
docker compose config --quiet
docker compose up -d --build
docker compose ps
```
All four services (`mysql`, `shield`, `api`, `cloudflared`) should show `running` / `healthy`. No inbound ports (`8080`, `4000`, `3306`) need to be opened in the firewall—keep only SSH port `22` open.

### Step 5: Initialize Moriarty's database (first deploy only)
Web-Shield's `web_shield` database and `shield_app` user are created automatically by `schema.sql` on first MySQL boot. Create Moriarty's separate database and user manually, then migrate and seed:
```bash
# Replace <MORIARTY_DB_PASSWORD> with the value in Moriarty-main/backend/.env
docker compose exec mysql mysql -uroot -p -e "
  CREATE DATABASE IF NOT EXISTS moriarty_hackathon CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
  CREATE USER IF NOT EXISTS 'moriarty_app'@'%' IDENTIFIED BY '<MORIARTY_DB_PASSWORD>';
  GRANT ALL PRIVILEGES ON moriarty_hackathon.* TO 'moriarty_app'@'%';
  FLUSH PRIVILEGES;
"

docker compose run --rm api npm run migrate
docker compose run --rm api npm run seed:superadmin
```

---

## 5. Option 2 — Managed PaaS (No VPS: Render / Railway / Fly.io)

Use this if you do **not** want to manage a Linux VPS or Docker Compose.

### Step 1: Create a managed MySQL database
Provision MySQL on **Railway MySQL**, **Aiven Free MySQL**, or **TiDB Cloud Serverless**. Then run:
- `web-shield/schema.sql` to create `web_shield` (`blocked_ips`, `security_events`) and the `shield_app` user.
- Create the `moriarty_hackathon` database and `moriarty_app` user.

### Step 2: Deploy `Moriarty-main/backend` (Private Service)
- Point the service at `Moriarty-main/backend` (uses its `Dockerfile`, port `4000`).
- **Keep it private** (no public domain—only reachable by Web-Shield via the platform's internal network).
- Set all variables from **Section 3B**, pointing `DB_HOST` / `DB_PORT` at your managed MySQL.
- Run migrations and seed once via the platform shell/job:
  ```bash
  npm run migrate
  npm run seed:superadmin
  ```

### Step 3: Deploy `web-shield` (Public Web Service)
- Point the service at `web-shield/` (uses its `Dockerfile`, port `8080`).
- Attach custom domain `api.moriarty.gcettb.in` (DNS CNAME to the PaaS target—`cloudflared` is **not** needed here).
- Set all variables from **Section 3A** (excluding `MYSQL_ROOT_PASSWORD`, `MYSQL_USER`, `MYSQL_PASSWORD`, and `CLOUDFLARE_TUNNEL_TOKEN`), with:
  - `SHIELD_LISTEN_HOST=0.0.0.0`
  - `SHIELD_CONFIG=/app/config/config.json` (mount or copy `config.api.json` into the container)
  - `SHIELD_UPSTREAM_HOST=<private hostname of your Moriarty backend service>`
  - `SHIELD_UPSTREAM_PORT=4000`
  - `SHIELD_TRUST_PROXY=1` (or `2` if Cloudflare proxy sits in front of the PaaS)
  - `SHIELD_DB_SSL=true` (for CA-signed managed MySQL certs) or `self-signed`

---

## 6. Option 3 — Hostinger Node.js Web App (No Docker)

Use this **only** if your Hostinger plan explicitly includes **Node.js Web App** support.

### Step 1: Prepare MySQL databases in Hostinger hPanel
1. Create two databases in **Databases → Management**:
   - `web_shield` (user: `shield_app`) — import `web-shield/schema.sql` via phpMyAdmin.
   - `moriarty_hackathon` (user: `moriarty_app`).

### Step 2: Deploy `Moriarty-main/backend`
1. Upload `Moriarty-main/backend/` and create `.env` from **Section 3B** (with Hostinger's `DB_HOST`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`, and `PORT=4000`).
2. Via Hostinger SSH/Node terminal:
   ```bash
   npm ci --omit=dev
   npm run migrate
   npm run seed:superadmin
   npm start
   ```

### Step 3: Deploy `web-shield` in front (if supported by plan)
1. Upload `web-shield/` (with `config.api.json` copied to `config.json`) and create `.env` from **Section 3A** (`SHIELD_UPSTREAM_HOST=127.0.0.1`, `SHIELD_UPSTREAM_PORT=4000`, `SHIELD_DB_SSL=self-signed` if needed).
2. Run:
   ```bash
   npm ci --omit=dev
   npm start
   ```
3. Point `api.moriarty.gcettb.in` to the Web-Shield Node app.

> **Note:** If Hostinger only allows **one** Node.js app on your plan, run `Moriarty-main/backend` there and put `web-shield` on a free PaaS (Option 2) or move to a small VPS (Option 1).

---

## 7. Rebuild & Upload Frontend on Hostinger (Required for All 3 Options)

1. In `Moriarty-main/frontend/`, confirm `.env` has:
   ```env
   VITE_API_BASE_URL=https://api.moriarty.gcettb.in/api/v1
   VITE_TURNSTILE_SITE_KEY=<your public Turnstile Site Key>
   ```
2. Build the production bundle:
   ```bash
   npm install
   npm run build
   ```
3. In **Hostinger hPanel → Websites → `moriarty.gcettb.in` → File Manager → `public_html/`**:
   - Remove the old build files (keep `.htaccess` if present).
   - Upload **all files inside `dist/`** directly into `public_html/`.

*(For Option 1, no extra DNS records are needed in Hostinger for `api.moriarty.gcettb.in`—Cloudflare Tunnel manages it.)*

---

## 8. Live Verification Checklist

```bash
# 1. HTTPS + Web-Shield health (expect {"ok":true,...})
curl -s https://api.moriarty.gcettb.in/_shield/health

# 2. Turnstile gate active (expect 403 turnstile_required)
curl -s -X POST https://api.moriarty.gcettb.in/api/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"email":"test@example.com"}'

# 3. Admin UI locked down from non-allowlisted IPs (expect 404)
curl -s -o /dev/null -w '%{http_code}\n' https://api.moriarty.gcettb.in/_shield/ui
```

Then:
- Open `https://api.moriarty.gcettb.in/_shield/ui` from an allow-listed IP (`admin.allowedIps` in `config.api.json`) and confirm visitor IPs show real client IPs (not Docker or Cloudflare IPs).
- Test **Register → OTP Verify → Login → Forgot Password → Contact Us** on `https://moriarty.gcettb.in` (ideally using two phones on college Wi-Fi).

---

## 9. Common Operations & Troubleshooting

| Task / Issue | Command / Fix |
| --- | --- |
| View live logs (Option 1) | `docker compose logs -f shield` or `docker compose logs -f api` |
| Apply config change (`config.api.json`) | `docker compose restart shield` |
| Update code (Option 1) | `git pull` in both repos, then `docker compose up -d --build` |
| `ERR_SSL_VERSION_OR_CIPHER_MISMATCH` on `api.moriarty.gcettb.in` | If `gcettb.in` (not `moriarty.gcettb.in`) is the root Cloudflare zone, free Universal SSL only covers one level. Change the tunnel hostname to `moriarty-api.gcettb.in` and update `VITE_API_BASE_URL`. |
| `PUBLIC_KEY_RETRIEVAL_NOT_ALLOWED` | Confirm `SHIELD_DB_SSL=self-signed` (in `web-shield/.env`) and `DB_SSL=self-signed` (in `api` env) are set. |
| Admin UI returns `404` | Add your current public IP to `admin.allowedIps` in `config.api.json` and restart `shield`. |
| Stale notice/FAQ after admin edit | Wait 15–60s for TTL expiry, or click **Purge** in `/_shield/ui` → **Cache Inspector**. |
