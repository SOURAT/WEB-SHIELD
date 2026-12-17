# Integrating Web-Shield with the Moriarty hackathon site

Based on the `Moriarty-main` source: React/Vite frontend, vanilla Node + MySQL backend (`/api/v1/*`), cookie sessions
(`moriarty_sid`) with CSRF (`X-CSRF-Token`), email + password sign-up with email OTP, admin/super-admin 2FA,
Cloudinary signed uploads, a public CMS (`/api/v1/public/*`).

Use `config.moriarty.example.json` (copy to `config.api.json`). Every path in it was checked against the router.

## 1. Domains (this decides whether login works)
Sessions are cookies with `SameSite=Lax`. They only work when the frontend and the API are **same-site**:

| Frontend | API | Works? |
| --- | --- | --- |
| `https://moriarty.example.com` | `https://api.moriarty.example.com` | yes (same site) |
| `https://something.vercel.app` | `https://api.example.com` | **no** (cross-site; browsers drop the cookie) |

So put the frontend on your own domain too (Vercel and Hostinger both support custom domains). Vercel preview URLs
will not be able to log in against the API. Set:
- backend `.env`: `COOKIE_SECURE=true`, `COOKIE_SAME_SITE=Lax`, `CORS_ALLOWED_ORIGINS=https://moriarty.example.com`
- frontend `.env`: `VITE_API_BASE_URL=https://api.moriarty.example.com/api/v1`
- `config.api.json`: replace `moriarty.example.com` in `cors`, `turnstile.expectedHostnames`.

## 2. Run the backend in the same compose stack
> The patched Moriarty ZIP already contains `backend/Dockerfile` (below), the `RATE_LIMIT_SCALE` change (3a) and the Turnstile
> code in the four forms (3b). Only the deployment steps remain on your side.

The backend Dockerfile (included in the patched ZIP):
```dockerfile
FROM node:22-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY src ./src
COPY scripts ./scripts
COPY migrations ./migrations
USER node
EXPOSE 4000
CMD ["node", "src/server.js"]
```
and enable the `api` block in `docker-compose.yml`:
```yaml
  api:
    build: ../Moriarty-main/backend
    restart: unless-stopped
    env_file: ../Moriarty-main/backend/.env     # production values, never committed
    environment:
      HOST: 0.0.0.0
      PORT: "4000"
      DB_HOST: mysql
    expose: ["4000"]                            # not published: only the shield can reach it
    depends_on:
      mysql: { condition: service_healthy }
    networks: [internal]
```
Create the app's own database and user on the same MySQL server (separate from `web_shield`), then migrate:
```bash
docker compose exec mysql mysql -uroot -p -e "CREATE DATABASE moriarty_hackathon CHARACTER SET utf8mb4; \
  CREATE USER 'moriarty_app'@'%' IDENTIFIED BY '<strong password>'; \
  GRANT ALL ON moriarty_hackathon.* TO 'moriarty_app'@'%';"
docker compose run --rm api npm run migrate
docker compose run --rm api npm run seed:superadmin
```
`SHIELD_UPSTREAM_HOST=api` and port `4000` are already the defaults in `config.moriarty.example.json`.
The API must not be reachable any other way: its `getClientIp` trusts the first `X-Forwarded-For` value, which is safe
only because Web-Shield overwrites that header with the verified client IP.

## 3. Changes needed in the Moriarty code

### 3a. The app's own per-IP limits are too low for a college network (important)
`backend/src/modules/auth/index.js` limits **per IP** per 15 min: signup 10, OTP 15, login 20, MFA 20, forgot-password 10;
`publicCms` inquiries 5; `userPortal` payment 15, upload-sign 30. One lab of students behind one IP will hit these
(the 11th student registering is refused), regardless of Web-Shield. Web-Shield now does the per-account limiting, so
scale the app's limits up. In `backend/src/core/middleware.js`:
```js
const SCALE = Number(process.env.RATE_LIMIT_SCALE) || 1;

export function rateLimit({ key, windowMs, max }) {
  max = Math.ceil(max * SCALE);          // add this line
  return async (req, res) => { /* unchanged */ };
}
```
and set `RATE_LIMIT_SCALE=20` in the backend `.env`. (Keep the limiter: it is a useful second layer.)

### 3b. Turnstile on the frontend
The API's CORS allows only `Content-Type, X-CSRF-Token, Idempotency-Key`, so send the token **in the JSON body** as
`cf-turnstile-response` (not as a header). Use the `useTurnstile` hook from `docs/DEPLOY.md`, then for each of
`/auth/register`, `/auth/signup`, `/auth/login`, `/auth/forgot-password`, `/auth/resend-otp`, `/public/inquiries`:
```js
const { el, token, reset } = useTurnstile();           // render <div ref={el} /> in the form
await apiClient.post('/auth/login', { email, password, 'cf-turnstile-response': token });
reset();                                                // tokens are single use
```
With `"errorFormat": "envelope"` (set in `config.moriarty.example.json`) Web-Shield's own errors use the same
`{ ok:false, error:{ code, message } }` shape as your API, so `err.message` in the existing toasts is the real text.
Codes: `TURNSTILE_REQUIRED`, `TURNSTILE_FAILED` (403), `TURNSTILE_UNAVAILABLE` (503), `RATE_LIMITED` (429, see `Retry-After`). The widget must be allowed by your
frontend's Content-Security-Policy (`https://challenges.cloudflare.com`).

### 3c. Public pages and cache freshness
Public CMS responses (`bootstrap`, `notices`, `faqs`, `gallery`, `terms`) are cached 15-60 s, per allow-listed origin
(the API sends `Vary: Origin`, which Web-Shield handles with `varyOrigin: true`). After an admin edit, visitors may see
the old version for up to a minute. If that matters, call `POST http://shield:8080/_shield/purge` with header
`x-shield-admin: <SHIELD_ADMIN_KEY>` and body `{"prefix":"/api/v1/public"}` after admin saves.

### 3d. Secrets in `backend/.env.example`
It contains sample values (`TOTP_ENCRYPTION_KEY=0123...`, `SUPERADMIN_PASSWORD=ChangeMe1234!`). Generate a real
`TOTP_ENCRYPTION_KEY` (64 hex chars), set a strong super-admin password, and change it after first login.

## 4. What the config does for this site
| Section | Effect |
| --- | --- |
| `rateLimits.default` 900/min per IP | A whole lab can browse at once. |
| `strict.paths` + `accountFields: ["email"]` | Login/register/OTP/forgot/reset are limited **per email** (15 per 15 min), never banning the shared IP. |
| `accountCookies: ["moriarty_sid"]`, `noAccount: "ceiling"` | Requests with no email (MFA code, upload signing, payments) are limited **per session**; anonymous ones only hit a 600-per-IP throttle, no bans. |
| `turnstile.routes` | Human check on sign-up, login, password reset, OTP resend and the contact form, before the per-account counter, so bots cannot lock students out. |
| `cors` | Browser can read errors Web-Shield itself returns. |
| `errorFormat: "envelope"` | Web-Shield's own errors match your API's `{ ok, error:{ code, message } }`, so the frontend toasts show the real message. |
| `accountFields: ["email","senderEmail","challengeToken"]` | Per-account keys for auth bodies, the contact form (`senderEmail`) and the MFA step (`challengeToken`). |
| `cacheRoutes` (`varyOrigin`) | Public CMS GETs served from cache; DB load drops during traffic spikes. |
| `waf.bodyExemptPaths` | Student/admin text (PPT write-ups, CMS content) is not scanned for attack patterns; auth bodies still are. Paths and queries are always scanned. |
| `websocket.enabled: false` | The site has no WebSockets; upgrades are refused. |
| `admin.allowedIps` | `/_shield/ui` and `/_shield/api` only from your IP (add it) and the Docker network. |

## 5. Verify on the server
```bash
curl -s https://api.moriarty.example.com/api/v1/health                      # {"success":true,...} via the shield
curl -s -X POST https://api.moriarty.example.com/api/v1/auth/login -H 'content-type: application/json' \
     -d '{"email":"a@b.c","password":"x"}'                                    # 403 {"code":"turnstile_required"}
curl -s -o /dev/null -w '%{http_code}\n' https://api.moriarty.example.com/_shield/ui   # 404 unless your IP is allowed
```
Then register and log in through the real frontend on two phones on the college Wi-Fi, check the dashboard shows
real visitor IPs, and try five wrong passwords for one account to see the 429 for that email only.
