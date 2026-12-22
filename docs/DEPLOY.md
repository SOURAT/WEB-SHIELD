# Deploying Web-Shield behind Cloudflare Tunnel (no Nginx)

```
Browser ── React (static host, e.g. Hostinger) ── https://example.com
   │
   └── fetch https://api.example.com
          → Cloudflare (DDoS, TLS, Bot Fight Mode)
          → cloudflared  (outbound tunnel, no open inbound ports)
          → Web-Shield :8080  (rate limits, per-account limits, WAF, bans, Turnstile, cache)
          → your Node API :3000 → your MySQL
```

This is the layout for **a React frontend hosted separately plus a vanilla Node + MySQL API**. The browser never loads
an HTML page from the shield, so the Proof-of-Work page is turned off (`botProtection.enabled: false`) and
**Cloudflare Turnstile** is used on sensitive routes instead.

## What you need
- A domain on Cloudflare (free plan is enough).
- A Linux server with Docker + Docker Compose (any VPS; a Hostinger VPS works, shared hosting does not).
- Your Node API reachable from that server.

## 1. Cloudflare setup (dashboard menu names change; follow Cloudflare's current docs if they differ)
1. **Turnstile**: create a widget for `example.com` (and `www`). Note the **site key** (goes in React) and the
   **secret key** (goes in `.env` as `TURNSTILE_SECRET`).
2. **Tunnel**: Zero Trust -> Networks -> Tunnels -> create a *Cloudflared* tunnel. Copy its **token**
   (`CLOUDFLARE_TUNNEL_TOKEN`). Add a **public hostname**: `api.example.com` -> service `HTTP` -> `shield:8080`.
3. **Bot Fight Mode** (Security -> Bots): on. Free-plan Bot Fight Mode cannot be skipped by custom rules, so if it
   blocks a legitimate automated caller (payment webhook, monitor), either turn it off for the zone and rely on
   Turnstile + Web-Shield, or upgrade for Super Bot Fight Mode.
4. **SSL/TLS**: the tunnel encrypts the Cloudflare -> server hop. Keep "Always use HTTPS" on.

## 2. Server setup
```bash
unzip web-shield-*.zip && cd web-shield
cp .env.example .env                       # fill EVERY value (random SHIELD_SECRET / SHIELD_ADMIN_KEY, DB passwords, tokens)
cp config.api.example.json config.api.json # edit domains, routes, admin.allowedIps
docker compose up -d --build
docker compose ps                          # all three should be "healthy"/running
docker compose logs -f shield
```
Generate secrets with: `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`.

### Edit `config.api.json`
| Key | Set it to |
| --- | --- |
| `upstream.host/port` | Where your API listens. Prefer running it as a compose service (see the commented `api` block) and set `SHIELD_UPSTREAM_HOST=api`. An API on the host must listen on an address the Docker bridge can reach (not only `127.0.0.1`). |
| `rateLimits.strict.paths` | Login, register, OTP, password reset, mail, contact. Bodies should contain `email`/`username`/`phone` so limits are per account. |
| `turnstile.routes` | Routes that need a human check (`POST` by default). Optional `"action": "login"` pins the widget action. |
| `turnstile.expectedHostnames` | Your frontend hostnames, so tokens solved on another site are rejected. |
| `cors.allowedOrigins` | Your frontend origins (adds CORS headers to errors the shield itself generates). |
| `websocket.allowedOrigins` | Same origins, if you use WebSockets. |
| `admin.allowedIps` | **Your own public IP** plus `127.0.0.1` and the Docker range `172.16.0.0/12` (so your backend can call `/_shield/purge`). Everyone else gets a 404 for `/_shield/ui`, `/_shield/api/*`, `/_shield/purge`. |
| `trustProxy` / `trustProxyHeader` | `1` and `cf-connecting-ip`. Safe because the only way to reach the shield is the tunnel. Do not publish port 8080. |

`cacheRoutes` must list only public GET routes that return the same data to everyone. Cache keys include the request host and the exact path case. Add `"ignorePathCase": true` to a route only if your backend treats `/File` and `/file` as the same page.

### Event mode (hackathon / many users on one college network)
`config.event.example.json` is `config.api.example.json` tuned for a shared network: per-IP limit 900/min (a whole lab
refreshing at once), per-account strict limit 15 per 15 min with a 600 IP ceiling that never bans, WAF bans after 20
strikes, `waf.bodyExemptPaths` for submission/team/announcement routes (so "SQL injection demo" write-ups are not
flagged), short-TTL caching for schedule/announcements/leaderboard, and Turnstile on register/login/teams/submissions.
Copy it to `config.api.json` and replace the placeholder hostnames and route names with your real ones.
Test it with a few friends on the college Wi-Fi **before** event day. Turn the rate limits back up or down after the
event based on the dashboard.

## 3. React: send the Turnstile token
```jsx
import { useEffect, useRef, useState } from 'react';

const SITE_KEY = import.meta.env.VITE_TURNSTILE_SITE_KEY;

export function useTurnstile() {
  const el = useRef(null);
  const widgetId = useRef(null);
  const [token, setToken] = useState(null);

  useEffect(() => {
    const render = () => {
      widgetId.current = window.turnstile.render(el.current, {
        sitekey: SITE_KEY,
        callback: setToken,
        'expired-callback': () => setToken(null),
      });
    };
    if (window.turnstile) return render();
    const s = document.createElement('script');
    s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
    s.async = true;
    s.onload = render;
    document.head.appendChild(s);
  }, []);

  // Tokens are single use: call reset() after every submit, successful or not.
  const reset = () => { setToken(null); window.turnstile?.reset(widgetId.current); };
  return { el, token, reset };
}

// In a form component:
//   const { el, token, reset } = useTurnstile();
//   <div ref={el} />
//   const res = await fetch('https://api.example.com/api/auth/login', {
//     method: 'POST',
//     headers: { 'Content-Type': 'application/json', 'X-Turnstile-Token': token },
//     body: JSON.stringify({ email, password }),
//   });
//   reset();
```
- Handle `403` with `code: "turnstile_required" | "turnstile_failed"` (ask the user to retry) and `429` (show `Retry-After`).
- Your API's CORS config must allow the `X-Turnstile-Token` request header (or send the token in the JSON field
  `cf-turnstile-response` instead).
- Prefer an `Authorization: Bearer` token over cookies for API auth when the frontend and API are separate hosts.

## 4. Your API (still your responsibility)
- Prepared statements (`pool.execute`) for **every** query, input validation, bcrypt/argon2 for passwords.
- Keep the API unreachable from the internet (compose network only, or firewall it).
- After writes to cached data call, from the backend:
  `POST http://shield:8080/_shield/purge` with header `x-shield-admin: <SHIELD_ADMIN_KEY>` and body `{"prefix":"/api/public"}`.
- Verify webhook signatures yourself. If a webhook sender gets blocked by Cloudflare Bot Fight Mode, see step 1.3.

## 5. Verify
```bash
curl -s https://api.example.com/_shield/health                        # {"ok":true,...}
curl -s -X POST https://api.example.com/api/auth/login -H 'content-type: application/json' -d '{"email":"a@b.c"}'
                                                                      # 403 {"code":"turnstile_required"}
curl -s -o /dev/null -w '%{http_code}' https://api.example.com/_shield/ui   # 404 unless you are on an allowed IP
```
Open the dashboard from your allow-listed IP at `https://api.example.com/_shield/ui`. Visitors should show **real**
IPs (not Cloudflare's or Docker's). If every visitor shows one address, check `trustProxy`/`trustProxyHeader`.

Local testing of Turnstile without real challenges (Cloudflare's published dummy keys, never for production):
site key `1x00000000000000000000AA` + secret `1x0000000000000000000000000000000AA` always pass; the `2x...` pair always fails.

## Operations
- **Logs**: `docker compose logs -f shield`. **Update**: unzip the new version over the folder, `docker compose up -d --build`.
- **Backups**: the `mysql-data` volume holds bans and events only; losing it resets bans, nothing else.
- **One shield per project**: copy the folder, change the compose project name (`docker compose -p projectb ...`),
  tunnel token and `config.api.json`.
- **Limits of this setup**: rate-limit and account counters are in process memory (run one shield instance per API);
  WebSocket message payloads are not inspected; volumetric DDoS is absorbed by Cloudflare, not by this code.
- **Not verified in the sandbox this was built in**: `docker build`/`docker compose up`, a real `cloudflared` tunnel and
  real Turnstile calls (no Docker or network there). The Node code is tested (`npm test`); run the verify steps above on
  your server before announcing the site.
