# Launch status

Version 1.6.0 · tests: 56/56 passing (`npm test`)

## Done
| Item | Status |
| --- | --- |
| WebSocket / Socket.IO passthrough | Done (v1.2.0) |
| Verified-crawler + webhook PoW exemptions | Done (v1.2.0) |
| Shared IPs: strict tier per account | Done (v1.2.0) |
| Cloudflare Turnstile on chosen routes | Done (v1.3.0) |
| Docker + Compose (MySQL, shield, cloudflared), no Nginx | Done (v1.3.0), config validated, not built/run here |
| CF-Connecting-IP client IP, CORS on shield errors, admin IP allow-list | Done (v1.3.0) |
| Deployment guide with React snippet | `docs/DEPLOY.md` |
| Moriarty-specific config + guide (routes verified against its router) | Done (v1.5.0): `config.moriarty.example.json`, `docs/MORIARTY_INTEGRATION.md` |
| `errorFormat: "envelope"` + senderEmail/challengeToken account keys | Done (v1.6.0) |
| Moriarty code patched (Turnstile in 4 forms, RATE_LIMIT_SCALE, backend Dockerfile) | Done, delivered as a separate patched Moriarty ZIP |
| Vary:Origin-aware caching, cookie account keys, no-account throttle-only policy | Done (v1.5.0) |
| Per-route WAF body exemption + hackathon event config | Done (v1.4.0): `waf.bodyExemptPaths`, `config.event.example.json` |

## Before production (see docs/DEPLOY.md and docs/MORIARTY_INTEGRATION.md)
- Moriarty: raise the app's own per-IP limiters (`RATE_LIMIT_SCALE`), add Turnstile to the 6 forms (token in the JSON body), put frontend and API on the same site (custom domains), generate real TOTP key / super-admin password.
- Hackathon: copy `config.event.example.json` to `config.api.json` and replace placeholder hostnames/route names with the real ones.
- Fill `.env`, copy `config.api.example.json` -> `config.api.json` and edit domains/routes/`admin.allowedIps`.
- Create the Turnstile widget and the tunnel in Cloudflare; add the Turnstile widget to the React forms.
- Make sure your API CORS config allows the `X-Turnstile-Token` header (or send the token in the body field).
- Run the verification commands in DEPLOY.md section 5 on the server.

## Not verified in this environment
`docker build` / `docker compose up`, a real `cloudflared` tunnel, real Turnstile calls, real Googlebot DNS, a real
Socket.IO pair, MySQL mode (no Docker or network in the sandbox). Everything else is covered by tests.
