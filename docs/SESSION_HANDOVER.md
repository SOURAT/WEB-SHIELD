# Session handover

## Session 5 (v1.6.0): patched Moriarty + envelope errors
Completed: `errorFormat: "envelope"` (server.js `errBody`), `senderEmail`/`challengeToken` account keys in
`config.moriarty.example.json`, updated MORIARTY_INTEGRATION.md; patched the Moriarty source (Turnstile in 4 forms,
`RATE_LIMIT_SCALE`, backend Dockerfile, docs) and delivered it as a separate ZIP.
Changed files (Web-Shield): server.js, config.moriarty.example.json, tests/deploy.test.mjs, package.json (1.6.0), README.md, docs/*.
Tests: 56/56 pass. Moriarty: 3/3 new backend tests pass; frontend JSX syntax-checked with tsc (not built).
Unresolved: frontend `npm run build`/`lint` not run; Docker/tunnel/Turnstile unverified end to end; user must create
Cloudflare resources, set env values, choose domains.
Next action: user follows docs/LAUNCH_STATUS.md in the Moriarty ZIP.

---

## Session 4 (v1.5.0): Moriarty source review and tailored config
Completed: read Moriarty-main (backend routes, auth, CORS, cookies, limiters, frontend api client); added
`cacheRoutes[].varyOrigin`, `strict.accountCookies`, `strict.noAccount`; created `config.moriarty.example.json` (all paths
cross-checked against the real router) and `docs/MORIARTY_INTEGRATION.md`; tests 55/55.
Changed files: server.js, modules/accountKey.js, tests/deploy.test.mjs, package.json (1.5.0), README.md, docs/*,
new config.moriarty.example.json, docs/MORIARTY_INTEGRATION.md. The Moriarty source itself was NOT modified.
Unresolved: app-side changes still needed (limiter scale, Turnstile in 6 forms, same-site domains, real secrets); backend
has no Dockerfile (snippet provided); Docker/tunnel/Turnstile/real deployment unverified in the sandbox.
Next action: user applies section 3 of MORIARTY_INTEGRATION.md (offer: I can patch the Moriarty code), picks domains,
deploys to a VPS, tests with two phones on the college Wi-Fi.

---

## Session 3 (v1.4.0): hackathon event tuning
Completed: `waf.bodyExemptPaths` (server.js, body WAF skipped on listed prefixes; path/query still inspected),
`config.event.example.json`, README/DEPLOY.md/TECHNICAL_DECISIONS updates, 2 new tests in tests/deploy.test.mjs.
Changed files: server.js, package.json (1.4.0), README.md, docs/*, tests/deploy.test.mjs, new config.event.example.json.
Tests: 51/51 pass. Unresolved: route names in the event config are placeholders (user's real API routes unknown); Docker,
real tunnel and real Turnstile still unverified in the sandbox; per-IP default tier remains per IP (tuned high, not per account).
Next action: user sends real route list / login method so the event config can be finalized; deploy and test with friends
on the college network before event day.

---

## Session 2 (v1.3.0): Cloudflare Tunnel deployment, no Nginx
Completed: `modules/turnstile.js` (+ wiring before the account limiter), `trustProxyHeader`, shield-side CORS,
`admin.allowedIps`, `applyEnvOverrides` (SHIELD_CONFIG etc.), `Dockerfile`, `.dockerignore`, `docker-compose.yml`,
`config.api.example.json`, `.env.example` additions, `docs/DEPLOY.md`, README section, `tests/deploy.test.mjs`.
Changed files: server.js, modules/{ipBlocklist,adminApi}.js, new modules/turnstile.js, package.json, README.md,
.env.example, docs/*, new Dockerfile/.dockerignore/docker-compose.yml/config.api.example.json/tests/deploy.test.mjs.
Tests: 49/49 pass (40 earlier + 9 new). A real `node server.js` run with `config.api.example.json` + container-style env
confirmed health, admin 404 for non-allowed IPs, Turnstile `turnstile_required`, and proxying.
Unresolved: Docker build/run, real tunnel and real Turnstile are unverified here; user must add Turnstile to React forms
and allow `X-Turnstile-Token` in the API's CORS; account counters remain per-process.
Next action: deploy to a VPS following docs/DEPLOY.md section 5, then optionally add multi-upstream routing (one shield
for several APIs by Host header) if running one container per project becomes heavy.

---
## Session 1 (v1.2.0)

## Completed
1. WebSocket/Socket.IO passthrough (new `modules/wsProxy.js`, `server.on('upgrade')`, metrics, admin stats, shutdown cleanup).
2. Verified-crawler PoW exemption (new `modules/crawlerVerifier.js`) and `botProtection.webhookPaths` rules.
3. Per-account strict-tier limiting (new `modules/accountKey.js`, `RateLimiter.checkAccount/checkIpCeiling/tierFor`,
   bounded bucket map, deferred strict check after body read).
4. Refactors: `parseFormPayload` moved to `modules/requestBody.js`; `handleWafHit` split into `recordWafHit`;
   shared `recordRateLimited` / `sendRateLimited`; `createShieldServer` accepts `dnsResolver`.
5. Config defaults, README sections, version 1.2.0, `npm test` now includes `tests/fixes.test.mjs`.

## Changed files
server.js, modules/{rateLimiter,adminApi}.js, new modules/{wsProxy,crawlerVerifier,accountKey,requestBody}.js,
config.json, package.json, README.md, tests/fixes.test.mjs (new), docs/* (new).

## Test results
`npm test`: 40 tests, 40 pass (23 existing unchanged + 17 new). New suite run 4x with no flakes.
A real `node server.js` start in memory mode served /_shield/health and admin stats.

## Unresolved / not verified
- No real Socket.IO or real DNS exercised (sandbox has no network); covered by raw-socket tests and a fake resolver.
- WebSocket frames are not inspected after the handshake (by design).
- Account-lockout DoS trade-off for per-account limits (see TD-4).
- Per-process memory state: multi-instance deployments need sticky routing for account limits.
- `npm install` could not run (no network); tests use only built-in modules, `mysql2` is only needed for mysql mode.

## Next action
Deploy to staging with real `trustProxy`, verify Googlebot via Search Console URL inspection, connect a real Socket.IO
client, and decide whether to add a CAPTCHA/notification for repeatedly throttled accounts.
