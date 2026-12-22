# Technical decisions

## TD-1 WebSocket passthrough is a raw TCP tunnel behind the normal gates (v1.2.0)
`server.on('upgrade')` -> `modules/wsProxy.js`. The handshake is validated with the same checks as HTTP (blocklist,
rate limit, WAF on path+query, PoW cookie) plus an optional Origin allow-list and per-IP/global connection caps, then
the handshake is replayed to the upstream with `X-Forwarded-For` replaced by the resolved IP and bytes are piped both
ways. Alternatives rejected: a WS library (new dependency; message inspection is not needed), and ignoring upgrades
(previous behaviour). Half-closed tunnels are torn down after 250 ms so a peer that never closes cannot pin a per-IP
slot. Message frames are intentionally not inspected. `close()` destroys live tunnels so shutdown cannot hang.

## TD-2 Verified crawlers use forward-confirmed reverse DNS, scoped to the PoW gate only (v1.2.0)
UA strings are spoofable, so only FCrDNS (PTR in the engine's domain + A/AAAA back to the same IP) earns the exemption.
Suffix matching is dot-anchored. DNS runs only when the UA claims to be a known crawler AND there is no clearance
cookie, with caching, timeouts, a concurrency cap (fail closed) and request de-duplication. The exemption never skips
blocklist/rate-limit/WAF. The resolver is injectable (`createShieldServer({ dnsResolver })`) so tests never touch the network.

## TD-3 Webhook exemption is explicit per path, optionally header- and CIDR-gated (v1.2.0)
Only configured paths are exempt (`botProtection.webhookPaths`), default `POST` only. A header requirement or source
CIDRs can narrow it. This does not replace signature verification in the app.

## TD-4 Strict tier is limited per account, with a throttle-only IP ceiling (v1.2.0)
Banning shared IPs punishes bystanders, so for strict paths with a body the limit key is a hash of the account
identifier (body fields or Basic-auth user). Because that needs the body, strict requests apply only an IP ceiling at
step 2 and the account check runs right after the body is read. Requests without an account identifier fall back to the
legacy per-IP limit+ban. `perAccount:false` restores the old behaviour. Known trade-off: a targeted account can be kept
throttled by an attacker from any IP (account lockout DoS); the alternative (per-IP) is worse for shared networks.
Bucket maps are capped (`maxBuckets`, default 200k) because account names are attacker-chosen.

## TD-5 API-only deployments use Turnstile instead of the PoW page (v1.3.0)
With the React app on a different host, the browser never receives the shield's HTML challenge, so PoW would 403 every
API call. Turnstile tokens are verified server-side on configured routes (header or body field), fail closed, are capped
(`maxPending`), can be pinned to hostnames/actions, and run BEFORE the per-account limit so token-less junk cannot burn a
victim's login budget (this closes most of the account-lockout DoS noted in TD-4). The PoW gate stays available for
HTML sites.

## TD-6 Cloudflare Tunnel instead of Nginx; client IP from CF-Connecting-IP (v1.3.0)
The tunnel gives TLS and no inbound ports without a reverse proxy. `trustProxyHeader` reads a single trusted header
(falls back to X-Forwarded-For parsing); it is only safe because the shield is reachable solely via the tunnel, which
is why compose publishes no ports. `admin.allowedIps` (404 for others) protects operator paths that the tunnel would
otherwise expose. CORS headers are added only to shield-generated responses; the API keeps control of its own.

## TD-7 One image, behaviour from config + env (v1.3.0)
Dockerfile runs as the unprivileged `node` user, read-only root FS, no capabilities. `applyEnvOverrides` lets the same
image serve any project (`SHIELD_CONFIG`, upstream/listen/trust-proxy overrides). Per-project isolation is one compose
project per API.

## TD-8 Per-route WAF body exemption and an event-mode config (v1.4.0)
Hackathon users submit text that regex WAFs flag (SQL/XSS write-ups, code), and a WAF ban on a shared college IP would cut
off everyone. `waf.bodyExemptPaths` skips ONLY body inspection on listed route prefixes (path-boundary matched). Path and
query inspection, size caps, rate limits and Turnstile still apply. The app must validate/escape that input (prepared
statements, output encoding). `config.event.example.json` bundles the shared-network tuning; it is an example, not a mode
switch, so behaviour stays explicit and reviewable.

## TD-9 Moriarty integration: three generic features instead of site-specific code (v1.5.0)
Reading the Moriarty backend showed three needs, each implemented generically:
1. `cacheRoutes[].varyOrigin`: the API's CORS layer sends `Vary: Origin`, which otherwise disables all caching. The cache
   key gets the request Origin only when it is in `cors.allowedOrigins` (all others share one "no CORS" variant), so random
   Origin values cannot flood the cache and one origin never receives another's ACAO.
2. `strict.accountCookies`: requests with no email (MFA code, upload signing, payments) are limited per session cookie
   (hashed). A caller can vary the cookie, so this bounds one session, not an attacker; the IP ceiling still bounds totals.
3. `strict.noAccount: "ceiling"`: anonymous strict requests only face the throttle-only IP ceiling; the legacy per-IP
   strict ban stays the default for backward compatibility.
Turnstile token goes in the JSON body because the API's CORS `Allow-Headers` is a fixed list. Moriarty's own per-IP
limiters (signup 10/15 min etc.) are the remaining shared-IP blocker; fixing them needs an app change (see
`docs/MORIARTY_INTEGRATION.md` 3a), which we did not make to the user's code.

## TD-10 `errorFormat: "envelope"` so the real message reaches the user (v1.6.0)
Moriarty's `apiClient` reads `payload.error.message/code`; Web-Shield's `{ error: "text" }` made every shield-generated
rejection show "Request failed (403)". The option switches all visitor-facing shield errors to the API's envelope
(`ok:false`, `error:{code,message}`, codes upper-cased). Default output is unchanged, and admin endpoints keep the plain shape.
Account keys also cover `senderEmail` (contact form) and `challengeToken` (MFA step), both found by reading the API.

## Earlier hardening (v1.1.0)
Trusted-proxy XFF parsing from the right, mandatory secrets, safe caching rules, admin lockout, upstream keep-alive,
timeouts, retries for idempotent methods only, event throttling, retention, purge race fix.

## Security review changes (Dec 2026)

- **WebSocket tunnel opens only after `101`.** The proxy buffers the upstream reply and only then pipes bytes both ways. A backend that ignores `Upgrade` used to turn the socket into an unfiltered tunnel.
- **Cache key = path (case kept) + query + host (+ origin).** Per-route `ignorePathCase` opts back in to case folding.
- **WAF scans whole bodies and decoded JSON.** Body size is bounded by `maxBodyBytes`, not by a partial scan, because a scan cap can be bypassed with padding. JSON strings are decoded first so `\u003c` is seen as `<`. The WAF is still signature based; keep parameterised queries and output escaping in the application.
- **`trustProxy` defaults to `false`.**
- **ACME:** issuance runs at startup when no usable certificate exists, the server can start without a certificate, polling waits up to two minutes and fails loudly, `badNonce` is retried, and the account key persists next to the certificate.
- **Redis must be private.** Any client that can publish to the cluster channel can ban IPs on every node.
