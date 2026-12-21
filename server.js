// server.js
// Web-Shield: Standalone, universal Node.js 20 + MySQL InnoDB reverse proxy gateway.

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import net from 'node:net';
import { fileURLToPath } from 'node:url';

import { LRUCache } from './modules/cache.js';
import { createStorage, resolveStorageMode } from './modules/storage.js';
import { IPBlocklist } from './modules/ipBlocklist.js';
import { RateLimiter } from './modules/rateLimiter.js';
import { BotChallenge } from './modules/botChallenge.js';
import { WAFGuard } from './modules/wafGuard.js';
import { AdminGuard } from './modules/adminGuard.js';
import { handleAdminApi, timingSafeEqualStr } from './modules/adminApi.js';
import { parseFormPayload, isUninspectableBody } from './modules/requestBody.js';
import { extractAccountKeys, DEFAULT_ACCOUNT_FIELDS } from './modules/accountKey.js';
import { CrawlerVerifier } from './modules/crawlerVerifier.js';
import { WebSocketProxy } from './modules/wsProxy.js';
import { TurnstileGuard } from './modules/turnstile.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Lightweight zero-dependency .env loader (works on Node 18 & 20+)
export function loadEnvFile(envPath = path.join(__dirname, '.env')) {
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const val = trimmed.slice(eqIdx + 1).trim().replace(/^["']|["']$/g, '');
    if (key && process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

// Container-friendly overrides, so one image works for every project without editing config.json.
//   SHIELD_LISTEN_HOST, SHIELD_LISTEN_PORT, SHIELD_UPSTREAM_HOST, SHIELD_UPSTREAM_PORT, SHIELD_TRUST_PROXY
//   (SHIELD_TRUST_PROXY: "false" | "true" | a number of proxy hops)
export function applyEnvOverrides(config, env = process.env) {
  const out = { ...config, upstream: { ...(config.upstream ?? {}) } };
  if (env.SHIELD_LISTEN_HOST) out.listenHost = env.SHIELD_LISTEN_HOST;
  if (env.SHIELD_LISTEN_PORT) out.listenPort = Number(env.SHIELD_LISTEN_PORT);
  if (env.SHIELD_UPSTREAM_HOST) out.upstream.host = env.SHIELD_UPSTREAM_HOST;
  if (env.SHIELD_UPSTREAM_PORT) out.upstream.port = Number(env.SHIELD_UPSTREAM_PORT);
  if (env.SHIELD_TRUST_PROXY !== undefined && env.SHIELD_TRUST_PROXY !== '') {
    const v = String(env.SHIELD_TRUST_PROXY).toLowerCase();
    out.trustProxy = v === 'true' ? true : v === 'false' ? false : Number(v);
  }
  return out;
}

// Strict-tier requests naming more distinct accounts than this are rejected rather than partly counted.
const MAX_ACCOUNT_KEYS = 8;

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
]);

function filterHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    if (!HOP_BY_HOP.has(k.toLowerCase()) && v !== undefined) {
      out[k] = v;
    }
  }
  return out;
}

function normalizeIp(addr) {
  const raw = String(addr || '').trim();
  return raw.startsWith('::ffff:') ? raw.slice(7) : raw;
}

// trustProxy: false | true (= 1 hop) | <number of trusted proxies in front of Web-Shield>.
// X-Forwarded-For is read from the RIGHT: every trusted proxy appends the address it saw,
// so the entry `hops` positions from the end was written by infrastructure you control.
// Anything further left is client-supplied and spoofable, so it is never used.
//
// trustProxyHeader (optional, e.g. "cf-connecting-ip"): a header that carries exactly ONE client IP and is
// set by infrastructure you control. Only safe when the origin is reachable exclusively through that
// infrastructure (Cloudflare Tunnel, or a firewall that only admits Cloudflare). Falls back to
// X-Forwarded-For parsing when the header is absent or invalid. Ignored when trustProxy is off.
export function resolveClientIp(req, trustProxy = false, trustProxyHeader = null) {
  const socketIp = normalizeIp(req.socket?.remoteAddress) || '127.0.0.1';
  const hops = trustProxy === true ? 1 : Number.isInteger(trustProxy) && trustProxy > 0 ? trustProxy : 0;
  if (hops === 0) return socketIp;

  if (trustProxyHeader) {
    const single = req.headers?.[String(trustProxyHeader).toLowerCase()];
    if (typeof single === 'string') {
      const candidate = normalizeIp(single);
      if (net.isIP(candidate)) return candidate;
    }
  }

  const xff = req.headers?.['x-forwarded-for'];
  if (!xff) return socketIp;
  const parts = String(xff).split(',').map((p) => p.trim()).filter(Boolean);
  if (parts.length < hops) return socketIp; // request did not pass through the expected proxies
  const candidate = normalizeIp(parts[parts.length - hops]);
  return net.isIP(candidate) ? candidate : socketIp;
}

const WEAK_SECRETS = new Set(['dev-admin-key', 'changeme', 'admin', 'password', 'secret']);
function isWeakSecret(value) {
  const v = String(value || '');
  return v.length < 16 || WEAK_SECRETS.has(v.toLowerCase()) || v.startsWith('replace-with');
}

function routeMatches(pathname, prefix) {
  if (prefix.endsWith('/')) return pathname.startsWith(prefix) || pathname === prefix.slice(0, -1);
  return pathname === prefix || pathname.startsWith(`${prefix}/`);
}

function hasAppCookie(req) {
  const raw = String(req.headers.cookie ?? '');
  return raw
    .split(';')
    .map((c) => c.trim().split('=')[0])
    .some((name) => name && name !== '__shield_ok');
}

// Only cache responses that are safe to share between visitors.
// allowVaryOrigin: the route's cache key already includes the (allow-listed) request Origin, so `Vary: Origin`
// from the upstream's CORS layer is safe to cache.
function isStorableResponse(headers, { allowVaryOrigin = false } = {}) {
  if (headers['set-cookie']) return false;
  const cc = String(headers['cache-control'] ?? '').toLowerCase();
  if (/\b(no-store|no-cache|private)\b/.test(cc)) return false;
  const vary = String(headers['vary'] ?? '')
    .toLowerCase()
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean);
  if (vary.some((v) => v !== 'accept-encoding' && !(allowVaryOrigin && v === 'origin'))) return false; // Vary: Cookie/* etc.
  return true;
}

function readBodyBuffer(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > maxBytes) {
        settled = true;
        req.pause();
        const err = new Error('Payload too large');
        err.code = 'PAYLOAD_TOO_LARGE';
        reject(err);
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

async function readJsonBody(req, maxBytes) {
  const buf = await readBodyBuffer(req, maxBytes);
  if (buf.length === 0) return {};
  return JSON.parse(buf.toString('utf8'));
}

function serveStaticAdminUi(req, res, pathname) {
  // Prefer built Vite output in admin-ui/dist if present, otherwise serve built-in public/admin
  const distDir = path.join(__dirname, 'admin-ui', 'dist');
  const fallbackDir = path.join(__dirname, 'public', 'admin');
  const baseDir = path.resolve(fs.existsSync(path.join(distDir, 'index.html')) ? distDir : fallbackDir);

  let relPath = pathname.replace(/^\/_shield\/ui\/?/, '');
  try {
    relPath = decodeURIComponent(relPath);
  } catch {
    relPath = 'index.html';
  }
  if (!relPath || relPath === '/' || relPath.includes('\0')) relPath = 'index.html';

  const safePath = path.resolve(baseDir, relPath);
  const isInsideBase = safePath === baseDir || safePath.startsWith(baseDir + path.sep);

  if (!isInsideBase || !fs.existsSync(safePath) || fs.statSync(safePath).isDirectory()) {
    const indexPath = path.join(baseDir, 'index.html');
    if (!fs.existsSync(indexPath)) {
      res.writeHead(404).end('Admin UI not found');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    fs.createReadStream(indexPath).pipe(res);
    return;
  }

  const ext = path.extname(safePath).toLowerCase();
  const mimeTypes = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.json': 'application/json; charset=utf-8',
    '.png': 'image/png',
  };

  res.writeHead(200, {
    'Content-Type': mimeTypes[ext] || 'application/octet-stream',
    'Cache-Control': ext === '.html' ? 'no-store' : 'public, max-age=3600',
  });
  fs.createReadStream(safePath).pipe(res);
}

export async function createShieldServer({ config, storage, env = process.env, dnsResolver, turnstileFetch } = {}) {
  const activeConfig =
    config || JSON.parse(fs.readFileSync(path.join(__dirname, 'config.json'), 'utf8'));

  // Fail fast on insecure startup BEFORE touching the database.
  const isProduction = (storage?.mode ?? resolveStorageMode(env)) !== 'memory';
  const adminKey = env.SHIELD_ADMIN_KEY;
  if (!adminKey) {
    throw new Error('SHIELD_ADMIN_KEY is required. Generate one: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"');
  }
  if (isWeakSecret(adminKey)) {
    const msg = 'SHIELD_ADMIN_KEY is too weak (need 16+ random characters, not a placeholder)';
    if (isProduction) throw new Error(msg);
    console.warn(`[web-shield] WARNING: ${msg}. Allowed only in memory/demo mode.`);
  }
  let secret = env.SHIELD_SECRET;
  if (!secret) {
    if (isProduction) {
      throw new Error('SHIELD_SECRET is required in production (a random per-restart secret invalidates every clearance cookie and breaks multi-instance setups)');
    }
    secret = crypto.randomBytes(32).toString('hex');
    console.warn('[web-shield] WARNING: SHIELD_SECRET not set; using a random secret for this run (demo mode only).');
  } else if (isProduction && isWeakSecret(secret)) {
    throw new Error('SHIELD_SECRET is too weak (need 16+ random characters, not a placeholder)');
  }

  const activeStorage = storage || (await createStorage(env));
  const trustProxy = activeConfig.trustProxy ?? false;
  const trustProxyHeader = activeConfig.trustProxyHeader ? String(activeConfig.trustProxyHeader).toLowerCase() : null;
  const trustsProxy = trustProxy === true || (Number.isInteger(trustProxy) && trustProxy > 0);
  const cacheRoutes = (activeConfig.cacheRoutes ?? []).map((r) => ({ ...r, prefix: String(r.prefix) }));
  const upstreamTimeoutMs = Math.max(1000, Number(activeConfig.upstream?.timeoutMs) || 30_000);
  const upstreamAgent = new http.Agent({
    keepAlive: true,
    keepAliveMsecs: 30_000,
    maxSockets: Math.max(1, Number(activeConfig.upstream?.maxSockets) || 256),
  });
  const adminGuard = new AdminGuard(activeConfig.admin);

  const cache = new LRUCache(activeConfig.maxCacheEntries ?? 2000);
  const blocklist = new IPBlocklist(activeStorage);
  const rateLimiter = new RateLimiter(activeConfig.rateLimits);
  const botChallenge = new BotChallenge({
    secret,
    difficulty: activeConfig.botProtection?.powDifficulty ?? 4,
    cookieTtlMs: activeConfig.botProtection?.cookieTtlMs ?? 3_600_000,
  });
  const waf = new WAFGuard(activeConfig.waf);
  const crawlerVerifier = new CrawlerVerifier({
    ...(activeConfig.botProtection?.verifiedCrawlers ?? {}),
    ...(dnsResolver ? { resolver: dnsResolver } : {}),
  });

  // Strict tier: limit per ACCOUNT (email/username/...) instead of per IP, so one person's failed
  // logins cannot get everyone behind a shared IP (college, office, mobile NAT) throttled or banned.
  const strictCfg = activeConfig.rateLimits?.strict ?? {};
  const perAccount = strictCfg.perAccount !== false;
  const accountFields = Array.isArray(strictCfg.accountFields) && strictCfg.accountFields.length
    ? strictCfg.accountFields
    : DEFAULT_ACCOUNT_FIELDS;

  // Error body shape for responses Web-Shield itself generates to visitors.
  //   default:    { "error": "message" }
  //   "envelope": { "ok": false, "data": null, "error": { "code": "RATE_LIMITED", "message": "..." }, "meta": null }
  // The envelope matches APIs that use that shape (e.g. Moriarty), so the frontend shows the real message.
  const errorEnvelope = activeConfig.errorFormat === 'envelope';
  function errBody(message, code, { plainCode = false } = {}) {
    if (errorEnvelope) {
      return JSON.stringify({ ok: false, data: null, error: { code: String(code).toUpperCase(), message }, meta: null });
    }
    return JSON.stringify(plainCode ? { error: message, code } : { error: message });
  }

  // Strict requests with no account identifier: "ip" = legacy per-IP strict limit + ban, "ceiling" = only the
  // generous throttle-only IP ceiling (recommended behind shared networks).
  const strictNoAccount = strictCfg.noAccount === 'ceiling' ? 'ceiling' : 'ip';
  const accountCookies = Array.isArray(strictCfg.accountCookies) ? strictCfg.accountCookies.map(String) : [];

  // Cloudflare Turnstile on selected routes (replaces the HTML PoW page for API-only deployments).
  const tsCfg = activeConfig.turnstile ?? {};
  const turnstileSecret = env[tsCfg.secretEnv || 'TURNSTILE_SECRET'];
  if (tsCfg.enabled && !turnstileSecret) {
    throw new Error(`turnstile.enabled is true but ${tsCfg.secretEnv || 'TURNSTILE_SECRET'} is not set`);
  }
  const turnstile = new TurnstileGuard({
    ...tsCfg,
    secret: tsCfg.enabled ? turnstileSecret : '',
    ...(turnstileFetch ? { fetchImpl: turnstileFetch } : {}),
  });

  // CORS headers for responses Web-Shield itself generates (403/413/429/502/...). Without them a browser on
  // another origin (e.g. React on its own host) cannot read those errors and shows an opaque network failure.
  // Responses proxied from your API keep whatever CORS headers your API sets.
  const corsCfg = activeConfig.cors ?? {};
  const corsOrigins = new Set((corsCfg.allowedOrigins ?? []).map((o) => String(o).trim().toLowerCase().replace(/\/$/, '')));
  if (corsOrigins.size === 0 && cacheRoutes.some((r) => r.varyOrigin)) {
    console.warn('[web-shield] WARNING: cacheRoutes[].varyOrigin needs cors.allowedOrigins; those routes will not be cached.');
  }
  function applyCors(req, res) {
    if (corsOrigins.size === 0) return;
    const origin = req.headers.origin;
    if (typeof origin !== 'string') return;
    if (!corsOrigins.has(origin.trim().toLowerCase().replace(/\/$/, ''))) return;
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    if (corsCfg.allowCredentials === true) res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Expose-Headers', 'Retry-After, X-RateLimit-Limit, X-RateLimit-Remaining, X-Shield-Cache');
  }

  // Operator endpoints (/_shield/ui, /_shield/api/*, /_shield/purge) can be restricted to listed IPs/CIDRs.
  // Behind a public tunnel they would otherwise be reachable by anyone who has the hostname.
  // Requests from other addresses get a plain 404 (no hint that an admin surface exists).
  // Include your backend's address (e.g. the Docker network 172.16.0.0/12) so it can call /_shield/purge.
  const adminAllow = (() => {
    const entries = activeConfig.admin?.allowedIps;
    if (!Array.isArray(entries) || entries.length === 0) return null;
    const list = new net.BlockList();
    for (const entry of entries) {
      const [addr, prefix] = String(entry).split('/');
      const fam = net.isIP(addr);
      if (!fam) continue;
      const family = fam === 4 ? 'ipv4' : 'ipv6';
      if (prefix === undefined) list.addAddress(addr, family);
      else list.addSubnet(addr, Number(prefix), family);
    }
    return list;
  })();
  function adminIpAllowed(ip) {
    if (!adminAllow) return true;
    const fam = net.isIP(ip);
    return Boolean(fam) && adminAllow.check(ip, fam === 4 ? 'ipv4' : 'ipv6');
  }

  // Routes where users legitimately submit text that looks like attacks (project descriptions, code snippets,
  // "SQL injection demo" write-ups). Only BODY inspection is skipped there; the URL path and query string are
  // still checked, and the body is still size-capped. Your API must validate/escape that input itself.
  const wafBodyExempt = (activeConfig.waf?.bodyExemptPaths ?? []).map(String);

  // Webhook senders (Stripe, GitHub, ...) can't solve a PoW. Exempt only the configured paths, and
  // optionally only from listed source CIDRs and/or when a signature header is present.
  const webhookRules = (activeConfig.botProtection?.webhookPaths ?? [])
    .map((r) => (typeof r === 'string' ? { path: r } : r))
    .filter((r) => r && r.path)
    .map((r) => {
      let cidrs = null;
      if (Array.isArray(r.allowedCidrs) && r.allowedCidrs.length) {
        cidrs = new net.BlockList();
        for (const entry of r.allowedCidrs) {
          const [addr, prefix] = String(entry).split('/');
          const fam = net.isIP(addr);
          if (!fam) continue;
          const family = fam === 4 ? 'ipv4' : 'ipv6';
          if (prefix === undefined) cidrs.addAddress(addr, family);
          else cidrs.addSubnet(addr, Number(prefix), family);
        }
      }
      return {
        path: String(r.path),
        methods: (Array.isArray(r.methods) && r.methods.length ? r.methods : ['POST']).map((m) => String(m).toUpperCase()),
        requireHeader: r.requireHeader ? String(r.requireHeader).toLowerCase() : null,
        cidrs,
      };
    });

  function isWebhookExempt(req, pathname, ip) {
    const method = (req.method || 'GET').toUpperCase();
    return webhookRules.some((r) => {
      if (!routeMatches(pathname, r.path) || !r.methods.includes(method)) return false;
      if (r.requireHeader && !req.headers[r.requireHeader]) return false;
      if (r.cidrs) {
        const fam = net.isIP(ip);
        if (!fam || !r.cidrs.check(ip, fam === 4 ? 'ipv4' : 'ipv6')) return false;
      }
      return true;
    });
  }

  const botExemptPaths = activeConfig.botProtection?.exemptPaths ?? [];
  function isPowExemptPath(pathname) {
    return botExemptPaths.some((p) => pathname === p || pathname.startsWith(`${p}/`));
  }

  await blocklist.load();
  const syncTimer = setInterval(() => {
    blocklist.load().catch((err) => console.error('[web-shield] Sync failed:', err.message));
  }, 60_000);
  if (syncTimer.unref) syncTimer.unref();

  const metrics = {
    startedAt: Date.now(),
    totalRequests: 0,
    proxiedRequests: 0,
    rateLimited: 0,
    wafBlocked: 0,
    botChallenged: 0,
    botPassed: 0,
    formSpamBlocked: 0,
    ipBlocked: 0,
    upstreamErrors: 0,
    upstreamTimeouts: 0,
    adminLockouts: 0,
    accountRateLimited: 0,
    crawlersVerified: 0,
    webhooksExempted: 0,
    wsProxied: 0,
    wsRejected: 0,
    turnstilePassed: 0,
    turnstileBlocked: 0,
  };

  function getClientIp(req) {
    return resolveClientIp(req, trustProxy, trustProxyHeader);
  }

  function findCacheRule(pathname) {
    return cacheRoutes.find((r) => routeMatches(pathname, r.prefix)) ?? null;
  }

  // Authenticated / personalised / partial requests must never be served from or stored in the shared cache.
  function isCacheEligibleRequest(req, rule) {
    if (req.headers.authorization) return false;
    if (req.headers.range) return false;
    if (rule.bypassWithCookies && hasAppCookie(req)) return false;
    return true;
  }

  // Operator endpoints: brute-force lockout BEFORE the key is checked.
  function adminPreflight(req, res, ip, pathname) {
    const lockedMs = adminGuard.lockedForMs(ip);
    if (lockedMs > 0) {
      res.writeHead(429, {
        'Content-Type': 'application/json',
        'Retry-After': String(Math.ceil(lockedMs / 1000)),
      });
      res.end(JSON.stringify({ error: 'Too many failed admin attempts. Try again later.' }));
      return false;
    }
    const provided = String(req.headers['x-shield-admin'] ?? '');
    if (timingSafeEqualStr(provided, adminKey)) {
      adminGuard.recordSuccess(ip);
      return true;
    }
    const result = adminGuard.recordFailure(ip);
    if (result.locked) {
      metrics.adminLockouts += 1;
      blocklist.logEvent(ip, pathname, 'admin_lockout', `Locked after ${result.failures} failed attempts`);
      res.writeHead(429, {
        'Content-Type': 'application/json',
        'Retry-After': String(Math.ceil(result.remainingMs / 1000)),
      });
      res.end(JSON.stringify({ error: 'Too many failed admin attempts. Try again later.' }));
      return false;
    }
    blocklist.logEvent(ip, pathname, 'admin_auth_failed', `Failure ${result.failures}`);
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Unauthorized' }));
    return false;
  }

  function recordWafHit(ip, pathname, wafResult) {
    metrics.wafBlocked += 1;
    blocklist.logEvent(ip, pathname, 'waf_probe', `Rule: ${wafResult.rule}`);
    if (wafResult.shouldBan) {
      blocklist.block(ip, `waf_${wafResult.rule}`);
      blocklist.logEvent(ip, pathname, 'auto_ban_waf', `Repeated rule: ${wafResult.rule}`);
    }
  }

  function handleWafHit(ip, pathname, wafResult, res) {
    recordWafHit(ip, pathname, wafResult);
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end(errBody('Request blocked by security policy', 'REQUEST_BLOCKED'));
  }

  // Shared "limit exceeded" handling. Account-keyed limits never ban the IP.
  function recordRateLimited(ip, pathname, rl, { accountKey = null } = {}) {
    metrics.rateLimited += 1;
    if (accountKey) {
      metrics.accountRateLimited += 1;
      blocklist.logEvent(ip, pathname, 'account_rate_limited', `Account ${accountKey.slice(0, 8)} over strict limit`);
    } else if (rl.shouldBan) {
      blocklist.block(ip, `rate_limit_${rl.tier}`);
      blocklist.logEvent(ip, pathname, 'auto_ban_rate_limit', `Exceeded ${rl.tier} tier`);
    } else {
      blocklist.logEvent(ip, pathname, 'rate_limited', `Tier: ${rl.tier}`);
    }
  }

  function sendRateLimited(res, rl) {
    res.writeHead(429, {
      'Content-Type': 'application/json',
      'Retry-After': String(Math.ceil(rl.resetMs / 1000)),
    });
    return res.end(errBody('Too many requests', 'RATE_LIMITED'));
  }

  const wsProxy = new WebSocketProxy({
    config: activeConfig.websocket,
    upstream: activeConfig.upstream,
    upstreamTimeoutMs,
    getClientIp,
    blocklist,
    rateLimiter,
    waf,
    botChallenge,
    metrics,
    powEnabled: Boolean(activeConfig.botProtection?.enabled),
    isPowExempt: (req, pathname) => isPowExemptPath(pathname),
    onRateLimited: (ip, pathname, rl) => recordRateLimited(ip, pathname, rl),
    onWafHit: recordWafHit,
  });

  const server = http.createServer(async (req, res) => {
    const ip = getClientIp(req);
    applyCors(req, res);
    const rawUrl = req.url || '/';
    const qIdx = rawUrl.indexOf('?');
    const rawPath = qIdx === -1 ? rawUrl : rawUrl.slice(0, qIdx);
    const rawQuery = qIdx === -1 ? '' : rawUrl.slice(qIdx + 1);

    let url;
    try {
      url = new URL(rawUrl, `http://${req.headers.host || 'localhost'}`);
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(errBody('Malformed request URL', 'BAD_REQUEST'));
    }
    const pathname = url.pathname;

    // 0. Shield Admin UI, Admin API, Cache Purge & Health (operator endpoints)
    const isOperatorPath =
      pathname === '/_shield/ui' ||
      pathname.startsWith('/_shield/ui/') ||
      pathname.startsWith('/_shield/api/') ||
      pathname === '/_shield/purge';
    if (isOperatorPath && !adminIpAllowed(ip)) {
      blocklist.logEvent(ip, pathname, 'admin_ip_denied', 'Operator path from a non-allow-listed IP');
      res.writeHead(404, { 'Content-Type': 'application/json' });
      return res.end('{"error":"Not found"}');
    }
    if (pathname === '/_shield/ui' || pathname.startsWith('/_shield/ui/')) {
      return serveStaticAdminUi(req, res, pathname);
    }

    if (pathname.startsWith('/_shield/api/')) {
      if (!adminPreflight(req, res, ip, pathname)) return;
      return handleAdminApi({
        req,
        res,
        url,
        adminKey,
        readJsonBody,
        cache,
        blocklist,
        metrics,
        config: activeConfig,
        storageMode: activeStorage.mode,
        wsActive: wsProxy.active,
      });
    }

    // Shorthand cache purge endpoint: POST /_shield/purge
    if (req.method === 'POST' && pathname === '/_shield/purge') {
      if (!adminPreflight(req, res, ip, pathname)) return;
      const body = await readJsonBody(req, 4096).catch(() => null);
      if (!body || (!body.all && !body.prefix)) {
        return res.writeHead(400, { 'Content-Type': 'application/json' }).end('{"error":"Provide prefix or all:true"}');
      }
      const removed = body.all ? cache.clear() : cache.invalidatePrefix(String(body.prefix));
      return res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ purged: true, removed }));
    }

    // Shield health check
    if (req.method === 'GET' && pathname === '/_shield/health') {
      return res.writeHead(200, { 'Content-Type': 'application/json' }).end(
        JSON.stringify({ ok: true, storage: activeStorage.mode })
      );
    }

    metrics.totalRequests += 1;

    // 1. Instant RAM IP Blocklist Gate
    if (blocklist.isBlocked(ip)) {
      metrics.ipBlocked += 1;
      res.writeHead(403, { 'Content-Type': 'application/json' });
      return res.end(errBody('Access temporarily blocked', 'ACCESS_BLOCKED'));
    }

    // 2. Tiered Sliding-Window Rate Limiter (also protects /_shield/verify and /_shield/form-token)
    // Strict-tier requests that carry a body are limited per ACCOUNT once the body has been read
    // (step 6). Until then only a generous, throttle-only per-IP ceiling applies, so shared IPs
    // (colleges, mobile networks) are not punished for one user's failed logins.
    const hasBody = !['GET', 'HEAD', 'OPTIONS'].includes(req.method || 'GET');
    const deferStrict = perAccount && hasBody && rateLimiter.tierFor(pathname) === 'strict';
    const rl = deferStrict ? rateLimiter.checkIpCeiling(ip) : rateLimiter.check(ip, pathname);
    res.setHeader('X-RateLimit-Limit', String(rl.limit));
    res.setHeader('X-RateLimit-Remaining', String(rl.remaining));

    if (!rl.allowed) {
      recordRateLimited(ip, pathname, rl);
      return sendRateLimited(res, rl);
    }

    // 3. Shield Visitor Endpoints (rate-limited & IP-blocklist protected)
    if (req.method === 'GET' && pathname === '/_shield/form-token') {
      return res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }).end(
        JSON.stringify({ formToken: botChallenge.createFormToken() })
      );
    }

    if (req.method === 'POST' && pathname === '/_shield/verify') {
      const body = await readJsonBody(req, 4096).catch(() => null);
      const cookieVal = body ? botChallenge.verifyChallenge(ip, body) : null;
      if (!cookieVal) {
        blocklist.logEvent(ip, pathname, 'bot_verify_failed', 'Invalid PoW solution');
        return res.writeHead(403, { 'Content-Type': 'application/json' }).end('{"error":"Invalid challenge"}');
      }
      metrics.botPassed += 1;
      const isHttps =
        activeConfig.secureCookies === true ||
        (trustsProxy && req.headers['x-forwarded-proto'] === 'https');
      res.writeHead(200, {
        'Content-Type': 'application/json',
        'Set-Cookie': botChallenge.buildCookieHeader(cookieVal, isHttps),
      });
      return res.end('{"ok":true}');
    }

    // 4. URL-level WAF Probe Check (inspects BOTH rawPath and normalized pathname before PoW)
    const extraPaths = rawPath !== pathname ? [pathname] : [];
    const urlWaf = waf.inspect(ip, rawPath, rawQuery, '', extraPaths);
    if (urlWaf.blocked) {
      return handleWafHit(ip, pathname, urlWaf, res);
    }

    // 5. Bot Proof-of-Work Gate
    const isExempt = isPowExemptPath(pathname);

    if (activeConfig.botProtection?.enabled && !isExempt && !botChallenge.hasValidClearance(req, ip)) {
      // Cheap checks first: configured webhook senders, then verified search-engine crawlers
      // (forward-confirmed reverse DNS; only runs when the UA claims to be a known crawler).
      let gateExempt = false;
      if (isWebhookExempt(req, pathname, ip)) {
        metrics.webhooksExempted += 1;
        gateExempt = true;
      } else if (await crawlerVerifier.verify(ip, req.headers['user-agent'])) {
        metrics.crawlersVerified += 1;
        gateExempt = true;
      }

      if (!gateExempt) {
        metrics.botChallenged += 1;
        const acceptsHtml = String(req.headers.accept ?? '').includes('text/html');
        if (acceptsHtml) {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
          return res.end(botChallenge.renderChallengePage(ip));
        }
        blocklist.logEvent(ip, pathname, 'bot_blocked', 'Missing clearance cookie');
        res.writeHead(403, { 'Content-Type': 'application/json' });
        return res.end(errBody('Bot verification required', 'BOT_VERIFICATION_REQUIRED'));
      }
    }

    // 6. Request Body Size Cap + Body WAF Inspection + Form Spam Validation
    const maxBodyBytes = activeConfig.maxBodyBytes ?? 1_048_576;
    const contentLength = Number(req.headers['content-length'] || 0);
    if (contentLength > maxBodyBytes) {
      res.writeHead(413, { 'Content-Type': 'application/json', Connection: 'close' });
      return res.end(errBody('Payload too large', 'PAYLOAD_TOO_LARGE'));
    }

    // Never forward a body that cannot be inspected: it would skip the account limit, WAF and form checks.
    if (hasBody && isUninspectableBody(req)) {
      res.writeHead(415, { 'Content-Type': 'application/json', Connection: 'close' });
      return res.end(errBody('Unsupported request encoding', 'UNSUPPORTED_ENCODING'));
    }

    let requestBodyBuf = null;
    if (hasBody) {
      try {
        requestBodyBuf = await readBodyBuffer(req, maxBodyBytes);
      } catch (err) {
        if (err.code === 'PAYLOAD_TOO_LARGE') {
          res.writeHead(413, { 'Content-Type': 'application/json', Connection: 'close' });
          return res.end(errBody('Payload too large', 'PAYLOAD_TOO_LARGE'));
        }
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(errBody('Malformed request body', 'BAD_REQUEST'));
      }
    }

    // Turnstile runs BEFORE the per-account limit: an attacker who cannot solve a challenge must not be
    // able to burn a victim's account budget (account-lockout DoS).
    const tsRule = turnstile.enabled ? turnstile.ruleFor(req.method, pathname) : null;
    if (tsRule) {
      const tsPayload = parseFormPayload(req, requestBodyBuf);
      const tsToken = turnstile.extractToken(req, tsPayload);
      const tsResult = tsToken
        ? await turnstile.verify(tsToken, ip, tsRule)
        : { ok: false, reason: 'missing_token' };
      if (!tsResult.ok) {
        metrics.turnstileBlocked += 1;
        blocklist.logEvent(ip, pathname, 'turnstile_failed', `Reason: ${tsResult.reason}`);
        const unavailable = tsResult.reason === 'unavailable' || tsResult.reason === 'busy';
        res.writeHead(unavailable ? 503 : 403, { 'Content-Type': 'application/json' });
        const tsCode =
          tsResult.reason === 'missing_token' ? 'turnstile_required' : unavailable ? 'turnstile_unavailable' : 'turnstile_failed';
        return res.end(
          errBody(unavailable ? 'Human verification temporarily unavailable' : 'Human verification failed', tsCode, { plainCode: true })
        );
      }
      metrics.turnstilePassed += 1;
    }

    if (deferStrict) {
      const accountKeys = extractAccountKeys(req, requestBodyBuf, accountFields, accountCookies);
      if (accountKeys.length > MAX_ACCOUNT_KEYS) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(errBody('Too many account fields', 'BAD_REQUEST'));
      }
      // Count the request against every account it names; the tightest verdict wins.
      const verdicts = accountKeys.map((accountKey) => ({ accountKey, ...rateLimiter.checkAccount(accountKey) }));
      if (!verdicts.length && strictNoAccount !== 'ceiling') verdicts.push(rateLimiter.check(ip, pathname));
      if (verdicts.length) {
        const worst =
          verdicts.find((v) => !v.allowed) ?? verdicts.reduce((a, b) => (b.remaining < a.remaining ? b : a));
        res.setHeader('X-RateLimit-Limit', String(worst.limit));
        res.setHeader('X-RateLimit-Remaining', String(worst.remaining));
        if (!worst.allowed) {
          recordRateLimited(ip, pathname, worst, { accountKey: worst.accountKey });
          return sendRateLimited(res, worst);
        }
      }
    }

    const skipBodyWaf = wafBodyExempt.some((p) => routeMatches(pathname, p));
    if (!skipBodyWaf && requestBodyBuf && requestBodyBuf.length > 0) {
      const bodyWaf = waf.inspect(ip, '', '', requestBodyBuf.toString('utf8'));
      if (bodyWaf.blocked) {
        return handleWafHit(ip, pathname, bodyWaf, res);
      }
    }

    // Automatic proxy-level Form Spam Validation on POST/PUT/PATCH
    if (['POST', 'PUT', 'PATCH'].includes(req.method || '') && requestBodyBuf) {
      const formPaths = activeConfig.botProtection?.formPaths ?? [];
      const lowerPathname = pathname.toLowerCase();
      const requiresFormToken = formPaths.some((p) => {
        const lp = String(p).toLowerCase();
        return lowerPathname === lp || lowerPathname.startsWith(`${lp}/`);
      });
      const formPayload = parseFormPayload(req, requestBodyBuf);
      const hasFormFields =
        formPayload !== null &&
        (Object.prototype.hasOwnProperty.call(formPayload, 'formToken') ||
          Object.prototype.hasOwnProperty.call(formPayload, 'honeypot'));

      if (requiresFormToken || hasFormFields) {
        const minFormMs = activeConfig.botProtection?.formMinMs ?? 2000;
        const maxFormMs = activeConfig.botProtection?.formMaxMs ?? 1_800_000;
        const isHuman =
          formPayload !== null &&
          botChallenge.isHumanFormSubmission(
            { formToken: formPayload.formToken, honeypot: formPayload.honeypot },
            minFormMs,
            maxFormMs
          );
        if (!isHuman) {
          metrics.formSpamBlocked += 1;
          blocklist.logEvent(ip, pathname, 'form_spam_blocked', 'Failed form token or honeypot check');
          res.writeHead(403, { 'Content-Type': 'application/json' });
          return res.end(errBody('Form submission rejected by anti-spam policy', 'FORM_REJECTED'));
        }
      }
    }

    // 7. In-House LRU + TTL Cache Check (GET only; skipped for authenticated/private traffic)
    const cacheRule = req.method === 'GET' ? findCacheRule(pathname) : null;
    const cacheEligible = Boolean(cacheRule) && isCacheEligibleRequest(req, cacheRule);
    // Routes with `varyOrigin: true` cache one variant per ALLOW-LISTED origin (cors.allowedOrigins); every other
    // origin shares a single "no CORS headers" variant, so random Origin values cannot flood the cache.
    const cacheVaryOrigin = Boolean(cacheRule?.varyOrigin) && corsOrigins.size > 0;
    let originPart = '';
    if (cacheVaryOrigin) {
      const o = typeof req.headers.origin === 'string' ? req.headers.origin.trim().toLowerCase().replace(/\/$/, '') : '';
      originPart = corsOrigins.has(o) ? `|o:${o}` : '|o:';
    }
    const cacheKey = `${pathname}${url.search}${originPart}`;
    const cacheGeneration = cache.generation;

    if (cacheEligible) {
      const cached = cache.get(cacheKey);
      if (cached) {
        res.writeHead(cached.statusCode, { ...cached.headers, 'X-Shield-Cache': 'HIT' });
        return res.end(cached.body);
      }
    }

    // 8. Proxy Clean Request to Upstream Backend (using normalized pathname + search)
    metrics.proxiedRequests += 1;
    const upstreamHeaders = filterHeaders(req.headers);
    upstreamHeaders['x-forwarded-for'] = ip;
    if (cacheEligible) {
      // Cached bodies are shared between visitors: fetch them uncompressed and unconditional
      // so one client's Accept-Encoding / If-None-Match can't shape what everyone else receives.
      upstreamHeaders['accept-encoding'] = 'identity';
      delete upstreamHeaders['if-none-match'];
      delete upstreamHeaders['if-modified-since'];
    }
    if (requestBodyBuf) {
      upstreamHeaders['content-length'] = String(requestBodyBuf.length);
    }

    const securityHeaders = {
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'SAMEORIGIN',
      'referrer-policy': 'strict-origin-when-cross-origin',
    };
    const maxCacheBytes = activeConfig.maxCacheBodyBytes ?? 524_288;
    const isIdempotent = req.method === 'GET' || req.method === 'HEAD';

    const failUpstream = (err) => {
      if (res.destroyed || res.writableEnded) return;
      metrics.upstreamErrors += 1;
      const timedOut = err?.code === 'SHIELD_UPSTREAM_TIMEOUT';
      if (timedOut) metrics.upstreamTimeouts += 1;
      if (!res.headersSent) {
        res.writeHead(timedOut ? 504 : 502, { 'Content-Type': 'application/json' });
        res.end(errBody(timedOut ? 'Upstream service timed out' : 'Upstream service unavailable', timedOut ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_UNAVAILABLE'));
      } else {
        res.destroy(); // response already started: the only honest signal left is a dropped connection
      }
    };

    const forward = (attempt) => {
      const proxyReq = http.request(
        {
          hostname: activeConfig.upstream.host,
          port: activeConfig.upstream.port,
          path: `${pathname}${url.search}`,
          method: req.method,
          headers: upstreamHeaders,
          agent: upstreamAgent,
        },
        (proxyRes) => {
          proxyRes.on('error', failUpstream);

          const cleanHeaders = filterHeaders(proxyRes.headers);
          const statusCode = proxyRes.statusCode || 502;
          const upstreamContentLength = Number(proxyRes.headers['content-length'] || 0);
          const storable =
            cacheEligible &&
            statusCode === 200 &&
            upstreamContentLength <= maxCacheBytes &&
            isStorableResponse(proxyRes.headers, { allowVaryOrigin: cacheVaryOrigin });

          if (storable) {
            const chunks = [];
            let totalSize = 0;
            let overflowed = false;

            proxyRes.on('data', (chunk) => {
              if (overflowed) {
                res.write(chunk);
                return;
              }
              totalSize += chunk.length;
              if (totalSize > maxCacheBytes) {
                // Stop buffering to protect RAM; flush buffered chunks and stream directly
                overflowed = true;
                const streamHeaders = { ...cleanHeaders, ...securityHeaders, 'X-Shield-Cache': 'MISS' };
                delete streamHeaders['content-length'];
                res.writeHead(statusCode, streamHeaders);
                for (const c of chunks) res.write(c);
                chunks.length = 0;
                res.write(chunk);
                return;
              }
              chunks.push(chunk);
            });

            proxyRes.on('end', () => {
              if (overflowed) {
                res.end();
                return;
              }
              const body = Buffer.concat(chunks);
              const finalHeaders = {
                ...cleanHeaders,
                ...securityHeaders,
                'content-length': String(body.length),
                'X-Shield-Cache': 'MISS',
              };
              // If a purge happened while this request was in flight, the body may predate the
              // write that triggered the purge: serve it, but do not store it.
              if (cache.generation === cacheGeneration) {
                cache.set(cacheKey, { statusCode, headers: finalHeaders, body }, cacheRule.ttlMs);
              }
              res.writeHead(statusCode, finalHeaders);
              res.end(body);
            });
          } else {
            const extraHeaders = cacheRule ? { 'X-Shield-Cache': cacheEligible ? 'MISS' : 'BYPASS' } : {};
            res.writeHead(statusCode, { ...cleanHeaders, ...securityHeaders, ...extraHeaders });
            proxyRes.pipe(res);
          }
        }
      );

      proxyReq.setTimeout(upstreamTimeoutMs, () => {
        const err = new Error('Upstream timeout');
        err.code = 'SHIELD_UPSTREAM_TIMEOUT';
        proxyReq.destroy(err);
      });

      proxyReq.on('error', (err) => {
        // A pooled keep-alive socket can be closed by the upstream just as we reuse it.
        // Safe methods are retried once on a fresh connection; unsafe ones never are.
        if (
          attempt === 0 &&
          isIdempotent &&
          proxyReq.reusedSocket &&
          !res.headersSent &&
          (err.code === 'ECONNRESET' || err.code === 'EPIPE')
        ) {
          return forward(1);
        }
        failUpstream(err);
      });

      // Client went away before we finished: stop talking to the upstream.
      res.once('close', () => {
        if (!res.writableFinished) proxyReq.destroy();
      });

      if (requestBodyBuf && requestBodyBuf.length > 0) {
        proxyReq.end(requestBodyBuf);
      } else {
        proxyReq.end();
      }
    };

    forward(0);
  });

  server.on('upgrade', (req, socket, head) => wsProxy.handleUpgrade(req, socket, head));

  // Slowloris / hung-client protection (all overridable via config.timeouts)
  const timeouts = activeConfig.timeouts ?? {};
  server.keepAliveTimeout = Number(timeouts.keepAliveMs) || 65_000;
  server.headersTimeout = Number(timeouts.headersMs) || 66_000;
  server.requestTimeout = Number(timeouts.requestMs) || 120_000;

  // Retention: keep security_events / blocked_ips from growing forever.
  const retentionDays = Math.max(1, Number(activeConfig.retention?.eventsDays) || 14);
  const runRetention = () => {
    Promise.resolve(
      activeStorage.purgeOld?.({
        eventsOlderThanMs: retentionDays * 86_400_000,
        bansOlderThanMs: 7 * 86_400_000,
      })
    ).catch((err) => console.error('[web-shield] Retention purge failed:', err.message));
  };
  runRetention();
  const retentionTimer = setInterval(runRetention, 60 * 60_000);
  if (retentionTimer.unref) retentionTimer.unref();

  async function close() {
    clearInterval(syncTimer);
    clearInterval(retentionTimer);
    rateLimiter.stop();
    adminGuard.stop();
    upstreamAgent.destroy();
    wsProxy.closeAll();
    await new Promise((resolve) => {
      server.close(resolve);
      server.closeIdleConnections?.();
    });
    await activeStorage.close();
  }

  return { server, cache, blocklist, rateLimiter, botChallenge, waf, adminGuard, crawlerVerifier, wsProxy, metrics, close };
}

// Auto-start when executed directly (`node server.js`)
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  loadEnvFile();
  const configPath = process.env.SHIELD_CONFIG ? path.resolve(process.env.SHIELD_CONFIG) : path.join(__dirname, 'config.json');
  const config = applyEnvOverrides(JSON.parse(fs.readFileSync(configPath, 'utf8')), process.env);
  const instance = await createShieldServer({ config, env: process.env });

  const listenHost = config.listenHost || undefined;
  instance.server.listen(config.listenPort, listenHost, () => {
    console.log(
      `[web-shield] Listening on http://${listenHost || '0.0.0.0'}:${config.listenPort} -> http://${config.upstream.host}:${config.upstream.port}`
    );
    console.log(`[web-shield] Admin Dashboard: /_shield/ui (keep it private)`);
  });

  const shutdown = async () => {
    console.log('\n[web-shield] Shutting down gracefully...');
    await instance.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
