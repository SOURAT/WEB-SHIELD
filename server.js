// server.js
// Web-Shield v2.2.0: Standalone, universal Node.js + MySQL InnoDB reverse proxy gateway.

import http from 'node:http';
import https from 'node:https';
import http2 from 'node:http2';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import net from 'node:net';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

import { LRUCache } from './modules/cache.js';
import { createStorage, resolveStorageMode } from './modules/storage.js';
import { IPBlocklist } from './modules/ipBlocklist.js';
import { RateLimiter } from './modules/rateLimiter.js';
import { BotChallenge } from './modules/botChallenge.js';
import { WAFGuard } from './modules/wafGuard.js';
import { AdminGuard } from './modules/adminGuard.js';
import { handleAdminApi, authenticateOperator, timingSafeEqualStr } from './modules/adminApi.js';
import { parseFormPayload, isUninspectableBody } from './modules/requestBody.js';
import { extractAccountKeys, DEFAULT_ACCOUNT_FIELDS } from './modules/accountKey.js';
import { CrawlerVerifier } from './modules/crawlerVerifier.js';
import { WebSocketProxy } from './modules/wsProxy.js';
import { TurnstileGuard } from './modules/turnstile.js';
import { routeMatches } from './modules/routeMatch.js';
import { UpstreamRouter } from './modules/router.js';
import { formatPrometheusMetrics } from './modules/metricsExport.js';
import { createClusterBus } from './modules/clusterBus.js';
import { createRateStore } from './modules/rateStore.js';
import { validateConfig } from './modules/configValidator.js';
import { AlertDispatcher } from './modules/alerts.js';
import { AcmeManager } from './modules/acmeClient.js';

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
//   SHIELD_TLS_CERT, SHIELD_TLS_KEY, SHIELD_ACCESS_LOG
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
  if (env.SHIELD_TLS_CERT && env.SHIELD_TLS_KEY) {
    out.tls = { ...(out.tls ?? {}), enabled: true, certPath: env.SHIELD_TLS_CERT, keyPath: env.SHIELD_TLS_KEY };
  }
  if (env.SHIELD_ACCESS_LOG !== undefined && env.SHIELD_ACCESS_LOG !== '') {
    out.logging = { ...(out.logging ?? {}), enabled: String(env.SHIELD_ACCESS_LOG).toLowerCase() === 'true' };
  }
  return out;
}

// Strict-tier requests naming more distinct accounts than this are rejected rather than partly counted.
const MAX_ACCOUNT_KEYS = 8;

const DEFAULT_SECURITY_HEADERS = {
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'SAMEORIGIN',
  'referrer-policy': 'strict-origin-when-cross-origin',
};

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

const COMPRESSIBLE_RE = /^(?:text\/|application\/(?:json|javascript|xml|xhtml\+xml|rss\+xml)|image\/svg\+xml)/i;

function filterHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    if (k.startsWith(':')) continue;
    if (!HOP_BY_HOP.has(k.toLowerCase()) && v !== undefined) {
      out[k] = v;
    }
  }
  return out;
}

function buildSecurityHeaders(custom) {
  const out = { ...DEFAULT_SECURITY_HEADERS };
  if (custom && typeof custom === 'object') {
    for (const [k, v] of Object.entries(custom)) {
      const lower = k.toLowerCase();
      if (v === false || v === null || v === '') delete out[lower];
      else out[lower] = String(v);
    }
  }
  return out;
}

function mergeVary(existing, token) {
  const parts = String(existing || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (!parts.some((p) => p.toLowerCase() === token.toLowerCase())) {
    parts.push(token);
  }
  return parts.join(', ');
}

function isCompressible(contentType, bodyLen) {
  return bodyLen >= 1024 && COMPRESSIBLE_RE.test(String(contentType || '').trim());
}

function selectEncoding(acceptEncoding) {
  const ae = String(acceptEncoding || '').toLowerCase();
  if (/\bbr\b/.test(ae)) return 'br';
  if (/\bgzip\b/.test(ae)) return 'gzip';
  return null;
}

function etagMatches(ifNoneMatch, etag) {
  if (!ifNoneMatch || !etag) return false;
  const clean = (s) => s.trim().replace(/^W\//i, '');
  const target = clean(etag);
  return String(ifNoneMatch)
    .split(',')
    .some((part) => {
      const p = part.trim();
      return p === '*' || clean(p) === target;
    });
}

function resolveRequestId(req) {
  const incoming = req.headers?.['x-request-id'];
  if (typeof incoming === 'string' && /^[a-zA-Z0-9._-]{4,64}$/.test(incoming.trim())) {
    return incoming.trim();
  }
  return crypto.randomUUID();
}

function normalizeIp(addr) {
  const raw = String(addr || '').trim();
  return raw.startsWith('::ffff:') ? raw.slice(7) : raw;
}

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
  if (parts.length < hops) return socketIp;
  const candidate = normalizeIp(parts[parts.length - hops]);
  return net.isIP(candidate) ? candidate : socketIp;
}

const WEAK_SECRETS = new Set(['dev-admin-key', 'changeme', 'admin', 'password', 'secret']);
function isWeakSecret(value) {
  const v = String(value || '');
  return v.length < 16 || WEAK_SECRETS.has(v.toLowerCase()) || v.startsWith('replace-with');
}

function hasAppCookie(req) {
  const raw = String(req.headers.cookie ?? '');
  return raw
    .split(';')
    .map((c) => c.trim().split('=')[0])
    .some((name) => name && name !== '__shield_ok');
}

function isStorableResponse(headers, { allowVaryOrigin = false } = {}) {
  if (headers['set-cookie']) return false;
  const cc = String(headers['cache-control'] ?? '').toLowerCase();
  if (/\b(no-store|no-cache|private)\b/.test(cc)) return false;
  const vary = String(headers['vary'] ?? '')
    .toLowerCase()
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean);
  if (vary.some((v) => v !== 'accept-encoding' && !(allowVaryOrigin && v === 'origin'))) return false;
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

function buildAdminAllowList(entries) {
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
}

function parseStreamRules(entries, defaultTimeoutMs) {
  return (Array.isArray(entries) ? entries : [])
    .map((e) => (typeof e === 'string' ? { path: e } : e))
    .filter((e) => e && e.path)
    .map((e) => ({
      path: String(e.path),
      timeoutMs: e.timeoutMs === 0 ? 0 : e.timeoutMs !== undefined ? Math.max(1000, Number(e.timeoutMs) || defaultTimeoutMs) : 0,
    }));
}

export async function createShieldServer({
  config,
  storage,
  clusterBus,
  rateStore = null,
  env = process.env,
  dnsResolver,
  turnstileFetch,
  configPath = null,
  accessLogger = null,
} = {}) {
  let activeConfig =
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
  const activeBus = clusterBus || createClusterBus(env);
  const ownsBus = !clusterBus;
  const activeRateStore = rateStore || createRateStore(env, activeConfig);
  const ownsRateStore = !rateStore && Boolean(activeRateStore);

  const maxSockets = Math.max(1, Number(activeConfig.upstream?.maxSockets) || 256);
  const upstreamAgent = new http.Agent({
    keepAlive: true,
    keepAliveMsecs: 30_000,
    maxSockets,
  });
  const upstreamHttpsAgent = new https.Agent({
    keepAlive: true,
    keepAliveMsecs: 30_000,
    maxSockets,
  });
  const adminGuard = new AdminGuard(activeConfig.admin);
  const cache = new LRUCache(activeConfig.maxCacheEntries ?? 2000);
  const inflightCache = new Map();
  const blocklist = new IPBlocklist(activeStorage);
  const rateLimiter = new RateLimiter(activeConfig.rateLimits, { distributedStore: activeRateStore });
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

  // Runtime-mutable config state (updated atomically by reloadConfig)
  const runtime = {
    trustProxy: false,
    trustProxyHeader: null,
    trustsProxy: false,
    cacheRoutes: [],
    upstreamTimeoutMs: 30_000,
    perAccount: true,
    accountFields: DEFAULT_ACCOUNT_FIELDS,
    errorEnvelope: false,
    strictNoAccount: 'ip',
    accountCookies: [],
    corsCfg: {},
    corsOrigins: new Set(),
    corsRoutes: [],
    adminAllow: null,
    wafBodyExempt: [],
    webhookRules: [],
    botExemptPaths: [],
    streamRules: [],
    securityHeaders: DEFAULT_SECURITY_HEADERS,
    accessLogEnabled: false,
    turnstile: null,
    operatorKeys: [],
  };

  const alerts = new AlertDispatcher(activeConfig.alerts);
  const h2Sessions = new Map(); // "protocol://host:port" -> ClientHttp2Session

  const router = new UpstreamRouter({
    upstream: activeConfig.upstream,
    upstreams: activeConfig.upstreams,
    defaultTimeoutMs: Number(activeConfig.upstream?.timeoutMs) || 30_000,
    onHealthChange: ({ route, target, healthy }) => {
      const targetStr = `${target.protocol || 'http'}://${target.host}:${target.port}`;
      alerts.notify(
        healthy ? 'upstream_up' : 'upstream_down',
        { route, target: targetStr, healthy, summary: `Upstream ${route} (${targetStr}) is now ${healthy ? 'HEALTHY' : 'DOWN'}` },
        `${route}:${targetStr}`
      );
    },
  });

  function applyConfig(cfg) {
    const validation = validateConfig(cfg);
    if (!validation.valid) {
      throw new Error(`Invalid configuration: ${validation.errors.join('; ')}`);
    }
    if (!cfg.upstream && (!Array.isArray(cfg.upstreams) || cfg.upstreams.length === 0)) {
      throw new Error('Config must define either "upstream" or non-empty "upstreams"');
    }

    const tsCfg = cfg.turnstile ?? {};
    const turnstileSecret = env[tsCfg.secretEnv || 'TURNSTILE_SECRET'];
    if (tsCfg.enabled && !turnstileSecret) {
      throw new Error(`turnstile.enabled is true but ${tsCfg.secretEnv || 'TURNSTILE_SECRET'} is not set`);
    }

    activeConfig = cfg;
    runtime.trustProxy = cfg.trustProxy ?? false;
    runtime.trustProxyHeader = cfg.trustProxyHeader ? String(cfg.trustProxyHeader).toLowerCase() : null;
    runtime.trustsProxy = runtime.trustProxy === true || (Number.isInteger(runtime.trustProxy) && runtime.trustProxy > 0);
    runtime.cacheRoutes = (cfg.cacheRoutes ?? []).map((r) => ({ ...r, prefix: String(r.prefix) }));
    runtime.upstreamTimeoutMs = Math.max(1000, Number(cfg.upstream?.timeoutMs) || 30_000);

    const strictCfg = cfg.rateLimits?.strict ?? {};
    runtime.perAccount = strictCfg.perAccount !== false;
    runtime.accountFields =
      Array.isArray(strictCfg.accountFields) && strictCfg.accountFields.length
        ? strictCfg.accountFields
        : DEFAULT_ACCOUNT_FIELDS;
    runtime.errorEnvelope = cfg.errorFormat === 'envelope';
    runtime.strictNoAccount = strictCfg.noAccount === 'ceiling' ? 'ceiling' : 'ip';
    runtime.accountCookies = Array.isArray(strictCfg.accountCookies) ? strictCfg.accountCookies.map(String) : [];

    runtime.corsCfg = cfg.cors ?? {};
    runtime.corsOrigins = new Set(
      (runtime.corsCfg.allowedOrigins ?? []).map((o) => String(o).trim().toLowerCase().replace(/\/$/, ''))
    );
    runtime.corsRoutes = (Array.isArray(runtime.corsCfg.routes) ? runtime.corsCfg.routes : [])
      .filter((r) => r && typeof r.path === 'string')
      .map((r) => ({
        path: r.path,
        allowedOrigins: new Set((r.allowedOrigins ?? runtime.corsCfg.allowedOrigins ?? []).map((o) => String(o).trim().toLowerCase().replace(/\/$/, ''))),
        allowedMethods: Array.isArray(r.allowedMethods) ? r.allowedMethods.join(', ') : 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
        allowedHeaders: Array.isArray(r.allowedHeaders) ? r.allowedHeaders.join(', ') : 'Content-Type, Authorization, X-Requested-With',
        allowCredentials: r.allowCredentials === true,
        maxAge: Number(r.maxAge ?? 600),
        handlePreflight: r.handlePreflight !== false,
        proxyResponses: r.proxyResponses !== false,
      }));
    alerts.configure(cfg.alerts ?? {});
    if (runtime.corsOrigins.size === 0 && runtime.cacheRoutes.some((r) => r.varyOrigin)) {
      console.warn('[web-shield] WARNING: cacheRoutes[].varyOrigin needs cors.allowedOrigins; those routes will not be cached.');
    }

    runtime.adminAllow = buildAdminAllowList(cfg.admin?.allowedIps);
    const opKeys = [];
    if (env.SHIELD_READONLY_KEY) {
      opKeys.push({ name: 'env-readonly', key: env.SHIELD_READONLY_KEY, role: 'readonly' });
    }
    if (Array.isArray(cfg.admin?.keys)) {
      for (const k of cfg.admin.keys) {
        if (k?.key) opKeys.push({ name: String(k.name || 'operator'), key: String(k.key), role: k.role === 'readonly' ? 'readonly' : 'admin' });
      }
    }
    runtime.operatorKeys = opKeys;
    runtime.wafBodyExempt = (cfg.waf?.bodyExemptPaths ?? []).map(String);
    runtime.botExemptPaths = cfg.botProtection?.exemptPaths ?? [];
    runtime.streamRules = parseStreamRules(cfg.streamPaths, runtime.upstreamTimeoutMs);
    runtime.securityHeaders = buildSecurityHeaders(cfg.securityHeaders);
    runtime.accessLogEnabled = Boolean(cfg.logging?.enabled);

    runtime.webhookRules = (cfg.botProtection?.webhookPaths ?? [])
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

    runtime.turnstile = new TurnstileGuard({
      ...tsCfg,
      secret: tsCfg.enabled ? turnstileSecret : '',
      ...(turnstileFetch ? { fetchImpl: turnstileFetch } : {}),
    });

    router.configure({
      upstream: cfg.upstream,
      upstreams: cfg.upstreams,
      defaultTimeoutMs: runtime.upstreamTimeoutMs,
    });
    if (cfg.rateLimits) rateLimiter.configure(cfg.rateLimits);
    if (cfg.waf) waf.configure(cfg.waf);
  }

  applyConfig(activeConfig);

  function errBody(message, code, { plainCode = false } = {}) {
    if (runtime.errorEnvelope) {
      return JSON.stringify({ ok: false, data: null, error: { code: String(code).toUpperCase(), message }, meta: null });
    }
    return JSON.stringify(plainCode ? { error: message, code } : { error: message });
  }

  function applyCors(req, res) {
    if (runtime.corsOrigins.size === 0) return;
    const origin = req.headers.origin;
    if (typeof origin !== 'string') return;
    if (!runtime.corsOrigins.has(origin.trim().toLowerCase().replace(/\/$/, ''))) return;
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    if (runtime.corsCfg.allowCredentials === true) res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Expose-Headers', 'Retry-After, X-RateLimit-Limit, X-RateLimit-Remaining, X-Shield-Cache, X-Request-Id');
  }

  function resolveCorsPolicy(pathname) {
    const matched = runtime.corsRoutes.find((r) => routeMatches(pathname, r.path));
    if (matched) return matched;
    if (runtime.corsCfg.handlePreflight === true || runtime.corsCfg.proxyResponses === true) {
      return {
        allowedOrigins: runtime.corsOrigins,
        allowedMethods: Array.isArray(runtime.corsCfg.allowedMethods)
          ? runtime.corsCfg.allowedMethods.join(', ')
          : 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
        allowedHeaders: Array.isArray(runtime.corsCfg.allowedHeaders)
          ? runtime.corsCfg.allowedHeaders.join(', ')
          : 'Content-Type, Authorization, X-Requested-With',
        allowCredentials: runtime.corsCfg.allowCredentials === true,
        maxAge: Number(runtime.corsCfg.maxAge ?? 600),
        handlePreflight: runtime.corsCfg.handlePreflight === true,
        proxyResponses: runtime.corsCfg.proxyResponses === true,
      };
    }
    return null;
  }

  function applyProxyCorsHeaders(req, headersObj, pathname) {
    const policy = resolveCorsPolicy(pathname);
    if (!policy || !policy.proxyResponses) return headersObj;
    const origin = req.headers.origin;
    if (typeof origin !== 'string') return headersObj;
    const norm = origin.trim().toLowerCase().replace(/\/$/, '');
    if (!policy.allowedOrigins.has('*') && !policy.allowedOrigins.has(norm)) return headersObj;
    const out = { ...headersObj };
    if (!out['access-control-allow-origin']) {
      out['access-control-allow-origin'] = policy.allowedOrigins.has('*') && !policy.allowCredentials ? '*' : origin;
    }
    out.vary = mergeVary(out.vary, 'Origin');
    if (policy.allowCredentials && !out['access-control-allow-credentials']) {
      out['access-control-allow-credentials'] = 'true';
    }
    return out;
  }

  function sendShieldResponse(req, res, statusCode, headers, body) {
    applyCors(req, res);
    res.writeHead(statusCode, headers);
    return res.end(body);
  }

  function adminIpAllowed(ip) {
    if (!runtime.adminAllow) return true;
    const fam = net.isIP(ip);
    return Boolean(fam) && runtime.adminAllow.check(ip, fam === 4 ? 'ipv4' : 'ipv6');
  }

  function isWebhookExempt(req, pathname, ip) {
    const method = (req.method || 'GET').toUpperCase();
    return runtime.webhookRules.some((r) => {
      if (!routeMatches(pathname, r.path) || !r.methods.includes(method)) return false;
      if (r.requireHeader && !req.headers[r.requireHeader]) return false;
      if (r.cidrs) {
        const fam = net.isIP(ip);
        if (!fam || !r.cidrs.check(ip, fam === 4 ? 'ipv4' : 'ipv6')) return false;
      }
      return true;
    });
  }

  function isPowExemptPath(pathname) {
    return runtime.botExemptPaths.some((p) => routeMatches(pathname, p));
  }

  function findStreamRule(pathname) {
    return runtime.streamRules.find((r) => routeMatches(pathname, r.path)) ?? null;
  }

  // Subscribe to cross-instance clusterBus events (cache purge & ban sync across replicas)
  const unsubscribeBus = activeBus.subscribe((event) => {
    if (!event || typeof event !== 'object') return;
    if (event.type === 'cache_clear') {
      cache.clear();
    } else if (event.type === 'cache_purge' && typeof event.prefix === 'string') {
      cache.invalidatePrefix(event.prefix);
    } else if (event.type === 'ip_ban' && typeof event.ip === 'string') {
      // Apply immediately in RAM without re-publishing or double-writing to DB
      const now = Date.now();
      const durationMs = Number(event.durationMs) > 0 ? Number(event.durationMs) : 30 * 60_000;
      const expiresAt = Number(event.expiresAt) || now + durationMs;
      const existing = blocklist.map.get(event.ip);
      if (!existing || expiresAt > existing.expiresAt) {
        blocklist.map.set(event.ip, {
          reason: String(event.reason || 'cluster_ban'),
          strikes: Math.max(existing?.strikes ?? 0, Number(event.strikes) || 1),
          blockedAt: now,
          expiresAt,
        });
      }
    } else if (event.type === 'ip_unban' && typeof event.ip === 'string') {
      blocklist.map.delete(event.ip);
      blocklist.strikeHistory.delete(event.ip);
      blocklist.pendingWrites.delete(event.ip);
    }
  });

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
    wafAudited: 0,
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
    cacheCoalesced: 0,
  };

  function getClientIp(req) {
    return resolveClientIp(req, runtime.trustProxy, runtime.trustProxyHeader);
  }

  function findCacheRule(pathname) {
    return runtime.cacheRoutes.find((r) => routeMatches(pathname, r.prefix)) ?? null;
  }

  function isCacheEligibleRequest(req, rule) {
    if (req.headers.authorization) return false;
    if (req.headers.range) return false;
    if (rule.bypassWithCookies && hasAppCookie(req)) return false;
    return true;
  }

  function adminPreflight(req, res, ip, pathname) {
    const lockedMs = adminGuard.lockedForMs(ip);
    if (lockedMs > 0) {
      sendShieldResponse(
        req,
        res,
        429,
        {
          'Content-Type': 'application/json',
          'Retry-After': String(Math.ceil(lockedMs / 1000)),
        },
        JSON.stringify({ error: 'Too many failed admin attempts. Try again later.' })
      );
      return false;
    }
    const auth = authenticateOperator(req, { adminKey, operatorKeys: runtime.operatorKeys });
    if (auth.authorized) {
      adminGuard.recordSuccess(ip);
      return auth;
    }
    const result = adminGuard.recordFailure(ip);
    if (result.locked) {
      metrics.adminLockouts += 1;
      blocklist.logEvent(ip, pathname, 'admin_lockout', `Locked after ${result.failures} failed attempts`);
      sendShieldResponse(
        req,
        res,
        429,
        {
          'Content-Type': 'application/json',
          'Retry-After': String(Math.ceil(result.remainingMs / 1000)),
        },
        JSON.stringify({ error: 'Too many failed admin attempts. Try again later.' })
      );
      return false;
    }
    blocklist.logEvent(ip, pathname, 'admin_auth_failed', `Failure ${result.failures}`);
    sendShieldResponse(req, res, 401, { 'Content-Type': 'application/json' }, JSON.stringify({ error: 'Unauthorized' }));
    return false;
  }

  function recordWafHit(ip, pathname, wafResult) {
    metrics.wafBlocked += 1;
    blocklist.logEvent(ip, pathname, 'waf_probe', `Rule: ${wafResult.rule}`);
    if (wafResult.shouldBan) {
      blocklist.block(ip, `waf_${wafResult.rule}`);
      blocklist.logEvent(ip, pathname, 'auto_ban_waf', `Repeated rule: ${wafResult.rule}`);
      activeBus.publish({ type: 'ip_ban', ip, reason: `waf_${wafResult.rule}` });
      alerts.notify('auto_ban', { ip, path: pathname, reason: `waf_${wafResult.rule}`, summary: `Auto-banned ${ip} on ${pathname} (waf_${wafResult.rule})` }, `ban:${ip}`);
    }
  }

  function recordWafAudit(ip, pathname, wafResult, res) {
    metrics.wafAudited += 1;
    blocklist.logEvent(ip, pathname, 'waf_audit', `Rule: ${wafResult.rule}`);
    if (activeConfig.waf?.auditHeader === true && !res.headersSent) {
      res.setHeader('X-Shield-Waf-Audit', wafResult.rule);
    }
  }

  function handleWafHit(req, ip, pathname, wafResult, res) {
    recordWafHit(ip, pathname, wafResult);
    return sendShieldResponse(
      req,
      res,
      403,
      { 'Content-Type': 'application/json' },
      errBody('Request blocked by security policy', 'REQUEST_BLOCKED')
    );
  }

  function recordRateLimited(ip, pathname, rl, { accountKey = null } = {}) {
    metrics.rateLimited += 1;
    if (accountKey) {
      metrics.accountRateLimited += 1;
      blocklist.logEvent(ip, pathname, 'account_rate_limited', `Account ${accountKey.slice(0, 8)} over strict limit`);
    } else if (rl.shouldBan) {
      blocklist.block(ip, `rate_limit_${rl.tier}`);
      blocklist.logEvent(ip, pathname, 'auto_ban_rate_limit', `Exceeded ${rl.tier} tier`);
      activeBus.publish({ type: 'ip_ban', ip, reason: `rate_limit_${rl.tier}` });
      alerts.notify('auto_ban', { ip, path: pathname, reason: `rate_limit_${rl.tier}`, summary: `Auto-banned ${ip} on ${pathname} (rate_limit_${rl.tier})` }, `ban:${ip}`);
    } else {
      blocklist.logEvent(ip, pathname, 'rate_limited', `Tier: ${rl.tier}`);
    }
  }

  function sendRateLimited(req, res, rl) {
    return sendShieldResponse(
      req,
      res,
      429,
      {
        'Content-Type': 'application/json',
        'Retry-After': String(Math.ceil(rl.resetMs / 1000)),
      },
      errBody('Too many requests', 'RATE_LIMITED')
    );
  }

  function serveCachedPayload(req, res, cached, cacheHeaderValue) {
    const headers = { ...cached.headers, 'X-Shield-Cache': cacheHeaderValue };
    const etag = cached.etag || headers.etag;
    if (etag) headers.etag = etag;

    if (etag && etagMatches(req.headers['if-none-match'], etag)) {
      const notModifiedHeaders = { ...headers };
      delete notModifiedHeaders['content-length'];
      delete notModifiedHeaders['content-encoding'];
      res.writeHead(304, notModifiedHeaders);
      return res.end();
    }

    const enc = isCompressible(headers['content-type'], cached.body.length)
      ? selectEncoding(req.headers['accept-encoding'])
      : null;

    if (enc === 'br') {
      if (!cached.brBody) cached.brBody = zlib.brotliCompressSync(cached.body);
      headers['content-encoding'] = 'br';
      headers['content-length'] = String(cached.brBody.length);
      headers.vary = mergeVary(headers.vary, 'Accept-Encoding');
      res.writeHead(cached.statusCode, headers);
      return res.end(cached.brBody);
    }

    if (enc === 'gzip') {
      if (!cached.gzipBody) cached.gzipBody = zlib.gzipSync(cached.body);
      headers['content-encoding'] = 'gzip';
      headers['content-length'] = String(cached.gzipBody.length);
      headers.vary = mergeVary(headers.vary, 'Accept-Encoding');
      res.writeHead(cached.statusCode, headers);
      return res.end(cached.gzipBody);
    }

    res.writeHead(cached.statusCode, headers);
    return res.end(cached.body);
  }

  const wsProxy = new WebSocketProxy({
    config: activeConfig.websocket,
    upstream: activeConfig.upstream,
    router,
    upstreamTimeoutMs: runtime.upstreamTimeoutMs,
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

  async function reloadConfig(nextConfig = null) {
    let loaded = nextConfig;
    if (!loaded) {
      if (!configPath) throw new Error('No configPath set for disk reload');
      loaded = applyEnvOverrides(JSON.parse(fs.readFileSync(configPath, 'utf8')), env);
    }
    applyConfig(loaded);
    wsProxy.configure(loaded.websocket);
    wsProxy.powEnabled = Boolean(loaded.botProtection?.enabled);
    // Zero-downtime TLS certificate reload (e.g., after Certbot/ACME renewal)
    if (loaded.tls?.enabled && typeof server?.setSecureContext === 'function' &&
        (loaded.tls.cert || (fs.existsSync(loaded.tls.certPath || '') && fs.existsSync(loaded.tls.keyPath || '')))) {
      const cert = loaded.tls.cert || fs.readFileSync(loaded.tls.certPath);
      const key = loaded.tls.key || fs.readFileSync(loaded.tls.keyPath);
      server.setSecureContext({ cert, key });
    }
    alerts.notify('config_reload', { summary: 'Live configuration reloaded cleanly' }, 'reload');
    return activeConfig;
  }

  const requestHandler = async (req, res) => {
    const startHr = Date.now();
    const reqId = resolveRequestId(req);
    const ip = getClientIp(req);
    res.setHeader('X-Request-Id', reqId);

    const rawUrl = req.url || '/';
    const qIdx = rawUrl.indexOf('?');
    const rawPath = qIdx === -1 ? rawUrl : rawUrl.slice(0, qIdx);
    const rawQuery = qIdx === -1 ? '' : rawUrl.slice(qIdx + 1);

    let url;
    try {
      url = new URL(rawUrl, `http://${req.headers.host || 'localhost'}`);
    } catch {
      return sendShieldResponse(
        req,
        res,
        400,
        { 'Content-Type': 'application/json' },
        errBody('Malformed request URL', 'BAD_REQUEST')
      );
    }
    const pathname = url.pathname;

    if (runtime.accessLogEnabled || accessLogger) {
      res.once('finish', () => {
        const record = {
          ts: new Date().toISOString(),
          reqId,
          ip,
          method: req.method,
          path: pathname,
          status: res.statusCode,
          durationMs: Date.now() - startHr,
          cache: res.getHeader('X-Shield-Cache') || null,
        };
        if (accessLogger) accessLogger(record);
        else console.log(JSON.stringify(record));
      });
    }

    // 0. Shield Admin UI, Admin API, Metrics, Cache Purge & Health (operator endpoints)
    const isOperatorPath =
      pathname === '/_shield/ui' ||
      pathname.startsWith('/_shield/ui/') ||
      pathname.startsWith('/_shield/api/') ||
      pathname === '/_shield/purge' ||
      pathname === '/_shield/metrics';
    if (isOperatorPath && !adminIpAllowed(ip)) {
      blocklist.logEvent(ip, pathname, 'admin_ip_denied', 'Operator path from a non-allow-listed IP');
      return sendShieldResponse(req, res, 404, { 'Content-Type': 'application/json' }, '{"error":"Not found"}');
    }
    if (pathname === '/_shield/ui' || pathname.startsWith('/_shield/ui/')) {
      return serveStaticAdminUi(req, res, pathname);
    }

    if (req.method === 'GET' && pathname === '/_shield/metrics') {
      if (!adminPreflight(req, res, ip, pathname)) return;
      const body = formatPrometheusMetrics({ metrics, cache, blocklist, wsActive: wsProxy.active });
      return sendShieldResponse(
        req,
        res,
        200,
        { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8', 'Cache-Control': 'no-store' },
        body
      );
    }

    if (pathname.startsWith('/_shield/api/')) {
      if (!adminPreflight(req, res, ip, pathname)) return;
      return await handleAdminApi({
        req,
        res,
        url,
        adminKey,
        operatorKeys: runtime.operatorKeys,
        readJsonBody,
        cache,
        blocklist,
        metrics,
        config: activeConfig,
        storageMode: activeStorage.mode,
        wsActive: wsProxy.active,
        clusterBus: activeBus,
        rateLimitMode: activeRateStore?.mode ?? 'local',
        router,
        onReloadConfig: reloadConfig,
      });
    }

    // Shorthand cache purge endpoint: POST /_shield/purge
    if (req.method === 'POST' && pathname === '/_shield/purge') {
      const purgeAuth = adminPreflight(req, res, ip, pathname);
      if (!purgeAuth) return;
      if (purgeAuth.role === 'readonly') {
        return sendShieldResponse(req, res, 403, { 'Content-Type': 'application/json' }, '{"error":"Forbidden: readonly operator key"}');
      }
      const body = await readJsonBody(req, 4096).catch(() => null);
      if (!body || (!body.all && !body.prefix)) {
        return sendShieldResponse(req, res, 400, { 'Content-Type': 'application/json' }, '{"error":"Provide prefix or all:true"}');
      }
      const removed = body.all ? cache.clear() : cache.invalidatePrefix(String(body.prefix));
      activeBus.publish(body.all ? { type: 'cache_clear' } : { type: 'cache_purge', prefix: String(body.prefix) });
      return sendShieldResponse(
        req,
        res,
        200,
        { 'Content-Type': 'application/json' },
        JSON.stringify({ purged: true, removed })
      );
    }

    // Shield health check
    if (req.method === 'GET' && pathname === '/_shield/health') {
      return sendShieldResponse(
        req,
        res,
        200,
        { 'Content-Type': 'application/json' },
        JSON.stringify({ ok: true, storage: activeStorage.mode, cluster: activeBus.mode })
      );
    }

    metrics.totalRequests += 1;

    // 1. Instant RAM IP Blocklist Gate
    if (blocklist.isBlocked(ip)) {
      metrics.ipBlocked += 1;
      return sendShieldResponse(
        req,
        res,
        403,
        { 'Content-Type': 'application/json' },
        errBody('Access temporarily blocked', 'ACCESS_BLOCKED')
      );
    }

    // 2. Tiered Sliding-Window Rate Limiter
    const writeMethod = !['GET', 'HEAD', 'OPTIONS'].includes(req.method || 'GET');
    const hasBody =
      writeMethod || Number(req.headers['content-length'] || 0) > 0 || Boolean(req.headers['transfer-encoding']);
    const reqHost = req.headers.host || req.headers[':authority'] || '';
    const matchedUpstreamRoute = router.matchRoute(reqHost, pathname);
    const streamRule = findStreamRule(pathname);
    const isStreaming = Boolean(streamRule) || Boolean(matchedUpstreamRoute?.stream);

    const strictRule = rateLimiter.strictRuleFor(pathname);
    const deferStrict = runtime.perAccount && writeMethod && !isStreaming && Boolean(strictRule);
    const rl = deferStrict ? await rateLimiter.checkIpCeilingAsync(ip) : await rateLimiter.checkAsync(ip, pathname);
    res.setHeader('X-RateLimit-Limit', String(rl.limit));
    res.setHeader('X-RateLimit-Remaining', String(rl.remaining));

    if (!rl.allowed) {
      recordRateLimited(ip, pathname, rl);
      return sendRateLimited(req, res, rl);
    }

    // 2.5 Centralized Route-Level CORS Preflight (OPTIONS)
    if (req.method === 'OPTIONS' && req.headers.origin && req.headers['access-control-request-method']) {
      const corsPolicy = resolveCorsPolicy(pathname);
      if (corsPolicy && corsPolicy.handlePreflight) {
        const origin = String(req.headers.origin);
        const norm = origin.trim().toLowerCase().replace(/\/$/, '');
        if (corsPolicy.allowedOrigins.has('*') || corsPolicy.allowedOrigins.has(norm)) {
          const allowOrigin = corsPolicy.allowedOrigins.has('*') && !corsPolicy.allowCredentials ? '*' : origin;
          const reqHeaders = req.headers['access-control-request-headers'];
          const preflightHeaders = {
            'Access-Control-Allow-Origin': allowOrigin,
            'Access-Control-Allow-Methods': corsPolicy.allowedMethods,
            'Access-Control-Allow-Headers': reqHeaders ? String(reqHeaders) : corsPolicy.allowedHeaders,
            'Access-Control-Max-Age': String(corsPolicy.maxAge),
            Vary: 'Origin, Access-Control-Request-Method, Access-Control-Request-Headers',
            ...(corsPolicy.allowCredentials ? { 'Access-Control-Allow-Credentials': 'true' } : {}),
          };
          res.writeHead(204, preflightHeaders);
          return res.end();
        }
        res.writeHead(403, { 'Content-Type': 'application/json' });
        return res.end(errBody('CORS origin not allowed', 'CORS_FORBIDDEN'));
      }
    }

    // 3. Shield Visitor Endpoints
    if (req.method === 'GET' && pathname === '/_shield/form-token') {
      return sendShieldResponse(
        req,
        res,
        200,
        { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
        JSON.stringify({ formToken: botChallenge.createFormToken() })
      );
    }

    if (req.method === 'POST' && pathname === '/_shield/verify') {
      const body = await readJsonBody(req, 4096).catch(() => null);
      const cookieVal = body ? botChallenge.verifyChallenge(ip, body) : null;
      if (!cookieVal) {
        blocklist.logEvent(ip, pathname, 'bot_verify_failed', 'Invalid PoW solution');
        return sendShieldResponse(req, res, 403, { 'Content-Type': 'application/json' }, '{"error":"Invalid challenge"}');
      }
      metrics.botPassed += 1;
      const isHttps =
        activeConfig.secureCookies === true ||
        Boolean(req.socket?.encrypted) ||
        (runtime.trustsProxy && req.headers['x-forwarded-proto'] === 'https');
      return sendShieldResponse(
        req,
        res,
        200,
        {
          'Content-Type': 'application/json',
          'Set-Cookie': botChallenge.buildCookieHeader(cookieVal, isHttps),
        },
        '{"ok":true}'
      );
    }

    // 4. URL & Header WAF Probe Check (supports block and dry-run audit modes)
    const extraPaths = rawPath !== pathname ? [pathname] : [];
    const urlWaf = waf.inspect(ip, rawPath, rawQuery, '', extraPaths, { headers: req.headers, routePath: pathname });
    if (urlWaf.blocked) {
      return handleWafHit(req, ip, pathname, urlWaf, res);
    }
    if (urlWaf.audited) {
      recordWafAudit(ip, pathname, urlWaf, res);
    }

    // 5. Bot Proof-of-Work Gate
    const isExempt = isPowExemptPath(pathname);

    if (activeConfig.botProtection?.enabled && !isExempt && !botChallenge.hasValidClearance(req, ip)) {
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
          return sendShieldResponse(
            req,
            res,
            200,
            { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' },
            botChallenge.renderChallengePage(ip)
          );
        }
        blocklist.logEvent(ip, pathname, 'bot_blocked', 'Missing clearance cookie');
        return sendShieldResponse(
          req,
          res,
          403,
          { 'Content-Type': 'application/json' },
          errBody('Bot verification required', 'BOT_VERIFICATION_REQUIRED')
        );
      }
    }

    // 6. Request Body Size Cap + Body WAF Inspection + Form Spam Validation
    // Skipped for `streamPaths` / `upstream.stream: true` so large multipart uploads & streams pipe directly in O(1) RAM.
    let requestBodyBuf = null;
    if (!isStreaming) {
      const maxBodyBytes = activeConfig.maxBodyBytes ?? 1_048_576;
      const contentLength = Number(req.headers['content-length'] || 0);
      if (contentLength > maxBodyBytes) {
        return sendShieldResponse(
          req,
          res,
          413,
          { 'Content-Type': 'application/json', Connection: 'close' },
          errBody('Payload too large', 'PAYLOAD_TOO_LARGE')
        );
      }

      if (hasBody && isUninspectableBody(req)) {
        return sendShieldResponse(
          req,
          res,
          415,
          { 'Content-Type': 'application/json', Connection: 'close' },
          errBody('Unsupported request encoding', 'UNSUPPORTED_ENCODING')
        );
      }

      if (hasBody) {
        try {
          requestBodyBuf = await readBodyBuffer(req, maxBodyBytes);
        } catch (err) {
          if (err.code === 'PAYLOAD_TOO_LARGE') {
            return sendShieldResponse(
              req,
              res,
              413,
              { 'Content-Type': 'application/json', Connection: 'close' },
              errBody('Payload too large', 'PAYLOAD_TOO_LARGE')
            );
          }
          return sendShieldResponse(
            req,
            res,
            400,
            { 'Content-Type': 'application/json' },
            errBody('Malformed request body', 'BAD_REQUEST')
          );
        }
      }

      const tsRule = runtime.turnstile.enabled ? runtime.turnstile.ruleFor(req.method, pathname) : null;
      if (tsRule) {
        const tsPayload = parseFormPayload(req, requestBodyBuf);
        const tsToken = runtime.turnstile.extractToken(req, tsPayload);
        const tsResult = tsToken
          ? await runtime.turnstile.verify(tsToken, ip, tsRule)
          : { ok: false, reason: 'missing_token' };
        if (!tsResult.ok) {
          metrics.turnstileBlocked += 1;
          blocklist.logEvent(ip, pathname, 'turnstile_failed', `Reason: ${tsResult.reason}`);
          const unavailable = tsResult.reason === 'unavailable' || tsResult.reason === 'busy';
          const tsCode =
            tsResult.reason === 'missing_token' ? 'turnstile_required' : unavailable ? 'turnstile_unavailable' : 'turnstile_failed';
          return sendShieldResponse(
            req,
            res,
            unavailable ? 503 : 403,
            { 'Content-Type': 'application/json' },
            errBody(unavailable ? 'Human verification temporarily unavailable' : 'Human verification failed', tsCode, { plainCode: true })
          );
        }
        metrics.turnstilePassed += 1;
      }

      if (deferStrict) {
        const accountKeys = extractAccountKeys(req, requestBodyBuf, runtime.accountFields, runtime.accountCookies);
        if (accountKeys.length > MAX_ACCOUNT_KEYS) {
          return sendShieldResponse(
            req,
            res,
            400,
            { 'Content-Type': 'application/json' },
            errBody('Too many account fields', 'BAD_REQUEST')
          );
        }
        const routeNoAccount = strictRule?.noAccount ?? runtime.strictNoAccount;
        const verdicts = await Promise.all(
          accountKeys.map(async (accountKey) => ({ accountKey, ...(await rateLimiter.checkAccountAsync(accountKey)) }))
        );
        if (!verdicts.length && routeNoAccount !== 'ceiling') verdicts.push(await rateLimiter.checkAsync(ip, pathname));
        if (verdicts.length) {
          const worst =
            verdicts.find((v) => !v.allowed) ?? verdicts.reduce((a, b) => (b.remaining < a.remaining ? b : a));
          res.setHeader('X-RateLimit-Limit', String(worst.limit));
          res.setHeader('X-RateLimit-Remaining', String(worst.remaining));
          if (!worst.allowed) {
            recordRateLimited(ip, pathname, worst, { accountKey: worst.accountKey });
            return sendRateLimited(req, res, worst);
          }
        }
      }

      const skipBodyWaf = runtime.wafBodyExempt.some((p) => routeMatches(pathname, p));
      if (!skipBodyWaf && requestBodyBuf && requestBodyBuf.length > 0) {
        const bodyWaf = waf.inspect(ip, '', '', requestBodyBuf.toString('utf8'), [], { routePath: pathname });
        if (bodyWaf.blocked) {
          return handleWafHit(req, ip, pathname, bodyWaf, res);
        }
        if (bodyWaf.audited) {
          recordWafAudit(ip, pathname, bodyWaf, res);
        }
      }

      if (['POST', 'PUT', 'PATCH'].includes(req.method || '') && requestBodyBuf) {
        const formPaths = activeConfig.botProtection?.formPaths ?? [];
        const requiresFormToken = formPaths.some((p) => routeMatches(pathname, p));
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
            return sendShieldResponse(
              req,
              res,
              403,
              { 'Content-Type': 'application/json' },
              errBody('Form submission rejected by anti-spam policy', 'FORM_REJECTED')
            );
          }
        }
      }
    }

    // 7. In-House LRU + TTL Cache Check (GET only; skipped for streaming & authenticated/private traffic)
    const cacheRule = !isStreaming && req.method === 'GET' ? findCacheRule(pathname) : null;
    // A request body can change the response without being part of the key.
    const cacheEligible = Boolean(cacheRule) && !hasBody && isCacheEligibleRequest(req, cacheRule);
    const cacheVaryOrigin = Boolean(cacheRule?.varyOrigin) && runtime.corsOrigins.size > 0;
    let originPart = '';
    if (cacheVaryOrigin) {
      const o = typeof req.headers.origin === 'string' ? req.headers.origin.trim().toLowerCase().replace(/\/$/, '') : '';
      originPart = runtime.corsOrigins.has(o) ? `|o:${o}` : '|o:';
    }
    // Case-folding is only safe when the backend routes case-insensitively, so routes opt in.
    const keyPath = cacheRule?.ignorePathCase ? pathname.toLowerCase() : pathname;
    const cacheKey = `${keyPath}${url.search}|h:${String(reqHost).toLowerCase()}${originPart}`;

    const failUpstream = (err) => {
      if (res.destroyed || res.writableEnded) return;
      metrics.upstreamErrors += 1;
      const timedOut = err?.code === 'SHIELD_UPSTREAM_TIMEOUT';
      if (timedOut) metrics.upstreamTimeouts += 1;
      if (!res.headersSent) {
        sendShieldResponse(
          req,
          res,
          timedOut ? 504 : 502,
          { 'Content-Type': 'application/json' },
          errBody(timedOut ? 'Upstream service timed out' : 'Upstream service unavailable', timedOut ? 'UPSTREAM_TIMEOUT' : 'UPSTREAM_UNAVAILABLE')
        );
      } else {
        res.destroy();
      }
    };

    let leaderFlight = null;
    if (cacheEligible) {
      const cached = cache.get(cacheKey);
      if (cached) {
        return serveCachedPayload(req, res, cached, 'HIT');
      }

      const existingFlight = inflightCache.get(cacheKey);
      if (existingFlight) {
        existingFlight.waiters += 1;
        let result;
        try {
          result = await existingFlight.promise;
        } finally {
          existingFlight.waiters -= 1;
        }
        if (res.destroyed || res.writableEnded) return;
        if (result?.storable) {
          metrics.cacheCoalesced += 1;
          return serveCachedPayload(req, res, result, 'HIT');
        }
        if (result?.error) {
          return failUpstream(result.error);
        }
      } else {
        let resolveFlight;
        const promise = new Promise((resolve) => {
          resolveFlight = resolve;
        });
        leaderFlight = {
          promise,
          waiters: 0,
          settled: false,
          resolve(val) {
            if (this.settled) return;
            this.settled = true;
            if (inflightCache.get(cacheKey) === this) inflightCache.delete(cacheKey);
            resolveFlight(val);
          },
        };
        inflightCache.set(cacheKey, leaderFlight);
      }
    }

    const cacheGeneration = cache.generation;

    // 8. Proxy Clean Request to Upstream Backend (multi-upstream router + failover)
    metrics.proxiedRequests += 1;
    const upstreamHeaders = filterHeaders(req.headers);
    upstreamHeaders['x-forwarded-for'] = ip;
    upstreamHeaders['x-real-ip'] = ip;
    upstreamHeaders['x-request-id'] = reqId;
    if (reqHost) {
      upstreamHeaders['x-forwarded-host'] = reqHost;
      if (!upstreamHeaders.host) upstreamHeaders.host = reqHost;
    }
    upstreamHeaders['x-forwarded-proto'] =
      req.socket?.encrypted
        ? 'https'
        : runtime.trustsProxy && req.headers['x-forwarded-proto']
          ? String(req.headers['x-forwarded-proto'])
          : 'http';

    if (matchedUpstreamRoute?.rewriteHost) {
      upstreamHeaders.host = matchedUpstreamRoute.rewriteHost;
    }

    if (cacheEligible) {
      upstreamHeaders['accept-encoding'] = 'identity';
      delete upstreamHeaders['if-none-match'];
      delete upstreamHeaders['if-modified-since'];
    }
    if (requestBodyBuf) {
      upstreamHeaders['content-length'] = String(requestBodyBuf.length);
    }

    // Node only frames a streamed body automatically for some methods; be explicit.
    if (isStreaming && hasBody && !upstreamHeaders['content-length']) {
      upstreamHeaders['transfer-encoding'] = 'chunked';
    }

    const maxCacheBytes = activeConfig.maxCacheBodyBytes ?? 524_288;
    const isIdempotent = req.method === 'GET' || req.method === 'HEAD';
    const upstreamPath = router.rewritePath(matchedUpstreamRoute, pathname, url.search);
    const effectiveTimeoutMs =
      streamRule !== null
        ? streamRule.timeoutMs
        : matchedUpstreamRoute.timeoutMs;

    const triedTargets = new Set();

    const forward = (attempt) => {
      const target = router.selectTarget(matchedUpstreamRoute, triedTargets);
      const targetKey = `${target.protocol || 'http'}://${target.host}:${target.port}`;
      triedTargets.add(targetKey);

      const isHttpsTarget = target.protocol === 'https';
      if (target.http2) {
        let session = h2Sessions.get(targetKey);
        if (!session || session.closed || session.destroyed) {
          session = http2.connect(targetKey, {
            ...(isHttpsTarget ? { rejectUnauthorized: target.rejectUnauthorized !== false } : {}),
          });
          session.on('error', () => {
            if (h2Sessions.get(targetKey) === session) h2Sessions.delete(targetKey);
          });
          session.on('close', () => {
            if (h2Sessions.get(targetKey) === session) h2Sessions.delete(targetKey);
          });
          h2Sessions.set(targetKey, session);
        }
        const h2Headers = { ...upstreamHeaders };
        delete h2Headers['transfer-encoding'];
        const h2Authority = h2Headers.host || `${target.host}:${target.port}`;
        delete h2Headers.host;
        h2Headers[':method'] = req.method || 'GET';
        h2Headers[':path'] = upstreamPath;
        h2Headers[':authority'] = h2Authority;
        h2Headers[':scheme'] = isHttpsTarget ? 'https' : 'http';

        const h2Req = session.request(h2Headers);
        if (effectiveTimeoutMs > 0) {
          h2Req.setTimeout(effectiveTimeoutMs, () => {
            const err = new Error('Upstream timeout');
            err.code = 'SHIELD_UPSTREAM_TIMEOUT';
            h2Req.destroy(err);
          });
        }
        h2Req.on('response', (respHeaders) => {
          router.markHealthy(target);
          const statusCode = Number(respHeaders[':status']) || 502;
          const cleanH2Headers = filterHeaders(respHeaders);
          const merged = applyProxyCorsHeaders(req, { ...runtime.securityHeaders, ...cleanH2Headers }, pathname);
          leaderFlight?.resolve({ storable: false });
          if (!res.destroyed && !res.writableEnded) {
            res.writeHead(statusCode, merged);
            h2Req.pipe(res);
          } else {
            h2Req.resume();
          }
        });
        h2Req.on('error', (err) => {
          leaderFlight?.resolve({ storable: false, error: err });
          failUpstream(err);
        });
        if (isStreaming && hasBody) req.pipe(h2Req);
        else if (requestBodyBuf && requestBodyBuf.length > 0) h2Req.end(requestBodyBuf);
        else h2Req.end();
        return;
      }

      const proxyClient = isHttpsTarget ? https : http;
      const proxyReq = proxyClient.request(
        {
          hostname: target.host,
          port: target.port,
          path: upstreamPath,
          method: req.method,
          headers: upstreamHeaders,
          agent: isHttpsTarget ? upstreamHttpsAgent : upstreamAgent,
          ...(isHttpsTarget ? { rejectUnauthorized: target.rejectUnauthorized !== false } : {}),
        },
        (proxyRes) => {
          router.markHealthy(target);
          proxyRes.on('error', (err) => {
            leaderFlight?.resolve({ storable: false, error: err });
            failUpstream(err);
          });

          const cleanHeaders = filterHeaders(proxyRes.headers);
          const statusCode = proxyRes.statusCode || 502;
          const upstreamContentLength = Number(proxyRes.headers['content-length'] || 0);
          const storable =
            cacheEligible &&
            statusCode === 200 &&
            upstreamContentLength <= maxCacheBytes &&
            isStorableResponse(proxyRes.headers, { allowVaryOrigin: cacheVaryOrigin });

          // Upstream-set headers win over default security headers (never clobber intentional CSP/X-Frame-Options)
          const mergedSecurity = applyProxyCorsHeaders(req, { ...runtime.securityHeaders, ...cleanHeaders }, pathname);

          if (storable) {
            const chunks = [];
            let totalSize = 0;
            let overflowed = false;

            proxyRes.on('data', (chunk) => {
              if (overflowed) {
                if (!res.destroyed && !res.writableEnded) res.write(chunk);
                return;
              }
              totalSize += chunk.length;
              if (totalSize > maxCacheBytes) {
                overflowed = true;
                leaderFlight?.resolve({ storable: false });
                if (!res.destroyed && !res.writableEnded) {
                  const streamHeaders = { ...mergedSecurity, 'X-Shield-Cache': 'MISS' };
                  delete streamHeaders['content-length'];
                  res.writeHead(statusCode, streamHeaders);
                  for (const c of chunks) res.write(c);
                  res.write(chunk);
                }
                chunks.length = 0;
                return;
              }
              chunks.push(chunk);
            });

            proxyRes.on('end', () => {
              if (overflowed) {
                if (!res.destroyed && !res.writableEnded) res.end();
                return;
              }
              const body = Buffer.concat(chunks);
              const etag =
                cleanHeaders.etag || `W/"${crypto.createHash('sha256').update(body).digest('hex').slice(0, 16)}"`;
              const finalHeaders = {
                ...mergedSecurity,
                etag,
                'content-length': String(body.length),
              };
              const entry = { statusCode, headers: finalHeaders, body, etag };
              if (cache.generation === cacheGeneration) {
                cache.set(cacheKey, entry, cacheRule.ttlMs);
              }
              leaderFlight?.resolve({ storable: true, ...entry });
              if (!res.destroyed && !res.writableEnded) {
                serveCachedPayload(req, res, entry, 'MISS');
              }
            });
          } else {
            leaderFlight?.resolve({ storable: false });
            if (!res.destroyed && !res.writableEnded) {
              const extraHeaders = cacheRule ? { 'X-Shield-Cache': cacheEligible ? 'MISS' : 'BYPASS' } : {};
              const isSse = String(cleanHeaders['content-type'] || '').toLowerCase().includes('text/event-stream');
              if (isSse) extraHeaders['x-accel-buffering'] = 'no';
              res.writeHead(statusCode, { ...mergedSecurity, ...extraHeaders });
              proxyRes.pipe(res);
            } else {
              proxyRes.resume();
            }
          }
        }
      );

      if (effectiveTimeoutMs > 0) {
        proxyReq.setTimeout(effectiveTimeoutMs, () => {
          const err = new Error('Upstream timeout');
          err.code = 'SHIELD_UPSTREAM_TIMEOUT';
          proxyReq.destroy(err);
        });
      }

      proxyReq.on('error', (err) => {
        // 1) Stale keep-alive socket retry on same target for idempotent methods
        if (
          attempt === 0 &&
          isIdempotent &&
          proxyReq.reusedSocket &&
          !res.headersSent &&
          (err.code === 'ECONNRESET' || err.code === 'EPIPE')
        ) {
          triedTargets.delete(targetKey);
          return forward(1);
        }

        // 2) Multi-target passive failover when another backend target is available
        if (matchedUpstreamRoute.targets.length > 1) {
          router.markUnhealthy(target);
          if (
            isIdempotent &&
            !res.headersSent &&
            triedTargets.size < matchedUpstreamRoute.targets.length
          ) {
            return forward(attempt + 1);
          }
        }

        leaderFlight?.resolve({ storable: false, error: err });
        failUpstream(err);
      });

      res.once('close', () => {
        if (!res.writableFinished && (!leaderFlight || leaderFlight.waiters === 0)) {
          leaderFlight?.resolve({ storable: false });
          proxyReq.destroy();
        }
      });

      if (isStreaming && hasBody) {
        req.pipe(proxyReq);
      } else if (requestBodyBuf && requestBodyBuf.length > 0) {
        proxyReq.end(requestBodyBuf);
      } else {
        proxyReq.end();
      }
    };

    forward(0);
  };

  const safeRequestHandler = (req, res) => {
    requestHandler(req, res).catch((err) => {
      console.error('[web-shield] Request handler failed:', err);
      if (res.headersSent) return res.destroy();
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(errBody('Internal server error', 'INTERNAL_ERROR'));
    });
  };

  // Optional standalone HTTPS/TLS termination (HTTP/2 with HTTP/1.1 fallback by default)
  let server;
  let redirectServer = null;
  if (activeConfig.tls?.enabled) {
    // On a fresh install with ACME enabled there is no certificate yet. Start anyway (handshakes
    // fail until the first certificate is issued and loaded) so the port-80 challenge server can run.
    const haveCert =
      Boolean(activeConfig.tls.cert && activeConfig.tls.key) ||
      (fs.existsSync(activeConfig.tls.certPath || '') && fs.existsSync(activeConfig.tls.keyPath || ''));
    const credentials = haveCert
      ? {
          cert: activeConfig.tls.cert || fs.readFileSync(activeConfig.tls.certPath),
          key: activeConfig.tls.key || fs.readFileSync(activeConfig.tls.keyPath),
        }
      : activeConfig.tls.acme?.enabled
        ? {}
        : { cert: fs.readFileSync(activeConfig.tls.certPath), key: fs.readFileSync(activeConfig.tls.keyPath) };
    if (activeConfig.tls.http2 === false) {
      server = https.createServer(credentials, safeRequestHandler);
    } else {
      server = http2.createSecureServer({ ...credentials, allowHTTP1: true }, safeRequestHandler);
    }

    // Optional companion HTTP->HTTPS 308 redirect server (with optional Let's Encrypt HTTP-01 webroot)
    if (activeConfig.tls.redirectHttpPort !== undefined) {
      const acmeWebroot = activeConfig.tls.acmeWebroot ? path.resolve(activeConfig.tls.acmeWebroot) : null;
      redirectServer = http.createServer((rReq, rRes) => {
        const rawUrl = rReq.url || '/';
        if (acmeWebroot && rawUrl.startsWith('/.well-known/acme-challenge/')) {
          const token = rawUrl.slice('/.well-known/acme-challenge/'.length).split('?')[0];
          if (/^[A-Za-z0-9_-]{1,128}$/.test(token)) {
            const challengeFile = path.join(acmeWebroot, '.well-known', 'acme-challenge', token);
            if (fs.existsSync(challengeFile)) {
              rRes.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
              return fs.createReadStream(challengeFile).pipe(rRes);
            }
          }
        }
        const hostHeader = String(rReq.headers.host || 'localhost').replace(/:\d+$/, '');
        if (!/^(?:[a-z0-9-]+(?:\.[a-z0-9-]+)*|\[[0-9a-f:.]+\])$/i.test(hostHeader)) {
          rRes.writeHead(400, { 'Content-Type': 'text/plain' });
          return rRes.end('Bad Request');
        }
        const host = hostHeader;
        const httpsPort = activeConfig.tls.publicPort || activeConfig.listenPort || 443;
        const portSuffix = httpsPort === 443 ? '' : `:${httpsPort}`;
        rRes.writeHead(308, { Location: `https://${host}${portSuffix}${rawUrl}` });
        rRes.end();
      });
    }
  } else {
    server = http.createServer(safeRequestHandler);
  }

  // Optional TCP-level per-IP connection cap (L4 socket guard before HTTP parsing)
  const activeTcpByIp = new Map();
  server.on('connection', (socket) => {
    const cap = Number(activeConfig.tcp?.maxConnectionsPerIp || 0);
    if (cap <= 0) return;
    const remoteIp = normalizeIp(socket.remoteAddress || '');
    const cur = activeTcpByIp.get(remoteIp) || 0;
    if (cur >= cap) {
      socket.destroy();
      return;
    }
    activeTcpByIp.set(remoteIp, cur + 1);
    socket.once('close', () => {
      const next = (activeTcpByIp.get(remoteIp) || 1) - 1;
      if (next <= 0) activeTcpByIp.delete(remoteIp);
      else activeTcpByIp.set(remoteIp, next);
    });
  });

  // Optional built-in RFC 8555 ACME v2 auto-TLS certificate manager
  let acmeManager = null;
  if (activeConfig.tls?.enabled && activeConfig.tls?.acme?.enabled) {
    acmeManager = new AcmeManager({
      ...activeConfig.tls.acme,
      acmeWebroot: activeConfig.tls.acme.acmeWebroot || activeConfig.tls.acmeWebroot,
      certPath: activeConfig.tls.certPath,
      keyPath: activeConfig.tls.keyPath,
      onCertificateRenewed: ({ cert, key }) => {
        if (typeof server?.setSecureContext === 'function') {
          server.setSecureContext({ cert, key });
        }
      },
    });
    acmeManager.start();
  }

  server.on('upgrade', (req, socket, head) => wsProxy.handleUpgrade(req, socket, head));

  const timeouts = activeConfig.timeouts ?? {};
  server.keepAliveTimeout = Number(timeouts.keepAliveMs) || 65_000;
  server.headersTimeout = Number(timeouts.headersMs) || 66_000;
  server.requestTimeout = timeouts.requestMs === 0 ? 0 : Number(timeouts.requestMs) || 120_000;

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
    unsubscribeBus?.();
    clearInterval(syncTimer);
    clearInterval(retentionTimer);
    acmeManager?.stop();
    for (const sess of h2Sessions.values()) {
      try { sess.destroy(); } catch {}
    }
    h2Sessions.clear();
    router.close();
    rateLimiter.stop();
    adminGuard.stop();
    waf.stop();
    upstreamAgent.destroy();
    upstreamHttpsAgent.destroy();
    wsProxy.closeAll();
    if (redirectServer && redirectServer.listening) {
      await new Promise((resolve) => redirectServer.close(resolve));
    }
    await new Promise((resolve) => {
      server.close(resolve);
      server.closeIdleConnections?.();
    });
    if (ownsBus) await activeBus.close();
    if (ownsRateStore) await activeRateStore.close();
    await activeStorage.close();
  }

  return {
    server,
    redirectServer,
    acmeManager,
    alerts,
    router,
    cache,
    blocklist,
    rateLimiter,
    botChallenge,
    waf,
    adminGuard,
    crawlerVerifier,
    wsProxy,
    clusterBus: activeBus,
    metrics,
    reloadConfig,
    close,
  };
}

// Auto-start when executed directly (`node server.js`)
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  loadEnvFile();
  const configPath = process.env.SHIELD_CONFIG ? path.resolve(process.env.SHIELD_CONFIG) : path.join(__dirname, 'config.json');
  const config = applyEnvOverrides(JSON.parse(fs.readFileSync(configPath, 'utf8')), process.env);
  const instance = await createShieldServer({ config, env: process.env, configPath });

  const proto = config.tls?.enabled ? 'https' : 'http';
  const listenHost = config.listenHost || undefined;
  instance.server.listen(config.listenPort, listenHost, () => {
    console.log(
      `[web-shield] Listening on ${proto}://${listenHost || '0.0.0.0'}:${config.listenPort} -> http://${config.upstream?.host ?? 'multi'}:${config.upstream?.port ?? '*'}`
    );
    console.log(`[web-shield] Admin Dashboard: /_shield/ui | Metrics: /_shield/metrics`);
  });
  if (instance.redirectServer && config.tls?.redirectHttpPort !== undefined) {
    instance.redirectServer.listen(config.tls.redirectHttpPort, listenHost, () => {
      console.log(`[web-shield] HTTP->HTTPS redirector listening on port ${config.tls.redirectHttpPort}`);
    });
  }

  // Zero-downtime hot config reload on SIGHUP
  process.on('SIGHUP', () => {
    instance
      .reloadConfig()
      .then(() => console.log('[web-shield] Configuration reloaded via SIGHUP'))
      .catch((err) => console.error('[web-shield] Config reload failed:', err.message));
  });

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log('\n[web-shield] Shutting down gracefully...');
    const forceExit = setTimeout(() => {
      console.error('[web-shield] Forced exit after 10s shutdown timeout');
      process.exit(1);
    }, 10_000);
    if (forceExit.unref) forceExit.unref();
    try {
      await instance.close();
    } finally {
      clearTimeout(forceExit);
      process.exit(0);
    }
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
