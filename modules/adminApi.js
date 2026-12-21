// modules/adminApi.js
// Authenticated Admin API endpoints under /_shield/api/*
// Supports scoped operator keys (role: 'admin' | 'readonly') and audit-actor logging.

import crypto from 'node:crypto';

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const hashA = crypto.createHash('sha256').update(a).digest();
  const hashB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export function authenticateOperator(req, { adminKey = '', operatorKeys = [] } = {}) {
  const provided = String(req.headers['x-shield-admin'] ?? '');
  if (!provided) return { authorized: false, role: null, actor: null };

  if (adminKey && timingSafeEqualStr(provided, adminKey)) {
    return { authorized: true, role: 'admin', actor: 'primary-admin' };
  }

  for (const entry of operatorKeys || []) {
    if (entry?.key && timingSafeEqualStr(provided, String(entry.key))) {
      return {
        authorized: true,
        role: entry.role === 'readonly' ? 'readonly' : 'admin',
        actor: String(entry.name || (entry.role === 'readonly' ? 'readonly-operator' : 'admin-operator')),
      };
    }
  }

  return { authorized: false, role: null, actor: null };
}

export async function handleAdminApi({
  req,
  res,
  url,
  adminKey,
  operatorKeys = [],
  readJsonBody,
  cache,
  blocklist,
  metrics,
  config,
  storageMode,
  wsActive,
  clusterBus = null,
  rateLimitMode = 'local',
  router = null,
  onReloadConfig = null,
}) {
  const auth = authenticateOperator(req, { adminKey, operatorKeys });
  if (!auth.authorized) {
    return sendJson(res, 401, { error: 'Unauthorized: invalid X-Shield-Admin key' });
  }

  const isMutation = req.method !== 'GET' && req.method !== 'HEAD';
  if (isMutation && auth.role === 'readonly') {
    return sendJson(res, 403, { error: 'Forbidden: readonly operator key cannot perform mutating actions' });
  }

  const pathname = url.pathname;
  const actorTag = `[actor: ${auth.actor}]`;

  // GET /_shield/api/stats
  if (req.method === 'GET' && pathname === '/_shield/api/stats') {
    const blocked = blocklist.list();
    return sendJson(res, 200, {
      uptimeSec: Math.floor((Date.now() - metrics.startedAt) / 1000),
      storageMode,
      clusterMode: clusterBus?.mode ?? 'none',
      rateLimitMode,
      operator: { actor: auth.actor, role: auth.role },
      requests: {
        total: metrics.totalRequests,
        proxied: metrics.proxiedRequests,
        rateLimited: metrics.rateLimited,
        wafBlocked: metrics.wafBlocked,
        wafAudited: metrics.wafAudited ?? 0,
        botChallenged: metrics.botChallenged,
        botPassed: metrics.botPassed,
        formSpamBlocked: metrics.formSpamBlocked ?? 0,
        ipBlocked: metrics.ipBlocked,
        upstreamErrors: metrics.upstreamErrors ?? 0,
        upstreamTimeouts: metrics.upstreamTimeouts ?? 0,
        adminLockouts: metrics.adminLockouts ?? 0,
        accountRateLimited: metrics.accountRateLimited ?? 0,
        crawlersVerified: metrics.crawlersVerified ?? 0,
        webhooksExempted: metrics.webhooksExempted ?? 0,
        wsProxied: metrics.wsProxied ?? 0,
        wsRejected: metrics.wsRejected ?? 0,
        turnstilePassed: metrics.turnstilePassed ?? 0,
        turnstileBlocked: metrics.turnstileBlocked ?? 0,
        cacheCoalesced: metrics.cacheCoalesced ?? 0,
      },
      websocketsActive: wsActive ?? 0,
      activeBans: blocked.length,
      cache: cache.stats(),
    });
  }

  // GET /_shield/api/blocked
  if (req.method === 'GET' && pathname === '/_shield/api/blocked') {
    return sendJson(res, 200, { items: blocklist.list() });
  }

  // POST /_shield/api/blocked -> manual ban
  if (req.method === 'POST' && pathname === '/_shield/api/blocked') {
    const body = await readJsonBody(req, 4096).catch(() => null);
    if (!body || !body.ip || typeof body.ip !== 'string') {
      return sendJson(res, 400, { error: 'Missing required field: ip' });
    }
    const ip = body.ip.trim();
    if (ip.length > 45) return sendJson(res, 400, { error: 'Invalid IP' });
    const reason = body.reason ? String(body.reason).trim() : 'manual_ban';
    const durationMs = body.durationMinutes
      ? Math.max(1, Number(body.durationMinutes)) * 60_000
      : null;

    const ban = blocklist.block(ip, reason, durationMs);
    blocklist.logEvent(ip, '/_shield/api/blocked', 'manual_ban', `${reason} ${actorTag}`);
    clusterBus?.publish({ type: 'ip_ban', ip, reason: ban.reason, strikes: ban.strikes, expiresAt: ban.expiresAt, durationMs });
    return sendJson(res, 201, { ban, actor: auth.actor });
  }

  // DELETE /_shield/api/blocked/:ip -> manual unban
  if (req.method === 'DELETE' && pathname.startsWith('/_shield/api/blocked/')) {
    let ip;
    try {
      ip = decodeURIComponent(pathname.slice('/_shield/api/blocked/'.length)).trim();
    } catch {
      return sendJson(res, 400, { error: 'Invalid IP' });
    }
    if (!ip) return sendJson(res, 400, { error: 'Missing IP' });
    const removed = await blocklist.unblock(ip);
    if (removed) {
      blocklist.logEvent(ip, '/_shield/api/blocked', 'manual_unban', `Removed via Admin API ${actorTag}`);
      clusterBus?.publish({ type: 'ip_unban', ip });
    }
    return sendJson(res, 200, { removed, ip, actor: auth.actor });
  }

  // GET /_shield/api/cache
  if (req.method === 'GET' && pathname === '/_shield/api/cache') {
    return sendJson(res, 200, {
      stats: cache.stats(),
      entries: cache.entries(),
    });
  }

  // POST /_shield/api/cache/purge
  if (req.method === 'POST' && pathname === '/_shield/api/cache/purge') {
    const body = await readJsonBody(req, 4096).catch(() => ({}));
    if (body?.all) {
      const removed = cache.clear();
      blocklist.logEvent('admin', '/_shield/api/cache/purge', 'cache_purge', `scope=all ${actorTag}`);
      clusterBus?.publish({ type: 'cache_clear' });
      return sendJson(res, 200, { purged: true, removed, scope: 'all', actor: auth.actor });
    }
    if (body?.prefix && typeof body.prefix === 'string') {
      const removed = cache.invalidatePrefix(body.prefix);
      blocklist.logEvent('admin', '/_shield/api/cache/purge', 'cache_purge', `prefix=${body.prefix} ${actorTag}`);
      clusterBus?.publish({ type: 'cache_purge', prefix: body.prefix });
      return sendJson(res, 200, { purged: true, removed, prefix: body.prefix, actor: auth.actor });
    }
    return sendJson(res, 400, { error: 'Provide { "prefix": "/api/..." } or { "all": true }' });
  }

  // POST /_shield/api/reload -> hot config reload
  if (req.method === 'POST' && pathname === '/_shield/api/reload') {
    if (typeof onReloadConfig !== 'function') {
      return sendJson(res, 501, { error: 'Hot reload is not configured for this instance' });
    }
    try {
      const body = await readJsonBody(req, 65_536).catch(() => null);
      const next = body && Object.keys(body).length > 0 ? body : null;
      await onReloadConfig(next);
      blocklist.logEvent('admin', '/_shield/api/reload', 'config_reload', `Reloaded live config ${actorTag}`);
      return sendJson(res, 200, { reloaded: true, actor: auth.actor });
    } catch (err) {
      return sendJson(res, 400, { error: `Reload failed: ${err.message}` });
    }
  }

  // GET /_shield/api/upstreams
  if (req.method === 'GET' && pathname === '/_shield/api/upstreams') {
    return sendJson(res, 200, { items: router?.status?.() ?? [] });
  }

  // GET /_shield/api/events
  if (req.method === 'GET' && pathname === '/_shield/api/events') {
    const limit = Math.min(200, Math.max(1, Number(url.searchParams.get('limit') || 50)));
    const items = await blocklist.recentEvents(limit);
    return sendJson(res, 200, { items });
  }

  // GET /_shield/api/config (sanitized: never expose secrets or operator keys)
  if (req.method === 'GET' && pathname === '/_shield/api/config') {
    const safeAdmin = config.admin ? { ...config.admin } : undefined;
    if (safeAdmin?.keys) {
      safeAdmin.keys = safeAdmin.keys.map((k) => ({ name: k.name, role: k.role }));
    }
    return sendJson(res, 200, {
      config: { ...config, ...(safeAdmin ? { admin: safeAdmin } : {}) },
    });
  }

  return sendJson(res, 404, { error: 'Unknown admin API endpoint' });
}
