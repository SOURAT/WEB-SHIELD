// modules/adminApi.js
// Authenticated Admin API endpoints under /_shield/api/*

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

function isAdminAuthorized(req, expectedKey) {
  if (!expectedKey) return false;
  const provided = String(req.headers['x-shield-admin'] ?? '');
  return timingSafeEqualStr(provided, expectedKey);
}

export async function handleAdminApi({
  req,
  res,
  url,
  adminKey,
  readJsonBody,
  cache,
  blocklist,
  metrics,
  config,
  storageMode,
  wsActive,
}) {
  if (!isAdminAuthorized(req, adminKey)) {
    return sendJson(res, 401, { error: 'Unauthorized: invalid X-Shield-Admin key' });
  }

  const pathname = url.pathname;

  // GET /_shield/api/stats
  if (req.method === 'GET' && pathname === '/_shield/api/stats') {
    const blocked = blocklist.list();
    return sendJson(res, 200, {
      uptimeSec: Math.floor((Date.now() - metrics.startedAt) / 1000),
      storageMode,
      requests: {
        total: metrics.totalRequests,
        proxied: metrics.proxiedRequests,
        rateLimited: metrics.rateLimited,
        wafBlocked: metrics.wafBlocked,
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
    blocklist.logEvent(ip, '/_shield/api/blocked', 'manual_ban', reason);
    return sendJson(res, 201, { ban });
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
      blocklist.logEvent(ip, '/_shield/api/blocked', 'manual_unban', 'Removed via Admin API');
    }
    return sendJson(res, 200, { removed, ip });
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
      return sendJson(res, 200, { purged: true, removed, scope: 'all' });
    }
    if (body?.prefix && typeof body.prefix === 'string') {
      const removed = cache.invalidatePrefix(body.prefix);
      return sendJson(res, 200, { purged: true, removed, prefix: body.prefix });
    }
    return sendJson(res, 400, { error: 'Provide { "prefix": "/api/..." } or { "all": true }' });
  }

  // GET /_shield/api/events
  if (req.method === 'GET' && pathname === '/_shield/api/events') {
    const limit = Number(url.searchParams.get('limit') || 100);
    const events = await blocklist.getEvents(limit);
    return sendJson(res, 200, { events });
  }

  // GET /_shield/api/config
  if (req.method === 'GET' && pathname === '/_shield/api/config') {
    return sendJson(res, 200, { config });
  }

  return sendJson(res, 404, { error: 'Unknown admin API endpoint' });
}
