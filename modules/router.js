// modules/router.js
// Multi-upstream host/path router with weighted round-robin load balancing,
// HTTPS upstream support, passive circuit-breaker failover, and active background health checks.
// 100% backward-compatible with a single legacy `config.upstream = { host, port }`.

import http from 'node:http';
import https from 'node:https';
import { routeMatches } from './routeMatch.js';

function normalizeHost(rawHost) {
  return String(rawHost || '')
    .trim()
    .toLowerCase()
    .replace(/:\d+$/, '');
}

function hostMatches(reqHost, pattern) {
  if (!pattern) return true;
  const h = normalizeHost(reqHost);
  const p = normalizeHost(pattern);
  if (!h) return false;
  if (p.startsWith('*.')) {
    const suffix = p.slice(1); // ".example.com"
    return h.endsWith(suffix) && h.length > suffix.length;
  }
  return h === p;
}

export class UpstreamRouter {
  constructor({ upstream, upstreams = [], defaultTimeoutMs = 30_000, failCooldownMs = 15_000, onHealthChange = null } = {}) {
    this.defaultTimeoutMs = Math.max(1000, Number(defaultTimeoutMs) || 30_000);
    this.failCooldownMs = Math.max(1000, Number(failCooldownMs) || 15_000);
    this.onHealthChange = typeof onHealthChange === 'function' ? onHealthChange : null;
    this.unhealthyUntil = new Map(); // "protocol://host:port" -> timestamp
    this.activeDown = new Set(); // targets marked down by active background health checks
    this.healthTimers = [];
    this.routes = [];
    this.defaultRoute = null;
    this.configure({ upstream, upstreams, defaultTimeoutMs: this.defaultTimeoutMs });
  }

  configure({ upstream, upstreams = [], defaultTimeoutMs } = {}) {
    this.stopHealthChecks();
    this.activeDown.clear();

    if (defaultTimeoutMs !== undefined) {
      this.defaultTimeoutMs = Math.max(1000, Number(defaultTimeoutMs) || 30_000);
    }

    const normalizeTarget = (t, parentProtocol = 'http', parentRejectUnauth = true, parentHttp2 = false) => ({
      host: String(t.host),
      port: Number(t.port),
      protocol: t.protocol === 'https' || parentProtocol === 'https' ? 'https' : 'http',
      http2: t.http2 !== undefined ? Boolean(t.http2) : Boolean(parentHttp2),
      rejectUnauthorized:
        t.rejectUnauthorized !== undefined
          ? Boolean(t.rejectUnauthorized)
          : parentRejectUnauth !== undefined
            ? Boolean(parentRejectUnauth)
            : true,
      weight: Math.min(100, Math.max(1, Math.round(Number(t.weight) || 1))),
    });

    const buildTargets = (entry) => {
      const parentProtocol = entry?.protocol === 'https' ? 'https' : 'http';
      const parentReject = entry?.rejectUnauthorized;
      const parentHttp2 = Boolean(entry?.http2);
      if (Array.isArray(entry?.targets) && entry.targets.length > 0) {
        return entry.targets
          .filter((t) => t && t.host && t.port)
          .map((t) => normalizeTarget(t, parentProtocol, parentReject, parentHttp2));
      }
      if (entry?.host && entry?.port) {
        return [normalizeTarget(entry, parentProtocol, parentReject, parentHttp2)];
      }
      return [];
    };

    const normalizeHealthCheck = (hc) => {
      if (!hc || typeof hc !== 'object' || hc.enabled === false) return null;
      return {
        path: typeof hc.path === 'string' && hc.path.startsWith('/') ? hc.path : '/health',
        intervalMs: Math.max(100, Number(hc.intervalMs) || 10_000),
        timeoutMs: Math.max(100, Number(hc.timeoutMs) || 2_000),
        expectedStatus: Number(hc.expectedStatus) || 200,
      };
    };

    this.routes = (Array.isArray(upstreams) ? upstreams : [])
      .map((r, idx) => {
        const targets = buildTargets(r);
        if (targets.length === 0) return null;
        return {
          name: String(r.name || `upstream-${idx}`),
          hostPattern: r.host ? String(r.host) : null,
          pathPrefix: r.pathPrefix ? String(r.pathPrefix) : null,
          stripPrefix: Boolean(r.stripPrefix),
          rewriteHost: r.rewriteHost ? String(r.rewriteHost) : null,
          stream: Boolean(r.stream),
          timeoutMs:
            r.timeoutMs === 0
              ? 0
              : r.timeoutMs !== undefined
                ? Math.max(1000, Number(r.timeoutMs) || this.defaultTimeoutMs)
                : this.defaultTimeoutMs,
          targets,
          healthCheck: normalizeHealthCheck(r.healthCheck),
          cursor: 0,
        };
      })
      .filter(Boolean);

    const fallbackTargets = buildTargets(upstream);
    this.defaultRoute = {
      name: 'default',
      hostPattern: null,
      pathPrefix: null,
      stripPrefix: false,
      rewriteHost: upstream?.rewriteHost ? String(upstream.rewriteHost) : null,
      stream: false,
      timeoutMs: this.defaultTimeoutMs,
      targets: fallbackTargets.length
        ? fallbackTargets
        : [{ host: '127.0.0.1', port: 3000, protocol: 'http', rejectUnauthorized: true, weight: 1 }],
      healthCheck: normalizeHealthCheck(upstream?.healthCheck),
      cursor: 0,
    };

    this._startHealthChecks();
  }

  _setActiveHealth(routeName, target, healthy) {
    const key = this._targetKey(target);
    const wasDown = this.activeDown.has(key);
    if (healthy) {
      this.activeDown.delete(key);
      this.unhealthyUntil.delete(key);
      if (wasDown && this.onHealthChange) {
        this.onHealthChange({ route: routeName, target, healthy: true });
      }
    } else {
      this.activeDown.add(key);
      if (!wasDown && this.onHealthChange) {
        this.onHealthChange({ route: routeName, target, healthy: false });
      }
    }
  }

  _probeTarget(routeName, target, hc) {
    const client = target.protocol === 'https' ? https : http;
    const req = client.request(
      {
        host: target.host,
        port: target.port,
        path: hc.path,
        method: 'GET',
        timeout: hc.timeoutMs,
        ...(target.protocol === 'https' ? { rejectUnauthorized: target.rejectUnauthorized } : {}),
      },
      (res) => {
        res.resume();
        this._setActiveHealth(routeName, target, res.statusCode === hc.expectedStatus);
      }
    );
    req.on('timeout', () => {
      req.destroy();
      this._setActiveHealth(routeName, target, false);
    });
    req.on('error', () => {
      this._setActiveHealth(routeName, target, false);
    });
    req.end();
  }

  _startHealthChecks() {
    const allRoutes = [...this.routes, this.defaultRoute].filter(Boolean);
    for (const route of allRoutes) {
      if (!route.healthCheck) continue;
      const hc = route.healthCheck;
      const runProbe = () => {
        for (const t of route.targets) {
          this._probeTarget(route.name, t, hc);
        }
      };
      // Run an immediate initial check and schedule periodic probes
      runProbe();
      const timer = setInterval(runProbe, hc.intervalMs);
      if (timer.unref) timer.unref();
      this.healthTimers.push(timer);
    }
  }

  stopHealthChecks() {
    for (const timer of this.healthTimers) {
      clearInterval(timer);
    }
    this.healthTimers = [];
  }

  close() {
    this.stopHealthChecks();
  }

  matchRoute(reqHost, pathname) {
    for (const route of this.routes) {
      if (route.hostPattern && !hostMatches(reqHost, route.hostPattern)) continue;
      if (route.pathPrefix && !routeMatches(pathname, route.pathPrefix)) continue;
      return route;
    }
    return this.defaultRoute;
  }

  _targetKey(t) {
    return `${t.protocol || 'http'}://${t.host}:${t.port}`;
  }

  markUnhealthy(target, now = Date.now()) {
    if (!target) return;
    this.unhealthyUntil.set(this._targetKey(target), now + this.failCooldownMs);
  }

  markHealthy(target) {
    if (!target) return;
    const key = this._targetKey(target);
    this.unhealthyUntil.delete(key);
    this.activeDown.delete(key);
  }

  isHealthy(target, now = Date.now()) {
    const key = this._targetKey(target);
    if (this.activeDown.has(key)) return false;
    const until = this.unhealthyUntil.get(key);
    if (!until) return true;
    if (now >= until) {
      this.unhealthyUntil.delete(key);
      return true;
    }
    return false;
  }

  selectTarget(route, excludeKeys = null, now = Date.now()) {
    const targets = route.targets;
    if (targets.length === 1) return targets[0];

    const available = targets.filter((t) => {
      const k = this._targetKey(t);
      if (excludeKeys && excludeKeys.has(k)) return false;
      return this.isHealthy(t, now);
    });

    const pool =
      available.length > 0
        ? available
        : targets.filter((t) => !excludeKeys || !excludeKeys.has(this._targetKey(t)));

    if (pool.length === 0) return targets[0];

    // Weighted round-robin expansion
    const hasWeights = pool.some((t) => (t.weight || 1) > 1);
    if (!hasWeights) {
      const picked = pool[route.cursor % pool.length];
      route.cursor = (route.cursor + 1) % 1_000_000_000;
      return picked;
    }

    const totalWeight = pool.reduce((sum, t) => sum + (t.weight || 1), 0);
    let slot = route.cursor % totalWeight;
    route.cursor = (route.cursor + 1) % 1_000_000_000;
    for (const t of pool) {
      slot -= t.weight || 1;
      if (slot < 0) return t;
    }
    return pool[0];
  }

  rewritePath(route, pathname, search = '') {
    if (!route.stripPrefix || !route.pathPrefix) return `${pathname}${search}`;
    const prefix = route.pathPrefix.endsWith('/') ? route.pathPrefix.slice(0, -1) : route.pathPrefix;
    let next = pathname.slice(prefix.length);
    if (!next) next = '/';
    else if (!next.startsWith('/')) next = `/${next}`;
    return `${next}${search}`;
  }

  status(now = Date.now()) {
    const allRoutes = [...this.routes, this.defaultRoute].filter(Boolean);
    return allRoutes.map((r) => ({
      name: r.name,
      host: r.hostPattern,
      pathPrefix: r.pathPrefix,
      targets: r.targets.map((t) => ({
        host: t.host,
        port: t.port,
        protocol: t.protocol,
        http2: Boolean(t.http2),
        weight: t.weight || 1,
        healthy: this.isHealthy(t, now),
      })),
    }));
  }

  resolve(reqHost, pathname, search = '') {
    const route = this.matchRoute(reqHost, pathname);
    const target = this.selectTarget(route);
    const upstreamPath = this.rewritePath(route, pathname, search);
    return { route, target, upstreamPath };
  }
}
