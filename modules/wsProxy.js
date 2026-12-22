// modules/wsProxy.js
// WebSocket / Socket.IO (websocket transport) passthrough.
//
// The HTTP request pipeline cannot carry `Upgrade` requests, so they are handled here with the same
// gates as normal traffic BEFORE any byte reaches the upstream:
//   IP blocklist -> rate limiter -> WAF (path + query) -> origin allow-list -> PoW clearance
//   -> per-IP / global connection caps -> raw TCP tunnel to the upstream.
// Once the handshake is accepted the tunnel is opaque (bytes are piped both ways), so WebSocket
// message bodies are NOT inspected by the WAF. Authenticate/validate messages in your app.
//
// Socket.IO's long-polling transport is plain HTTP and already works through the normal pipeline.

import net from 'node:net';
import tls from 'node:tls';

const HALF_CLOSE_LINGER_MS = 250;
const MAX_HANDSHAKE_BYTES = 16_384;

const STATUS_TEXT = {
  400: 'Bad Request',
  403: 'Forbidden',
  429: 'Too Many Requests',
  501: 'Not Implemented',
  502: 'Bad Gateway',
  503: 'Service Unavailable',
  504: 'Gateway Timeout',
};

function writeAndClose(socket, status, message, extraHeaders = {}) {
  if (socket.destroyed) return;
  const body = JSON.stringify({ error: message });
  const headers = {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
    Connection: 'close',
    ...extraHeaders,
  };
  const head =
    `HTTP/1.1 ${status} ${STATUS_TEXT[status] || 'Error'}\r\n` +
    Object.entries(headers)
      .map(([k, v]) => `${k}: ${v}`)
      .join('\r\n') +
    '\r\n\r\n';
  try {
    socket.end(head + body);
  } catch {
    socket.destroy();
  }
  // Never leave a half-open socket around if the peer stops reading.
  const t = setTimeout(() => socket.destroy(), 2000);
  if (t.unref) t.unref();
  socket.once('close', () => clearTimeout(t));
}

export class WebSocketProxy {
  constructor({
    config,
    upstream,
    router = null,
    upstreamTimeoutMs = 30_000,
    getClientIp,
    blocklist,
    rateLimiter,
    waf,
    botChallenge,
    metrics,
    isPowExempt,
    powEnabled,
    onRateLimited,
    onWafHit,
  }) {
    this.upstream = upstream;
    this.router = router;
    this.upstreamTimeoutMs = upstreamTimeoutMs;
    this.getClientIp = getClientIp;
    this.blocklist = blocklist;
    this.rateLimiter = rateLimiter;
    this.waf = waf;
    this.botChallenge = botChallenge;
    this.metrics = metrics;
    this.isPowExempt = isPowExempt;
    this.powEnabled = powEnabled;
    this.onRateLimited = onRateLimited;
    this.onWafHit = onWafHit;

    this.tunnels = new Set(); // { client, upstream }
    this.perIp = new Map(); // ip -> active tunnel count
    this.configure(config);
  }

  configure(config) {
    const ws = config ?? {};
    this.enabled = ws.enabled !== false;
    this.maxPerIp = Math.max(1, Number(ws.maxPerIp) || 20);
    this.maxTotal = Math.max(1, Number(ws.maxTotal) || 5000);
    this.idleTimeoutMs = Math.max(0, Number(ws.idleTimeoutMs) || 0);
    this.allowedOrigins = (Array.isArray(ws.allowedOrigins) ? ws.allowedOrigins : [])
      .map((o) => String(o).trim().toLowerCase().replace(/\/$/, ''))
      .filter(Boolean);
  }

  get active() {
    return this.tunnels.size;
  }

  _reject(socket, status, message, extra) {
    this.metrics.wsRejected = (this.metrics.wsRejected ?? 0) + 1;
    writeAndClose(socket, status, message, extra);
  }

  handleUpgrade(req, socket, head) {
    socket.on('error', () => {}); // a reset during the handshake must never crash the process
    const ip = this.getClientIp(req);

    if (!this.enabled) return this._reject(socket, 501, 'WebSocket proxying is disabled');

    const upgradeHeader = String(req.headers.upgrade ?? '').toLowerCase();
    if (req.method !== 'GET' || upgradeHeader !== 'websocket') {
      return this._reject(socket, 400, 'Only WebSocket upgrades are supported');
    }

    const rawUrl = req.url || '/';
    const qIdx = rawUrl.indexOf('?');
    const rawPath = qIdx === -1 ? rawUrl : rawUrl.slice(0, qIdx);
    const rawQuery = qIdx === -1 ? '' : rawUrl.slice(qIdx + 1);
    let url;
    try {
      url = new URL(rawUrl, `http://${req.headers.host || 'localhost'}`);
    } catch {
      return this._reject(socket, 400, 'Malformed request URL');
    }
    const pathname = url.pathname;

    // Operator endpoints are never tunnelled.
    if (pathname.startsWith('/_shield/')) return this._reject(socket, 403, 'Forbidden');

    this.metrics.totalRequests += 1;

    if (this.blocklist.isBlocked(ip)) {
      this.metrics.ipBlocked += 1;
      return this._reject(socket, 403, 'Access temporarily blocked');
    }

    const rl = this.rateLimiter.check(ip, pathname);
    if (!rl.allowed) {
      this.onRateLimited(ip, pathname, rl);
      return this._reject(socket, 429, 'Too many requests', {
        'Retry-After': String(Math.ceil(rl.resetMs / 1000)),
      });
    }

    const extraPaths = rawPath !== pathname ? [pathname] : [];
    const wafResult = this.waf.inspect(ip, rawPath, rawQuery, '', extraPaths);
    if (wafResult.blocked) {
      this.onWafHit(ip, pathname, wafResult);
      return this._reject(socket, 403, 'Request blocked by security policy');
    }

    if (this.allowedOrigins.length > 0) {
      const origin = req.headers.origin;
      // Browsers always send Origin on WebSocket handshakes; non-browser clients may omit it.
      if (origin !== undefined) {
        const norm = String(origin).trim().toLowerCase().replace(/\/$/, '');
        if (!this.allowedOrigins.includes(norm)) {
          this.blocklist.logEvent(ip, pathname, 'ws_origin_blocked', `Origin: ${String(origin).slice(0, 100)}`);
          return this._reject(socket, 403, 'Origin not allowed');
        }
      }
    }

    if (this.powEnabled && !this.isPowExempt(req, pathname) && !this.botChallenge.hasValidClearance(req, ip)) {
      this.metrics.botChallenged += 1;
      this.blocklist.logEvent(ip, pathname, 'bot_blocked', 'WebSocket without clearance cookie');
      return this._reject(socket, 403, 'Bot verification required');
    }

    if (this.tunnels.size >= this.maxTotal) {
      return this._reject(socket, 503, 'WebSocket capacity reached', { 'Retry-After': '30' });
    }
    if ((this.perIp.get(ip) ?? 0) >= this.maxPerIp) {
      return this._reject(socket, 429, 'Too many concurrent WebSocket connections', { 'Retry-After': '30' });
    }

    const resolved = this.router
      ? this.router.resolve(req.headers.host, pathname, url.search)
      : { target: this.upstream, upstreamPath: `${pathname}${url.search}`, route: null };

    this._tunnel(req, socket, head, ip, resolved.upstreamPath, resolved.target, resolved.route);
  }

  _tunnel(req, client, head, ip, upstreamPath, target, route) {
    const secure = target.protocol === 'https';
    const upstream = secure
      ? tls.connect({
          host: target.host,
          port: target.port,
          ...(net.isIP(target.host) ? {} : { servername: target.host }),
          rejectUnauthorized: target.rejectUnauthorized !== false,
        })
      : net.connect({ host: target.host, port: target.port });
    const tunnel = { client, upstream };
    this.tunnels.add(tunnel);
    this.perIp.set(ip, (this.perIp.get(ip) ?? 0) + 1);
    this.metrics.wsProxied = (this.metrics.wsProxied ?? 0) + 1;

    let upstreamResponded = false;
    let finished = false;
    const finish = (failStatus = null, failMessage = null) => {
      if (finished) return;
      finished = true;
      this.tunnels.delete(tunnel);
      const left = (this.perIp.get(ip) ?? 1) - 1;
      if (left <= 0) this.perIp.delete(ip);
      else this.perIp.set(ip, left);
      upstream.destroy();
      if (!upstreamResponded && failStatus && !client.destroyed) {
        this.metrics.wsRejected = (this.metrics.wsRejected ?? 0) + 1;
        writeAndClose(client, failStatus, failMessage);
      } else {
        client.destroy();
      }
    };

    client.setNoDelay(true);
    client.setKeepAlive(true, 30_000);
    client.setTimeout(0);
    upstream.setNoDelay(true);
    upstream.setKeepAlive(true, 30_000);
    upstream.setTimeout(this.upstreamTimeoutMs);

    upstream.on('timeout', () => {
      if (!upstreamResponded) finish(504, 'Upstream service timed out');
      else if (this.idleTimeoutMs > 0) finish();
    });
    upstream.on('error', () => {
      this.router?.markUnhealthy(target);
      finish(502, 'Upstream service unavailable');
    });
    upstream.on('close', () => finish());
    client.on('error', () => finish());
    client.on('close', () => finish());
    client.on('timeout', () => finish());

    // Half-close: when one side sends FIN, pipe() forwards it. Peers that never close back would
    // otherwise keep the tunnel (and its per-IP slot) alive forever, so give buffered data a short
    // grace period to drain and then tear the tunnel down.
    const lingerThenFinish = () => {
      const t = setTimeout(() => finish(), HALF_CLOSE_LINGER_MS);
      if (t.unref) t.unref();
    };
    client.on('end', lingerThenFinish);
    upstream.on('end', lingerThenFinish);

    upstream.once(secure ? 'secureConnect' : 'connect', () => {
      this.router?.markHealthy(target);
      // Rebuild the handshake: keep every header (Upgrade/Connection/Sec-WebSocket-* must survive)
      // but replace any client-supplied X-Forwarded-For with the address Web-Shield resolved.
      const lines = [`GET ${upstreamPath} HTTP/1.1`];
      const raw = req.rawHeaders;
      for (let i = 0; i < raw.length; i += 2) {
        const lower = raw[i].toLowerCase();
        if (lower === 'x-forwarded-for') continue;
        if (lower === 'host' && route?.rewriteHost) {
          lines.push(`Host: ${route.rewriteHost}`);
          continue;
        }
        lines.push(`${raw[i]}: ${raw[i + 1]}`);
      }
      lines.push(`X-Forwarded-For: ${ip}`);
      upstream.write(`${lines.join('\r\n')}\r\n\r\n`);

      // Nothing more from the client reaches the upstream until it has actually switched protocols.
      // A backend that ignores `Upgrade` answers like plain HTTP, and piping then would let every
      // later request on this socket skip the WAF and rate limiter.
      let buffered = Buffer.alloc(0);
      const onHandshake = (chunk) => {
        buffered = Buffer.concat([buffered, chunk]);
        const end = buffered.indexOf('\r\n\r\n');
        if (end === -1) {
          if (buffered.length > MAX_HANDSHAKE_BYTES) finish(502, 'Upstream service unavailable');
          return;
        }
        upstream.removeListener('data', onHandshake);
        const status = Number(/^HTTP\/1\.[01] (\d{3})/.exec(buffered.toString('latin1', 0, 32))?.[1]);
        if (status !== 101) {
          finish(status >= 400 && status < 600 ? status : 502, 'Upstream refused the WebSocket upgrade');
          return;
        }
        upstreamResponded = true;
        upstream.setTimeout(this.idleTimeoutMs);
        client.setTimeout(this.idleTimeoutMs);
        if (!client.destroyed) client.write(buffered);
        if (head && head.length > 0) upstream.write(head);
        upstream.pipe(client);
        client.pipe(upstream);
      };
      upstream.on('data', onHandshake);
    });
  }

  closeAll() {
    for (const { client, upstream } of [...this.tunnels]) {
      client.destroy();
      upstream.destroy();
    }
    this.tunnels.clear();
    this.perIp.clear();
  }
}
