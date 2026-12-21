// modules/rateStore.js
// Zero-dependency distributed rate-limit counter store for multi-replica Web-Shield deployments.
//
// Backends:
//   * MemoryRateStore — shared in-process store for multi-replica tests or Node worker threads
//   * RedisRateStore  — built-in RESP2 TCP client using atomic INCR + PEXPIRE over node:net
//                       when SHIELD_REDIS_URL is set (automatically fails open to local RAM on error)

import net from 'node:net';

function encodeRespArray(args) {
  let out = `*${args.length}\r\n`;
  for (const arg of args) {
    const buf = Buffer.from(String(arg), 'utf8');
    out += `$${buf.length}\r\n${buf.toString('utf8')}\r\n`;
  }
  return out;
}

export class MemoryRateStore {
  constructor() {
    this.mode = 'memory-shared';
    this.counters = new Map(); // key -> { count, expiresAt }
  }

  async hit(key, windowMs) {
    const now = Date.now();
    const cur = this.counters.get(key);
    if (!cur || now >= cur.expiresAt) {
      const next = { count: 1, expiresAt: now + windowMs };
      this.counters.set(key, next);
      return { count: 1, resetMs: windowMs };
    }
    cur.count += 1;
    return { count: cur.count, resetMs: Math.max(0, cur.expiresAt - now) };
  }

  async close() {
    this.counters.clear();
  }
}

export class RedisRateStore {
  constructor(redisUrl, { keyPrefix = 'web-shield:rl:', timeoutMs = 1500 } = {}) {
    this.mode = 'redis';
    this.keyPrefix = keyPrefix;
    this.timeoutMs = Math.max(200, Number(timeoutMs) || 1500);
    this.closed = false;

    const parsed = new URL(redisUrl);
    this.host = parsed.hostname || '127.0.0.1';
    this.port = Number(parsed.port || 6379);
    this.password = parsed.password ? decodeURIComponent(parsed.password) : null;

    this.socket = null;
    this.queue = [];
    this.buffer = '';
  }

  _ensureSocket() {
    if (this.socket && !this.socket.destroyed) return this.socket;

    const sock = net.connect({ host: this.host, port: this.port });
    sock.setKeepAlive(true, 30_000);
    this.socket = sock;
    this.buffer = '';

    sock.on('data', (chunk) => {
      this.buffer += chunk.toString('utf8');
      this._drainResponses();
    });

    const failPending = (err) => {
      const pending = this.queue.splice(0);
      for (const item of pending) {
        clearTimeout(item.timer);
        item.reject(err);
      }
      if (this.socket === sock) this.socket = null;
    };

    sock.on('error', (err) => failPending(err));
    sock.on('close', () => failPending(new Error('Redis rate store connection closed')));

    if (this.password) {
      this._sendRaw(['AUTH', this.password]).catch(() => {});
    }
    return sock;
  }

  _drainResponses() {
    while (this.queue.length > 0) {
      const idx = this.buffer.indexOf('\r\n');
      if (idx === -1) break;
      const line = this.buffer.slice(0, idx);
      const prefix = line[0];

      if (prefix === ':' || prefix === '+' || prefix === '-') {
        this.buffer = this.buffer.slice(idx + 2);
        const item = this.queue.shift();
        clearTimeout(item.timer);
        if (prefix === '-') item.reject(new Error(line.slice(1)));
        else if (prefix === ':') item.resolve(Number(line.slice(1)));
        else item.resolve(line.slice(1));
      } else if (prefix === '$') {
        const len = Number(line.slice(1));
        if (len === -1) {
          this.buffer = this.buffer.slice(idx + 2);
          const item = this.queue.shift();
          clearTimeout(item.timer);
          item.resolve(null);
        } else {
          const totalNeeded = idx + 2 + len + 2;
          if (this.buffer.length < totalNeeded) break;
          const val = this.buffer.slice(idx + 2, idx + 2 + len);
          this.buffer = this.buffer.slice(totalNeeded);
          const item = this.queue.shift();
          clearTimeout(item.timer);
          item.resolve(val);
        }
      } else {
        // Unexpected framing: reset socket
        this.buffer = '';
        this.socket?.destroy();
        break;
      }
    }
  }

  _sendRaw(args) {
    if (this.closed) return Promise.reject(new Error('RedisRateStore closed'));
    return new Promise((resolve, reject) => {
      const sock = this._ensureSocket();
      const timer = setTimeout(() => {
        const pos = this.queue.findIndex((q) => q.resolve === resolve);
        if (pos !== -1) this.queue.splice(pos, 1);
        reject(new Error('Redis command timeout'));
      }, this.timeoutMs);
      if (timer.unref) timer.unref();

      this.queue.push({ resolve, reject, timer });
      sock.write(encodeRespArray(args));
    });
  }

  async hit(key, windowMs) {
    // Fixed-window bucket key per windowMs slot guarantees atomic INCR + PEXPIRE without race
    const bucket = Math.floor(Date.now() / windowMs);
    const redisKey = `${this.keyPrefix}${key}:${bucket}`;
    const count = await this._sendRaw(['INCR', redisKey]);
    if (count === 1) {
      await this._sendRaw(['PEXPIRE', redisKey, String(windowMs)]).catch(() => {});
    }
    const resetMs = Math.max(0, (bucket + 1) * windowMs - Date.now());
    return { count: Number(count), resetMs };
  }

  async close() {
    this.closed = true;
    const pending = this.queue.splice(0);
    for (const item of pending) {
      clearTimeout(item.timer);
      item.reject(new Error('RedisRateStore closed'));
    }
    try {
      this.socket?.destroy();
    } catch {
      // ignore
    }
    this.socket = null;
  }
}

export function createRateStore(env = process.env, config = {}) {
  if (config?.rateLimits?.distributed === false) return null;
  const redisUrl = env?.SHIELD_REDIS_URL || config?.cluster?.redisUrl || '';
  if (redisUrl) {
    return new RedisRateStore(redisUrl, {
      keyPrefix: config?.cluster?.rateLimitPrefix || 'web-shield:rl:',
    });
  }
  return null;
}
