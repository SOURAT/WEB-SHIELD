// modules/clusterBus.js
// Lightweight, zero-dependency cross-instance pub/sub bus for multi-replica Web-Shield deployments.
// Synchronizes cache purges and IP ban/unban events across horizontally scaled instances.
//
// Backends:
//   * NoopClusterBus    — default for single-instance setups (zero overhead)
//   * RedisClusterBus   — built-in RESP2 client over node:net when SHIELD_REDIS_URL is set
//   * Custom injectable — pass `{ clusterBus }` to createShieldServer() in tests or Node cluster

import net from 'node:net';
import crypto from 'node:crypto';

function encodeRespArray(args) {
  let out = `*${args.length}\r\n`;
  for (const arg of args) {
    const buf = Buffer.from(String(arg), 'utf8');
    out += `$${buf.length}\r\n${buf.toString('utf8')}\r\n`;
  }
  return out;
}

export class NoopClusterBus {
  constructor() {
    this.mode = 'none';
    this.nodeId = crypto.randomBytes(6).toString('hex');
  }
  publish() {}
  subscribe() {}
  async close() {}
}

// In-process pub/sub bus for multi-instance tests or Node worker coordination.
export class MemoryClusterBus {
  constructor() {
    this.mode = 'memory';
    this.nodeId = crypto.randomBytes(6).toString('hex');
    this.listeners = new Set();
  }
  publish(event) {
    const payload = { ...event, sender: event.sender || this.nodeId };
    for (const fn of this.listeners) {
      queueMicrotask(() => {
        try {
          fn(payload);
        } catch {
          // ignore listener errors
        }
      });
    }
  }
  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }
  async close() {
    this.listeners.clear();
  }
}

// Minimal zero-dependency Redis RESP2 pub/sub client (uses two TCP sockets: one for PUBLISH, one for SUBSCRIBE).
export class RedisClusterBus {
  constructor(redisUrl, { channel = 'web-shield:events' } = {}) {
    this.mode = 'redis';
    this.nodeId = crypto.randomBytes(6).toString('hex');
    this.channel = channel;
    this.listeners = new Set();
    this.closed = false;

    const parsed = new URL(redisUrl);
    this.host = parsed.hostname || '127.0.0.1';
    this.port = Number(parsed.port || 6379);
    this.password = parsed.password ? decodeURIComponent(parsed.password) : null;

    this.pubSocket = null;
    this.subSocket = null;
    this._connect();
  }

  _connect() {
    if (this.closed) return;
    this.pubSocket = this._openSocket(false);
    this.subSocket = this._openSocket(true);
  }

  _openSocket(isSub) {
    const sock = net.connect({ host: this.host, port: this.port });
    sock.setKeepAlive(true, 30_000);

    sock.on('connect', () => {
      if (this.password) {
        sock.write(encodeRespArray(['AUTH', this.password]));
      }
      if (isSub) {
        sock.write(encodeRespArray(['SUBSCRIBE', this.channel]));
      }
    });

    if (isSub) {
      let buf = '';
      sock.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        // Extract JSON payloads published to our channel
        const lines = buf.split('\r\n');
        buf = lines.pop() ?? '';
        for (const line of lines) {
          if (line.startsWith('{') && line.endsWith('}')) {
            try {
              const msg = JSON.parse(line);
              if (msg && msg.sender !== this.nodeId) {
                for (const fn of this.listeners) fn(msg);
              }
            } catch {
              // ignore non-JSON frames
            }
          }
        }
      });
    }

    sock.on('error', () => {});
    sock.on('close', () => {
      if (this.closed) return;
      const t = setTimeout(() => {
        if (!this.closed) {
          if (isSub) this.subSocket = this._openSocket(true);
          else this.pubSocket = this._openSocket(false);
        }
      }, 3000);
      if (t.unref) t.unref();
    });

    return sock;
  }

  publish(event) {
    if (this.closed || !this.pubSocket || this.pubSocket.destroyed) return;
    const payload = JSON.stringify({ ...event, sender: this.nodeId });
    try {
      this.pubSocket.write(encodeRespArray(['PUBLISH', this.channel, payload]));
    } catch {
      // best-effort pub/sub
    }
  }

  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  async close() {
    this.closed = true;
    this.listeners.clear();
    this.pubSocket?.destroy();
    this.subSocket?.destroy();
  }
}

export function createClusterBus(env = process.env) {
  if (env.SHIELD_REDIS_URL) {
    return new RedisClusterBus(env.SHIELD_REDIS_URL, {
      channel: env.SHIELD_REDIS_CHANNEL || 'web-shield:events',
    });
  }
  return new NoopClusterBus();
}
