// modules/alerts.js
// Zero-dependency async webhook alert dispatcher (JSON, Discord, Slack) with cooldown deduplication.

import http from 'node:http';
import https from 'node:https';

function formatPayload(format, eventType, data) {
  const ts = new Date().toISOString();
  const title = `[Web-Shield] ${eventType}`;
  const summary = data?.summary || JSON.stringify(data || {});

  if (format === 'discord') {
    const color =
      eventType === 'upstream_down' || eventType === 'auto_ban'
        ? 0xe74c3c
        : eventType === 'upstream_up'
          ? 0x2ecc71
          : 0x3498db;
    return JSON.stringify({
      content: `**${title}** — ${summary}`,
      embeds: [
        {
          title,
          description: summary,
          color,
          timestamp: ts,
        },
      ],
    });
  }

  if (format === 'slack') {
    return JSON.stringify({
      text: `*${title}*: ${summary}`,
    });
  }

  return JSON.stringify({
    source: 'web-shield',
    event: eventType,
    timestamp: ts,
    data: data || {},
  });
}

function postJson(urlStr, body, timeoutMs = 4000) {
  return new Promise((resolve) => {
    try {
      const parsed = new URL(urlStr);
      const client = parsed.protocol === 'https:' ? https : http;
      const buf = Buffer.from(body, 'utf8');
      const req = client.request(
        {
          hostname: parsed.hostname,
          port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
          path: `${parsed.pathname}${parsed.search}`,
          method: 'POST',
          timeout: timeoutMs,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': String(buf.length),
            'User-Agent': 'Web-Shield/2.2.0',
          },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode >= 200 && res.statusCode < 300);
        }
      );
      req.on('timeout', () => {
        req.destroy();
        resolve(false);
      });
      req.on('error', () => resolve(false));
      req.end(buf);
    } catch {
      resolve(false);
    }
  });
}

export class AlertDispatcher {
  constructor(alertsConfig = {}) {
    this.webhooks = [];
    this.cooldownMs = 30_000;
    this.lastSent = new Map(); // "idx:eventType:dedupeKey" -> ts
    this.configure(alertsConfig);
  }

  configure(alertsConfig = {}) {
    this.cooldownMs = Math.max(0, Number(alertsConfig?.cooldownMs ?? 30_000));
    this.webhooks = (Array.isArray(alertsConfig?.webhooks) ? alertsConfig.webhooks : [])
      .filter((w) => w && typeof w.url === 'string' && /^https?:\/\//i.test(w.url))
      .map((w) => ({
        url: w.url,
        format: ['discord', 'slack', 'json'].includes(String(w.format || 'json').toLowerCase())
          ? String(w.format || 'json').toLowerCase()
          : 'json',
        events: Array.isArray(w.events) && w.events.length ? new Set(w.events.map(String)) : null,
      }));
  }

  notify(eventType, data = {}, dedupeKey = '') {
    if (this.webhooks.length === 0) return;
    const now = Date.now();
    this.webhooks.forEach((hook, idx) => {
      if (hook.events && !hook.events.has(eventType)) return;
      const cacheKey = `${idx}:${eventType}:${dedupeKey}`;
      const prev = this.lastSent.get(cacheKey);
      if (prev && now - prev < this.cooldownMs) return;
      this.lastSent.set(cacheKey, now);
      if (this.lastSent.size > 5000) {
        for (const [k, ts] of this.lastSent.entries()) {
          if (now - ts >= this.cooldownMs) this.lastSent.delete(k);
        }
      }
      const payload = formatPayload(hook.format, eventType, data);
      postJson(hook.url, payload).catch(() => {});
    });
  }
}
