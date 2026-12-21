// modules/metricsExport.js
// Zero-dependency Prometheus text-exposition (0.0.4) formatter for /_shield/metrics.

export function formatPrometheusMetrics({ metrics, cache, blocklist, wsActive = 0 }) {
  const cacheStats = cache.stats();
  const activeBans = blocklist.list().length;
  const mem = process.memoryUsage();
  const uptimeSec = Math.floor((Date.now() - metrics.startedAt) / 1000);

  const lines = [
    '# HELP web_shield_uptime_seconds Gateway process uptime in seconds.',
    '# TYPE web_shield_uptime_seconds gauge',
    `web_shield_uptime_seconds ${uptimeSec}`,

    '# HELP web_shield_requests_total Total HTTP/WS requests processed by Web-Shield.',
    '# TYPE web_shield_requests_total counter',
    `web_shield_requests_total ${metrics.totalRequests}`,

    '# HELP web_shield_proxied_requests_total Requests forwarded to upstream backends.',
    '# TYPE web_shield_proxied_requests_total counter',
    `web_shield_proxied_requests_total ${metrics.proxiedRequests}`,

    '# HELP web_shield_blocked_total Requests blocked by security layer.',
    '# TYPE web_shield_blocked_total counter',
    `web_shield_blocked_total{layer="ip_blocklist"} ${metrics.ipBlocked}`,
    `web_shield_blocked_total{layer="rate_limit"} ${metrics.rateLimited}`,
    `web_shield_blocked_total{layer="account_rate_limit"} ${metrics.accountRateLimited ?? 0}`,
    `web_shield_blocked_total{layer="waf"} ${metrics.wafBlocked}`,
    `web_shield_blocked_total{layer="bot_pow"} ${metrics.botChallenged}`,
    `web_shield_blocked_total{layer="form_spam"} ${metrics.formSpamBlocked ?? 0}`,
    `web_shield_blocked_total{layer="turnstile"} ${metrics.turnstileBlocked ?? 0}`,

    '# HELP web_shield_waf_audited_total Requests matched by WAF in dry-run audit mode (logged, not blocked).',
    '# TYPE web_shield_waf_audited_total counter',
    `web_shield_waf_audited_total ${metrics.wafAudited ?? 0}`,

    '# HELP web_shield_upstream_errors_total Upstream proxy errors and timeouts.',
    '# TYPE web_shield_upstream_errors_total counter',
    `web_shield_upstream_errors_total{type="error"} ${metrics.upstreamErrors ?? 0}`,
    `web_shield_upstream_errors_total{type="timeout"} ${metrics.upstreamTimeouts ?? 0}`,

    '# HELP web_shield_cache_requests_total Cache lookups by outcome.',
    '# TYPE web_shield_cache_requests_total counter',
    `web_shield_cache_requests_total{result="hit"} ${cacheStats.hits}`,
    `web_shield_cache_requests_total{result="miss"} ${cacheStats.misses}`,
    `web_shield_cache_requests_total{result="coalesced"} ${metrics.cacheCoalesced ?? 0}`,
    `web_shield_cache_requests_total{result="eviction"} ${cacheStats.evictions}`,

    '# HELP web_shield_cache_entries Current number of cached entries.',
    '# TYPE web_shield_cache_entries gauge',
    `web_shield_cache_entries ${cacheStats.entries}`,

    '# HELP web_shield_cache_bytes Total cached body bytes in RAM.',
    '# TYPE web_shield_cache_bytes gauge',
    `web_shield_cache_bytes ${cacheStats.totalBytes}`,

    '# HELP web_shield_active_bans Current active IP bans in RAM.',
    '# TYPE web_shield_active_bans gauge',
    `web_shield_active_bans ${activeBans}`,

    '# HELP web_shield_websockets_active Current open WebSocket tunnels.',
    '# TYPE web_shield_websockets_active gauge',
    `web_shield_websockets_active ${wsActive}`,

    '# HELP web_shield_process_resident_memory_bytes Process RSS memory in bytes.',
    '# TYPE web_shield_process_resident_memory_bytes gauge',
    `web_shield_process_resident_memory_bytes ${mem.rss}`,
  ];

  return `${lines.join('\n')}\n`;
}
