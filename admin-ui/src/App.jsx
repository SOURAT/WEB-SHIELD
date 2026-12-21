import { useEffect, useState, useCallback } from 'react';

function fmtMs(ms) {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

function fmtBytes(b) {
  return b < 1024 ? `${b} B` : `${(b / 1024).toFixed(1)} KB`;
}

export default function App() {
  const [adminKey, setAdminKey] = useState(() => sessionStorage.getItem('shield_admin_key') || '');
  const [keyInput, setKeyInput] = useState('');
  const [loginErr, setLoginErr] = useState('');
  const [tab, setTab] = useState('blocked');

  const [stats, setStats] = useState(null);
  const [blocked, setBlocked] = useState([]);
  const [cacheData, setCacheData] = useState({ stats: { entries: 0, maxEntries: 0, totalBytes: 0 }, entries: [] });
  const [events, setEvents] = useState([]);
  const [upstreams, setUpstreams] = useState([]);
  const [config, setConfig] = useState({});
  const [eventFilter, setEventFilter] = useState('all');
  const [reloadMsg, setReloadMsg] = useState('');

  const [banIp, setBanIp] = useState('');
  const [banReason, setBanReason] = useState('manual_ban');
  const [banMins, setBanMins] = useState(60);
  const [purgePrefix, setPurgePrefix] = useState('');

  const api = useCallback(
    async (path, opts = {}) => {
      const res = await fetch(path, {
        ...opts,
        headers: {
          'Content-Type': 'application/json',
          'X-Shield-Admin': adminKey,
          ...(opts.headers || {}),
        },
      });
      if (res.status === 401) throw new Error('UNAUTHORIZED');
      return res.json();
    },
    [adminKey]
  );

  const handleAuthError = useCallback((err) => {
    if (err.message === 'UNAUTHORIZED') {
      sessionStorage.removeItem('shield_admin_key');
      setAdminKey('');
      setLoginErr('Invalid or expired admin key.');
    }
  }, []);

  // Poll only /stats plus the currently active tab (avoids hammering all 5 endpoints every 5s)
  const refreshActiveTab = useCallback(async () => {
    if (!adminKey) return;
    try {
      const reqs = [api('/_shield/api/stats')];
      if (tab === 'blocked') reqs.push(api('/_shield/api/blocked'));
      else if (tab === 'cache') reqs.push(api('/_shield/api/cache'));
      else if (tab === 'events') reqs.push(api('/_shield/api/events?limit=100'));
      else if (tab === 'upstreams') reqs.push(api('/_shield/api/upstreams'));

      const [s, tabPayload] = await Promise.all(reqs);
      setStats(s);
      if (tab === 'blocked' && tabPayload) setBlocked(tabPayload.items || []);
      else if (tab === 'cache' && tabPayload) setCacheData(tabPayload);
      else if (tab === 'events' && tabPayload) setEvents(tabPayload.items || tabPayload.events || []);
      else if (tab === 'upstreams' && tabPayload) setUpstreams(tabPayload.items || []);
    } catch (err) {
      handleAuthError(err);
    }
  }, [adminKey, api, tab, handleAuthError]);

  const fetchConfig = useCallback(async () => {
    if (!adminKey) return;
    try {
      const cfg = await api('/_shield/api/config');
      setConfig(cfg.config || {});
    } catch (err) {
      handleAuthError(err);
    }
  }, [adminKey, api, handleAuthError]);

  useEffect(() => {
    if (!adminKey) return;
    fetchConfig();
  }, [adminKey, fetchConfig]);

  useEffect(() => {
    if (!adminKey) return;
    refreshActiveTab();
    const id = setInterval(refreshActiveTab, 5000);
    return () => clearInterval(id);
  }, [adminKey, refreshActiveTab]);

  async function handleLogin(e) {
    e.preventDefault();
    setLoginErr('');
    const candidate = keyInput.trim();
    const res = await fetch('/_shield/api/stats', {
      headers: { 'X-Shield-Admin': candidate },
    });
    if (!res.ok) {
      setLoginErr('Invalid SHIELD_ADMIN_KEY.');
      return;
    }
    sessionStorage.setItem('shield_admin_key', candidate);
    setAdminKey(candidate);
  }

  async function handleBan(e) {
    e.preventDefault();
    if (!banIp.trim()) return;
    await api('/_shield/api/blocked', {
      method: 'POST',
      body: JSON.stringify({ ip: banIp.trim(), reason: banReason.trim(), durationMinutes: Number(banMins) }),
    });
    setBanIp('');
    refreshActiveTab();
  }

  async function handleUnban(ip) {
    await api(`/_shield/api/blocked/${encodeURIComponent(ip)}`, { method: 'DELETE' });
    refreshActiveTab();
  }

  async function handlePurge(e) {
    e.preventDefault();
    if (!purgePrefix.trim()) return;
    await api('/_shield/api/cache/purge', {
      method: 'POST',
      body: JSON.stringify({ prefix: purgePrefix.trim() }),
    });
    setPurgePrefix('');
    refreshActiveTab();
  }

  async function handlePurgeAll() {
    await api('/_shield/api/cache/purge', { method: 'POST', body: JSON.stringify({ all: true }) });
    refreshActiveTab();
  }

  async function handleReloadConfig() {
    setReloadMsg('');
    const res = await api('/_shield/api/reload', { method: 'POST', body: '{}' });
    if (res.reloaded) {
      setReloadMsg('Configuration reloaded.');
      fetchConfig();
      refreshActiveTab();
    } else {
      setReloadMsg(res.error || 'Reload failed.');
    }
  }

  if (!adminKey) {
    return (
      <div className="min-h-screen grid place-items-center p-5 bg-slate-950">
        <form onSubmit={handleLogin} className="w-full max-w-md rounded-2xl bg-slate-900 border border-slate-800 p-7 shadow-2xl">
          <div className="flex items-center gap-3 mb-2">
            <div className="w-9 h-9 rounded-xl bg-sky-500/15 border border-sky-400/30 grid place-items-center text-sky-400 font-bold">WS</div>
            <h1 className="text-lg font-bold">Web-Shield Admin</h1>
          </div>
          <p className="text-sm text-slate-400 mb-5">Enter your <code className="font-mono text-slate-200">SHIELD_ADMIN_KEY</code> to manage bans, cache, and security events.</p>
          <input
            type="password"
            value={keyInput}
            onChange={(e) => setKeyInput(e.target.value)}
            placeholder="Admin key"
            className="w-full rounded-lg bg-slate-800 border border-slate-700 px-3 py-2.5 text-sm mb-3 focus:outline-none focus:border-sky-400"
            required
          />
          <button type="submit" className="w-full rounded-lg bg-sky-400 text-slate-950 font-semibold py-2.5 text-sm hover:bg-sky-300 cursor-pointer">
            Unlock Dashboard
          </button>
          {loginErr && <p className="text-rose-400 text-sm mt-3">{loginErr}</p>}
        </form>
      </div>
    );
  }

  const threats = stats
    ? stats.requests.rateLimited + stats.requests.wafBlocked + stats.requests.botChallenged
    : 0;
  const filteredEvents = events.filter((ev) => eventFilter === 'all' || ev.eventType.includes(eventFilter));

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="sticky top-0 z-10 border-b border-slate-800 bg-slate-950/90 backdrop-blur">
        <div className="max-w-6xl mx-auto px-5 py-3.5 flex items-center justify-between gap-4 flex-wrap">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-lg bg-sky-500/15 border border-sky-400/30 grid place-items-center text-sky-400 font-bold text-sm">WS</div>
            <span className="font-bold">Web-Shield</span>
            <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-sky-500/15 text-sky-400">
              storage: {stats?.storageMode ?? '...'}
            </span>
            {stats?.clusterMode && stats.clusterMode !== 'none' && (
              <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-violet-500/15 text-violet-300">
                cluster: {stats.clusterMode}
              </span>
            )}
          </div>
          <div className="flex items-center gap-2.5">
            <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-500/15 text-emerald-400">
              Uptime {fmtMs((stats?.uptimeSec ?? 0) * 1000)}
            </span>
            <button onClick={() => { refreshActiveTab(); fetchConfig(); }} className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs font-semibold hover:bg-slate-700 cursor-pointer">
              Refresh
            </button>
            <button
              onClick={() => { sessionStorage.removeItem('shield_admin_key'); setAdminKey(''); }}
              className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-xs font-semibold hover:bg-slate-700 cursor-pointer"
            >
              Sign Out
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-5 py-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5 mb-6">
          <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
            <div className="text-xs uppercase tracking-wider text-slate-400">Total Requests</div>
            <div className="text-2xl font-bold mt-1">{stats?.requests.total ?? 0}</div>
            <div className="text-xs text-slate-400 mt-1">{stats?.requests.proxied ?? 0} proxied upstream</div>
          </div>
          <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
            <div className="text-xs uppercase tracking-wider text-slate-400">Cache Hit Rate</div>
            <div className="text-2xl font-bold mt-1">{stats?.cache.hitRate ?? 0}%</div>
            <div className="text-xs text-slate-400 mt-1">
              {stats?.cache.hits ?? 0} hits · {stats?.cache.misses ?? 0} misses · {stats?.requests.cacheCoalesced ?? 0} coalesced
            </div>
          </div>
          <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
            <div className="text-xs uppercase tracking-wider text-slate-400">Active IP Bans</div>
            <div className="text-2xl font-bold mt-1">{stats?.activeBans ?? 0}</div>
            <div className="text-xs text-slate-400 mt-1">{stats?.requests.ipBlocked ?? 0} blocked requests</div>
          </div>
          <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
            <div className="text-xs uppercase tracking-wider text-slate-400">Threats Mitigated</div>
            <div className="text-2xl font-bold mt-1">{threats}</div>
            <div className="text-xs text-slate-400 mt-1">
              {stats?.requests.rateLimited ?? 0} rate · {stats?.requests.wafBlocked ?? 0} WAF ({stats?.requests.wafAudited ?? 0} audit) · {stats?.requests.botChallenged ?? 0} bots
            </div>
          </div>
        </div>

        <div className="flex gap-2 border-b border-slate-800 mb-5 flex-wrap">
          {[
            ['blocked', 'Blocked IPs'],
            ['cache', 'Cache Inspector'],
            ['events', 'Security Events'],
            ['upstreams', 'Upstreams'],
            ['config', 'Config'],
          ].map(([id, label]) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`px-3.5 py-2.5 text-sm font-semibold border-b-2 cursor-pointer ${
                tab === id ? 'border-sky-400 text-sky-400' : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {tab === 'blocked' && (
          <div className="space-y-4">
            <form onSubmit={handleBan} className="rounded-xl bg-slate-900 border border-slate-800 p-4 flex flex-wrap gap-2.5 items-center">
              <input value={banIp} onChange={(e) => setBanIp(e.target.value)} placeholder="IP address" className="rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-sm" required />
              <input value={banReason} onChange={(e) => setBanReason(e.target.value)} placeholder="Reason" className="rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-sm" />
              <input type="number" min="1" value={banMins} onChange={(e) => setBanMins(e.target.value)} className="w-24 rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-sm" />
              <button type="submit" className="rounded-lg bg-sky-400 text-slate-950 font-semibold px-4 py-2 text-sm cursor-pointer">Ban IP (mins)</button>
            </form>

            <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
              <table className="w-full text-sm text-left">
                <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
                  <tr><th className="p-3">IP</th><th className="p-3">Reason</th><th className="p-3">Strikes</th><th className="p-3">Expires In</th><th className="p-3">Action</th></tr>
                </thead>
                <tbody>
                  {blocked.length === 0 ? (
                    <tr><td colSpan="5" className="p-6 text-center text-slate-400">No blocked IPs right now.</td></tr>
                  ) : blocked.map((b) => (
                    <tr key={b.ip} className="border-t border-slate-800">
                      <td className="p-3 font-mono">{b.ip}</td>
                      <td className="p-3"><span className="px-2 py-0.5 rounded-full text-xs bg-amber-500/15 text-amber-300">{b.reason}</span></td>
                      <td className="p-3">{b.strikes}</td>
                      <td className="p-3 font-mono">{fmtMs(b.remainingMs)}</td>
                      <td className="p-3">
                        <button onClick={() => handleUnban(b.ip)} className="px-2.5 py-1 rounded-md bg-slate-800 border border-slate-700 text-xs hover:bg-slate-700 cursor-pointer">
                          Unban
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === 'cache' && (
          <div className="space-y-4">
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-4 flex flex-wrap justify-between gap-3 items-center">
              <form onSubmit={handlePurge} className="flex gap-2.5 flex-wrap">
                <input value={purgePrefix} onChange={(e) => setPurgePrefix(e.target.value)} placeholder="Prefix (e.g. /api/products)" className="min-w-64 rounded-lg bg-slate-800 border border-slate-700 px-3 py-2 text-sm" required />
                <button type="submit" className="rounded-lg bg-sky-400 text-slate-950 font-semibold px-4 py-2 text-sm cursor-pointer">Purge Prefix</button>
              </form>
              <button onClick={handlePurgeAll} className="rounded-lg bg-rose-500/15 text-rose-300 border border-rose-500/30 font-semibold px-3.5 py-2 text-xs cursor-pointer">
                Purge All ({cacheData.stats.entries})
              </button>
            </div>
            <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
              <table className="w-full text-sm text-left">
                <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
                  <tr><th className="p-3">Cache Key</th><th className="p-3">Size</th><th className="p-3">TTL Remaining</th><th className="p-3">Cached At</th></tr>
                </thead>
                <tbody>
                  {cacheData.entries.length === 0 ? (
                    <tr><td colSpan="4" className="p-6 text-center text-slate-400">Cache is currently empty.</td></tr>
                  ) : cacheData.entries.map((entry) => (
                    <tr key={entry.key} className="border-t border-slate-800">
                      <td className="p-3 font-mono">{entry.key}</td>
                      <td className="p-3 font-mono">{fmtBytes(entry.sizeBytes)}</td>
                      <td className="p-3 font-mono">{fmtMs(entry.ttlRemainingMs)}</td>
                      <td className="p-3 font-mono">{entry.createdAt.replace('T', ' ').slice(0, 19)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === 'events' && (
          <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
            <div className="p-4 border-b border-slate-800 flex justify-between items-center">
              <span className="font-semibold text-sm">Recent Security Events</span>
              <select value={eventFilter} onChange={(e) => setEventFilter(e.target.value)} className="rounded-lg bg-slate-800 border border-slate-700 px-2.5 py-1.5 text-xs">
                <option value="all">All Types</option>
                <option value="waf_probe">WAF Probes</option>
                <option value="rate_limited">Rate Limited</option>
                <option value="auto_ban">Auto Bans</option>
                <option value="bot">Bot Checks</option>
              </select>
            </div>
            <table className="w-full text-sm text-left">
              <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
                <tr><th className="p-3">Time</th><th className="p-3">IP</th><th className="p-3">Type</th><th className="p-3">Path</th><th className="p-3">Details</th></tr>
              </thead>
              <tbody>
                {filteredEvents.length === 0 ? (
                  <tr><td colSpan="5" className="p-6 text-center text-slate-400">No security events recorded.</td></tr>
                ) : filteredEvents.map((ev) => (
                  <tr key={ev.id} className="border-t border-slate-800">
                    <td className="p-3 font-mono">{ev.createdAt.replace('T', ' ').slice(0, 19)}</td>
                    <td className="p-3 font-mono">{ev.ip}</td>
                    <td className="p-3"><span className="px-2 py-0.5 rounded-full text-xs bg-rose-500/15 text-rose-300">{ev.eventType}</span></td>
                    <td className="p-3 font-mono">{ev.path}</td>
                    <td className="p-3 text-slate-300">{ev.details || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'upstreams' && (
          <div className="rounded-xl bg-slate-900 border border-slate-800 p-4 overflow-x-auto">
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-sm font-semibold text-slate-200">Live Upstream Health</h2>
              <span className="text-xs text-slate-400">
                rate-limit: {stats?.rateLimitMode || 'local'} · role: {stats?.operator?.role || 'admin'}
              </span>
            </div>
            <table className="w-full text-sm text-left">
              <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-4">Route</th>
                  <th className="py-2 pr-4">Target</th>
                  <th className="py-2 pr-4">Protocol</th>
                  <th className="py-2 pr-4">Weight</th>
                  <th className="py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {upstreams.flatMap((r) =>
                  (r.targets || []).map((t, idx) => (
                    <tr key={`${r.name}-${idx}`}>
                      <td className="py-2 pr-4 font-mono text-xs">{r.name}{r.pathPrefix ? ` (${r.pathPrefix})` : ''}</td>
                      <td className="py-2 pr-4 font-mono text-xs">{t.host}:{t.port}</td>
                      <td className="py-2 pr-4 text-xs">{t.http2 ? `${t.protocol}/h2` : t.protocol}</td>
                      <td className="py-2 pr-4 text-xs">{t.weight}</td>
                      <td className="py-2 text-xs font-semibold">
                        <span className={t.healthy ? 'text-emerald-400' : 'text-rose-400'}>
                          {t.healthy ? 'HEALTHY' : 'DOWN'}
                        </span>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}

        {tab === 'config' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-3">
              <button onClick={handleReloadConfig} className="rounded-lg bg-sky-400 text-slate-950 font-semibold px-4 py-2 text-xs cursor-pointer">
                Hot Reload Config
              </button>
              {reloadMsg && <span className="text-xs text-slate-300">{reloadMsg}</span>}
            </div>
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
              <pre className="text-xs font-mono text-slate-300 overflow-x-auto">{JSON.stringify(config, null, 2)}</pre>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
