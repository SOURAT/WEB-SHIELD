// modules/cache.js
// Bounded in-memory LRU + TTL cache with metrics and prefix invalidation.

export class LRUCache {
  constructor(maxEntries = 2000) {
    this.maxEntries = Math.max(1, Number(maxEntries) || 2000);
    this.store = new Map();
    this.hits = 0;
    this.misses = 0;
    this.evictions = 0;
    // Bumped on every purge. Lets the proxy discard responses that were already
    // in flight when a purge happened (otherwise stale data is cached AFTER the purge).
    this.generation = 0;
  }

  get(key) {
    const entry = this.store.get(key);
    if (!entry) {
      this.misses += 1;
      return null;
    }

    if (Date.now() > entry.expiresAt) {
      this.store.delete(key);
      this.misses += 1;
      return null;
    }

    // Refresh recency (move to end of Map)
    this.store.delete(key);
    this.store.set(key, entry);
    this.hits += 1;
    return entry.value;
  }

  set(key, value, ttlMs = 60_000) {
    if (this.store.has(key)) {
      this.store.delete(key);
    } else if (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      this.store.delete(oldestKey);
      this.evictions += 1;
    }

    const now = Date.now();
    this.store.set(key, {
      value,
      createdAt: now,
      expiresAt: now + Math.max(1, Number(ttlMs) || 60_000),
      sizeBytes: Buffer.isBuffer(value?.body) ? value.body.length : 0,
    });
  }

  delete(key) {
    return this.store.delete(key);
  }

  invalidatePrefix(prefix) {
    this.generation += 1;
    const needle = String(prefix ?? '').toLowerCase();
    let removed = 0;
    for (const key of this.store.keys()) {
      if (key.toLowerCase().startsWith(needle)) {
        this.store.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  clear() {
    this.generation += 1;
    const count = this.store.size;
    this.store.clear();
    return count;
  }

  entries() {
    const now = Date.now();
    const list = [];
    for (const [key, entry] of this.store.entries()) {
      if (now > entry.expiresAt) {
        this.store.delete(key);
        continue;
      }
      list.push({
        key,
        sizeBytes: entry.sizeBytes,
        ttlRemainingMs: Math.max(0, entry.expiresAt - now),
        createdAt: new Date(entry.createdAt).toISOString(),
      });
    }
    return list.reverse(); // Most recently used first
  }

  stats() {
    const now = Date.now();
    let totalBytes = 0;
    for (const [key, entry] of this.store.entries()) {
      if (now > entry.expiresAt) {
        this.store.delete(key);
      } else {
        totalBytes += entry.sizeBytes;
      }
    }
    const total = this.hits + this.misses;
    return {
      entries: this.store.size,
      maxEntries: this.maxEntries,
      totalBytes,
      hits: this.hits,
      misses: this.misses,
      evictions: this.evictions,
      hitRate: total > 0 ? Number(((this.hits / total) * 100).toFixed(1)) : 0,
    };
  }
}
