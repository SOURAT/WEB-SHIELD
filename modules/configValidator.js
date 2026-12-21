// modules/configValidator.js
// Strict schema validator for Web-Shield configuration.
// Used on boot and before swapping live runtime state during zero-downtime hot reloads.

const VALID_WAF_MODES = new Set(['block', 'audit', 'off']);
const VALID_ERROR_FORMATS = new Set(['default', 'envelope']);

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function isValidPort(v) {
  return Number.isInteger(v) && v >= 0 && v <= 65535;
}

export function validateConfig(config) {
  const errors = [];

  if (!isPlainObject(config)) {
    return { valid: false, errors: ['Config root must be a JSON object'] };
  }

  if (config.listenPort !== undefined && !isValidPort(Number(config.listenPort))) {
    errors.push(`listenPort must be an integer between 0 and 65535 (got ${config.listenPort})`);
  }

  if (config.errorFormat !== undefined && !VALID_ERROR_FORMATS.has(String(config.errorFormat))) {
    errors.push(`errorFormat must be "default" or "envelope" (got "${config.errorFormat}")`);
  }

  if (config.maxBodyBytes !== undefined && (!Number.isFinite(Number(config.maxBodyBytes)) || Number(config.maxBodyBytes) < 1)) {
    errors.push(`maxBodyBytes must be a positive number (got ${config.maxBodyBytes})`);
  }

  // Validate default upstream
  if (config.upstream !== undefined) {
    if (!isPlainObject(config.upstream)) {
      errors.push('upstream must be an object');
    } else {
      if (config.upstream.host !== undefined && (typeof config.upstream.host !== 'string' || !config.upstream.host.trim())) {
        errors.push('upstream.host must be a non-empty string');
      }
      if (config.upstream.port !== undefined && !isValidPort(Number(config.upstream.port))) {
        errors.push(`upstream.port must be a valid port (got ${config.upstream.port})`);
      }
      if (config.upstream.protocol !== undefined && !['http', 'https'].includes(String(config.upstream.protocol))) {
        errors.push(`upstream.protocol must be "http" or "https" (got "${config.upstream.protocol}")`);
      }
    }
  }

  // Validate multi-upstream routing rules
  if (config.upstreams !== undefined) {
    if (!Array.isArray(config.upstreams)) {
      errors.push('upstreams must be an array');
    } else {
      config.upstreams.forEach((u, idx) => {
        if (!isPlainObject(u)) {
          errors.push(`upstreams[${idx}] must be an object`);
          return;
        }
        const hasTargets = Array.isArray(u.targets) && u.targets.length > 0;
        const hasSingle = Boolean(u.host && u.port);
        if (!hasTargets && !hasSingle) {
          errors.push(`upstreams[${idx}] must define either targets[] or host+port`);
        }
        if (Array.isArray(u.targets)) {
          u.targets.forEach((t, tIdx) => {
            if (!isPlainObject(t) || !t.host || !isValidPort(Number(t.port))) {
              errors.push(`upstreams[${idx}].targets[${tIdx}] must have valid host and port`);
            }
            if (t?.weight !== undefined && (!Number.isFinite(Number(t.weight)) || Number(t.weight) <= 0)) {
              errors.push(`upstreams[${idx}].targets[${tIdx}].weight must be > 0`);
            }
            if (t?.protocol !== undefined && !['http', 'https'].includes(String(t.protocol))) {
              errors.push(`upstreams[${idx}].targets[${tIdx}].protocol must be "http" or "https"`);
            }
          });
        }
        if (u.healthCheck !== undefined) {
          if (!isPlainObject(u.healthCheck)) {
            errors.push(`upstreams[${idx}].healthCheck must be an object`);
          } else {
            if (u.healthCheck.path !== undefined && (typeof u.healthCheck.path !== 'string' || !u.healthCheck.path.startsWith('/'))) {
              errors.push(`upstreams[${idx}].healthCheck.path must start with "/"`);
            }
            if (u.healthCheck.intervalMs !== undefined && (!Number.isFinite(Number(u.healthCheck.intervalMs)) || Number(u.healthCheck.intervalMs) < 100)) {
              errors.push(`upstreams[${idx}].healthCheck.intervalMs must be >= 100`);
            }
          }
        }
      });
    }
  }

  // Validate rateLimits
  if (config.rateLimits !== undefined) {
    if (!isPlainObject(config.rateLimits)) {
      errors.push('rateLimits must be an object');
    } else {
      for (const tier of ['default', 'strict']) {
        const cfg = config.rateLimits[tier];
        if (cfg !== undefined) {
          if (!isPlainObject(cfg)) {
            errors.push(`rateLimits.${tier} must be an object`);
          } else {
            if (!Number.isFinite(Number(cfg.windowMs)) || Number(cfg.windowMs) < 100) {
              errors.push(`rateLimits.${tier}.windowMs must be >= 100`);
            }
            if (!Number.isFinite(Number(cfg.maxRequests)) || Number(cfg.maxRequests) < 1) {
              errors.push(`rateLimits.${tier}.maxRequests must be >= 1`);
            }
          }
        }
      }
    }
  }

  // Validate cacheRoutes
  if (config.cacheRoutes !== undefined) {
    if (!Array.isArray(config.cacheRoutes)) {
      errors.push('cacheRoutes must be an array');
    } else {
      config.cacheRoutes.forEach((r, idx) => {
        if (!isPlainObject(r) || typeof r.prefix !== 'string' || !r.prefix.startsWith('/')) {
          errors.push(`cacheRoutes[${idx}].prefix must be a string starting with "/"`);
        }
        if (r?.ttlMs !== undefined && (!Number.isFinite(Number(r.ttlMs)) || Number(r.ttlMs) < 0)) {
          errors.push(`cacheRoutes[${idx}].ttlMs must be >= 0`);
        }
      });
    }
  }

  // Validate WAF config
  if (config.waf !== undefined) {
    if (!isPlainObject(config.waf)) {
      errors.push('waf must be an object');
    } else {
      if (config.waf.mode !== undefined && !VALID_WAF_MODES.has(String(config.waf.mode).toLowerCase())) {
        errors.push(`waf.mode must be "block", "audit", or "off" (got "${config.waf.mode}")`);
      }
      if (config.waf.routeOverrides !== undefined) {
        if (!Array.isArray(config.waf.routeOverrides)) {
          errors.push('waf.routeOverrides must be an array');
        } else {
          config.waf.routeOverrides.forEach((o, idx) => {
            if (!isPlainObject(o) || typeof o.path !== 'string' || !o.path.startsWith('/')) {
              errors.push(`waf.routeOverrides[${idx}].path must be a string starting with "/"`);
            }
            if (o?.mode !== undefined && !VALID_WAF_MODES.has(String(o.mode).toLowerCase())) {
              errors.push(`waf.routeOverrides[${idx}].mode must be "block", "audit", or "off"`);
            }
          });
        }
      }
    }
  }

  // Validate TLS config
  if (config.tls !== undefined) {
    if (!isPlainObject(config.tls)) {
      errors.push('tls must be an object');
    } else if (config.tls.enabled) {
      if (!config.tls.certPath || !config.tls.keyPath) {
        errors.push('tls.enabled requires both tls.certPath and tls.keyPath');
      }
      if (config.tls.redirectHttpPort !== undefined && !isValidPort(Number(config.tls.redirectHttpPort))) {
        errors.push(`tls.redirectHttpPort must be a valid port (got ${config.tls.redirectHttpPort})`);
      }
    }
  }

  // Validate scoped admin keys
  if (config.admin?.keys !== undefined) {
    if (!Array.isArray(config.admin.keys)) {
      errors.push('admin.keys must be an array');
    } else {
      config.admin.keys.forEach((k, idx) => {
        if (!isPlainObject(k) || typeof k.key !== 'string' || !k.key.trim()) {
          errors.push(`admin.keys[${idx}] must have a non-empty key string`);
        }
        if (k?.role !== undefined && !['admin', 'readonly'].includes(String(k.role))) {
          errors.push(`admin.keys[${idx}].role must be "admin" or "readonly"`);
        }
      });
    }
  }

  return { valid: errors.length === 0, errors };
}
