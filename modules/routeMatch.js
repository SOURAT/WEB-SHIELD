// modules/routeMatch.js
// Shared case-insensitive, path-boundary-aware route prefix matcher.
// Prevents both case-sensitivity bypasses (e.g. /API/v1/... on Express) and
// accidental prefix collisions (e.g. /api/auth/mfa matching /api/auth/mfa-status).

export function routeMatches(rawPathname, rawPrefix) {
  const pathname = String(rawPathname || '/').toLowerCase();
  const prefix = String(rawPrefix || '').toLowerCase();
  if (!prefix) return false;
  if (prefix === '/') return pathname.startsWith('/');
  if (prefix.endsWith('/')) return pathname.startsWith(prefix) || pathname === prefix.slice(0, -1);
  return pathname === prefix || pathname.startsWith(`${prefix}/`);
}
