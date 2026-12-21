// modules/accountKey.js
// Derives a stable, privacy-preserving "account key" from a request so that strict-tier
// limits (login, mail, signing) can be applied PER ACCOUNT instead of per IP.
//
// Why: colleges, offices and mobile carriers put thousands of people behind one public IP.
// Limiting/banning that IP punishes everyone for one person's failed logins. Limiting the
// targeted account instead stops credential guessing just as well and leaves bystanders alone.
//
// Only a truncated SHA-256 of the normalised identifier is ever kept in memory or logs.

import crypto from 'node:crypto';
import { parseFormPayload } from './requestBody.js';

export const DEFAULT_ACCOUNT_FIELDS = [
  'email',
  'username',
  'user',
  'login',
  'identifier',
  'phone',
  'mobile',
  'account',
];

const MAX_VALUE_LEN = 254;

function normalise(value) {
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const v = String(value).trim().toLowerCase();
  if (!v || v.length > MAX_VALUE_LEN) return null;
  return v;
}

function hashAccount(v) {
  return crypto.createHash('sha256').update(`acct:${v}`).digest('hex').slice(0, 32);
}

// Every value of every account field, not just the first match. Otherwise a decoy (`Email` next to
// `email`, or an extra `email` next to `challengeToken`) would move the request into a fresh bucket.
function collectFields(obj, wanted, out, depth = 0) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return;
  for (const [key, value] of Object.entries(obj)) {
    if (wanted.includes(key.toLowerCase())) {
      for (const item of Array.isArray(value) ? value : [value]) {
        const norm = normalise(item);
        if (norm) out.add(norm);
      }
    }
    // One level of nesting covers common shapes such as { user: { email } } or { data: { email } }.
    if (depth === 0) collectFields(value, wanted, out, 1);
  }
}

function basicAuthUser(req) {
  const header = String(req.headers?.authorization ?? '');
  if (!/^basic\s+/i.test(header)) return null;
  try {
    const decoded = Buffer.from(header.replace(/^basic\s+/i, ''), 'base64').toString('utf8');
    const idx = decoded.indexOf(':');
    return normalise(idx === -1 ? decoded : decoded.slice(0, idx));
  } catch {
    return null;
  }
}

function cookieValue(req, names) {
  const raw = String(req.headers?.cookie ?? '');
  if (!raw) return null;
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    if (!names.includes(name)) continue;
    const value = part.slice(idx + 1).trim();
    if (value && value.length <= 512) return `${name}=${value}`;
  }
  return null;
}

// Returns the 32-char hex keys this request must be counted against (empty when it names no account).
// Order: body fields (email/username/...) -> HTTP Basic user -> session cookie (hashed; `cookies` = names to use).
// A cookie key is client-controlled (a caller can vary it), so it limits one session, never "all attempts from an
// attacker"; the per-IP ceiling still bounds the total.
export function extractAccountKeys(req, bodyBuf, fields = DEFAULT_ACCOUNT_FIELDS, cookies = []) {
  const wanted = (Array.isArray(fields) && fields.length ? fields : DEFAULT_ACCOUNT_FIELDS).map((f) =>
    String(f).toLowerCase()
  );

  if (bodyBuf && bodyBuf.length > 0) {
    const found = new Set();
    collectFields(parseFormPayload(req, bodyBuf), wanted, found);
    if (found.size) return [...found].map(hashAccount);
  }

  const fromBasic = basicAuthUser(req);
  if (fromBasic) return [hashAccount(fromBasic)];

  if (Array.isArray(cookies) && cookies.length) {
    const fromCookie = cookieValue(req, cookies.map(String));
    if (fromCookie) return [hashAccount(`cookie:${fromCookie}`)];
  }
  return [];
}

// First key only, or null.
export function extractAccountKey(req, bodyBuf, fields, cookies) {
  return extractAccountKeys(req, bodyBuf, fields, cookies)[0] ?? null;
}
