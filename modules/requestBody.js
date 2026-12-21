// modules/requestBody.js
// Small helpers for reading structured fields out of an already-buffered request body.

// True when the backend could decode this body into something different from what Web-Shield inspects:
// a compressed body, or a non-UTF-8 charset.
export function isUninspectableBody(req) {
  const encoding = String(req.headers['content-encoding'] ?? '').trim().toLowerCase();
  if (encoding && encoding !== 'identity') return true;
  const charset = /;\s*charset\s*=\s*"?([^";\s]+)/i.exec(String(req.headers['content-type'] ?? ''));
  return Boolean(charset) && !['utf-8', 'utf8', 'us-ascii'].includes(charset[1].toLowerCase());
}

export function parseFormPayload(req, bodyBuf) {
  if (!bodyBuf || bodyBuf.length === 0) return null;
  const contentType = String(req.headers['content-type'] ?? '').toLowerCase();
  // Backends strip a UTF-8 byte order mark before parsing, so strip it here too.
  const text = bodyBuf.toString('utf8').replace(/^\uFEFF/, '');

  if (contentType.includes('application/json')) {
    try {
      const parsed = JSON.parse(text);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  if (contentType.includes('application/x-www-form-urlencoded')) {
    const params = new URLSearchParams(text);
    const obj = {};
    for (const [k, v] of params.entries()) {
      obj[k] = v;
    }
    return obj;
  }

  return null;
}
