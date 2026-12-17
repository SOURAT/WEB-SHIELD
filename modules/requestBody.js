// modules/requestBody.js
// Small helpers for reading structured fields out of an already-buffered request body.

export function parseFormPayload(req, bodyBuf) {
  if (!bodyBuf || bodyBuf.length === 0) return null;
  const contentType = String(req.headers['content-type'] ?? '').toLowerCase();
  const text = bodyBuf.toString('utf8');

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
