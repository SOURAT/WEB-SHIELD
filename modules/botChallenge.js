// modules/botChallenge.js
// Self-contained SHA-256 Proof-of-Work challenge + HMAC-signed clearance cookie,
// plus form timing/honeypot validation for React 19 / HTML forms.

import crypto from 'node:crypto';

export class BotChallenge {
  constructor({ secret, difficulty = 4, cookieTtlMs = 3_600_000 } = {}) {
    this.secret = secret || crypto.randomBytes(32).toString('hex');
    this.difficulty = Math.max(1, Math.min(6, Number(difficulty) || 4));
    this.cookieTtlMs = Math.max(60_000, Number(cookieTtlMs) || 3_600_000);
  }

  sign(payload) {
    return crypto.createHmac('sha256', this.secret).update(payload).digest('hex');
  }

  safeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const hashA = crypto.createHash('sha256').update(a).digest();
    const hashB = crypto.createHash('sha256').update(b).digest();
    return crypto.timingSafeEqual(hashA, hashB);
  }

  createChallengeToken(ip) {
    const ts = Date.now().toString();
    return `${ts}.${this.sign(`chal:${ip}:${ts}`)}`;
  }

  hasValidClearance(req, ip) {
    const raw = req.headers?.cookie ?? '';
    const match = raw.match(/(?:^|;\s*)__shield_ok=([^;]+)/);
    if (!match) return false;

    let decoded;
    try {
      decoded = decodeURIComponent(match[1]);
    } catch {
      return false;
    }

    const [exp, sig] = decoded.split('.');
    if (!exp || !sig) return false;
    if (Date.now() > Number(exp)) return false;

    return this.safeEqual(sig, this.sign(`ok:${ip}:${exp}`));
  }

  verifyChallenge(ip, { token, nonce }) {
    if (typeof token !== 'string' || nonce === undefined || nonce === null) return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;

    const [ts, sig] = parts;
    const ageMs = Date.now() - Number(ts);
    if (!Number.isFinite(ageMs) || ageMs < 0 || ageMs > 120_000) return null;
    if (!this.safeEqual(sig, this.sign(`chal:${ip}:${ts}`))) return null;

    const hash = crypto
      .createHash('sha256')
      .update(`${token}:${String(nonce)}`)
      .digest('hex');

    if (!hash.startsWith('0'.repeat(this.difficulty))) return null;

    const exp = (Date.now() + this.cookieTtlMs).toString();
    return `${exp}.${this.sign(`ok:${ip}:${exp}`)}`;
  }

  buildCookieHeader(cookieValue, isHttps = false) {
    const maxAgeSec = Math.floor(this.cookieTtlMs / 1000);
    const parts = [
      `__shield_ok=${encodeURIComponent(cookieValue)}`,
      'HttpOnly',
      'SameSite=Lax',
      'Path=/',
      `Max-Age=${maxAgeSec}`,
    ];
    if (isHttps) parts.push('Secure');
    return parts.join('; ');
  }

  renderChallengePage(ip) {
    const token = this.createChallengeToken(ip);
    const difficulty = this.difficulty;

    return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Security Check — Web Shield</title>
  <style>
    :root { color-scheme: light dark; }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: #0f172a; color: #e2e8f0;
    }
    .card {
      width: min(420px, 90vw); padding: 28px; border-radius: 16px;
      background: #1e293b; border: 1px solid #334155; text-align: center;
      box-shadow: 0 20px 45px rgba(0,0,0,0.35);
    }
    .spinner {
      width: 36px; height: 36px; margin: 0 auto 16px; border-radius: 50%;
      border: 3px solid #334155; border-top-color: #38bdf8;
      animation: spin 0.8s linear infinite;
    }
    @keyframes spin { to { transform: rotate(360deg); } }
    h1 { font-size: 1.15rem; margin: 0 0 8px; font-weight: 600; }
    p { font-size: 0.9rem; color: #94a3b8; margin: 0; line-height: 1.5; }
    .status { margin-top: 14px; font-size: 0.8rem; color: #38bdf8; font-family: ui-monospace, monospace; }
  </style>
</head>
<body>
  <div class="card">
    <div class="spinner" id="sp"></div>
    <h1>Verifying your browser</h1>
    <p>Running a quick automated security check before opening the page.</p>
    <div class="status" id="st">Solving challenge...</div>
  </div>
  <script>
    (async () => {
      const token = ${JSON.stringify(token)};
      const prefix = '0'.repeat(${difficulty});
      const enc = new TextEncoder();
      let nonce = 0;
      try {
        while (true) {
          const buf = await crypto.subtle.digest('SHA-256', enc.encode(token + ':' + nonce));
          const hex = Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
          if (hex.startsWith(prefix)) break;
          nonce++;
        }
        document.getElementById('st').textContent = 'Verified. Redirecting...';
        const res = await fetch('/_shield/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token, nonce })
        });
        if (res.ok) {
          window.location.reload();
        } else {
          document.getElementById('st').textContent = 'Verification failed. Please reload.';
        }
      } catch (err) {
        document.getElementById('st').textContent = 'Browser crypto unavailable.';
      }
    })();
  </script>
</body>
</html>`;
  }

  // Form timing + honeypot validation (enforced by server.js and reusable in app backends)
  createFormToken() {
    const ts = Date.now().toString();
    return `${ts}.${this.sign(`form:${ts}`)}`;
  }

  isHumanFormSubmission({ formToken, honeypot }, minMs = 2000, maxMs = 1_800_000) {
    if (honeypot && String(honeypot).trim() !== '') return false;
    if (typeof formToken !== 'string' || !formToken.includes('.')) return false;
    const [ts, sig] = formToken.split('.');
    if (!this.safeEqual(sig, this.sign(`form:${ts}`))) return false;
    const elapsed = Date.now() - Number(ts);
    return Number.isFinite(elapsed) && elapsed >= minMs && elapsed <= maxMs;
  }
}
