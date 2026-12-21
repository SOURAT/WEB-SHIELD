// modules/acmeClient.js
// Lightweight, zero-dependency RFC 8555 ACME v2 HTTP-01 certificate issuer & auto-renewer.
// Works with Let's Encrypt production/staging or any local RFC 8555 ACME v2 directory.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';

const LETSENCRYPT_PROD_DIRECTORY = 'https://acme-v02.api.letsencrypt.org/directory';
const LETSENCRYPT_STAGING_DIRECTORY = 'https://acme-staging-v02.api.letsencrypt.org/directory';

function base64url(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function httpJsonRequest(urlStr, { method = 'GET', headers = {}, body = null, rejectUnauthorized = true } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const client = parsed.protocol === 'https:' ? https : http;
    const req = client.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method,
        headers,
        timeout: 15_000,
        ...(parsed.protocol === 'https:' ? { rejectUnauthorized } : {}),
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = text ? JSON.parse(text) : null;
          } catch {
            // non-JSON response (e.g., PEM certificate chain)
          }
          resolve({ status: res.statusCode || 0, headers: res.headers, text, json });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error(`ACME request timeout: ${urlStr}`)));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

// Minimal DER/ASN.1 encoder for an ECDSA PKCS#10 CSR (RFC 2986) with SAN DNS names
function derLen(len) {
  if (len < 128) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function derTag(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}
function derSeq(parts) {
  return derTag(0x30, Buffer.concat(parts));
}
function derSet(parts) {
  return derTag(0x31, Buffer.concat(parts));
}
function derOid(bytes) {
  return derTag(0x06, Buffer.from(bytes));
}
function derBitString(buf) {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function buildCsrDer(domains, privateKey) {
  const pubSpkiDer = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  const cn = domains[0];
  // Subject: CN=<cn>
  const cnAttr = derSeq([derOid([0x55, 0x04, 0x03]), derTag(0x0c, Buffer.from(cn, 'utf8'))]);
  const subject = derSeq([derSet([cnAttr])]);

  // SAN extension (OID 2.5.29.17) inside extensionRequest (OID 1.2.840.113549.1.9.14)
  const sanNames = derSeq(domains.map((d) => derTag(0x82, Buffer.from(d, 'ascii'))));
  const sanExt = derSeq([derOid([0x55, 0x1d, 0x11]), derTag(0x04, sanNames)]);
  const extReq = derSeq([
    derOid([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e]),
    derSet([derSeq([sanExt])]),
  ]);
  const attributes = derTag(0xa0, extReq);

  // CertificationRequestInfo
  const version = derTag(0x02, Buffer.from([0x00]));
  const cri = derSeq([version, subject, pubSpkiDer, attributes]);

  // Sign with ecdsa-with-SHA256 (OID 1.2.840.10045.4.3.2)
  const sig = crypto.sign('sha256', cri, { key: privateKey, dsaEncoding: 'der' });
  const sigAlg = derSeq([derOid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
  return derSeq([cri, sigAlg, derBitString(sig)]);
}

export class AcmeManager {
  constructor({
    domains = [],
    email = '',
    directoryUrl = null,
    staging = false,
    acmeWebroot,
    certPath,
    keyPath,
    renewBeforeDays = 30,
    checkIntervalMs = 12 * 60 * 60_000,
    rejectUnauthorized = true,
    onCertificateRenewed = null,
  } = {}) {
    this.domains = (Array.isArray(domains) ? domains : [domains]).filter(Boolean).map(String);
    this.email = String(email || '');
    this.directoryUrl =
      directoryUrl || (staging ? LETSENCRYPT_STAGING_DIRECTORY : LETSENCRYPT_PROD_DIRECTORY);
    this.acmeWebroot = acmeWebroot ? path.resolve(acmeWebroot) : null;
    this.certPath = certPath ? path.resolve(certPath) : null;
    this.keyPath = keyPath ? path.resolve(keyPath) : null;
    this.renewBeforeDays = Math.max(1, Number(renewBeforeDays) || 30);
    this.checkIntervalMs = Math.max(60_000, Number(checkIntervalMs) || 12 * 60 * 60_000);
    this.rejectUnauthorized = rejectUnauthorized !== false;
    this.onCertificateRenewed = onCertificateRenewed;
    this.timer = null;

    // Ephemeral or loaded ES256 ACME account key
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    this.accountKey = privateKey;
    const jwk = publicKey.export({ format: 'jwk' });
    this.jwk = { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
    this.thumbprint = base64url(
      crypto
        .createHash('sha256')
        .update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))
        .digest()
    );
    this.kid = null;
    this.nonce = null;
  }

  needsRenewal() {
    if (!this.certPath || !this.keyPath) return true;
    if (!fs.existsSync(this.certPath) || !fs.existsSync(this.keyPath)) return true;
    try {
      const x509 = new crypto.X509Certificate(fs.readFileSync(this.certPath));
      const expiresMs = Date.parse(x509.validTo);
      const remainingDays = (expiresMs - Date.now()) / 86_400_000;
      return !Number.isFinite(remainingDays) || remainingDays <= this.renewBeforeDays;
    } catch {
      return true;
    }
  }

  async _signedPost(url, payload, { useJwk = false } = {}) {
    if (!this.nonce && this.directory?.newNonce) {
      const r = await httpJsonRequest(this.directory.newNonce, {
        method: 'HEAD',
        rejectUnauthorized: this.rejectUnauthorized,
      });
      this.nonce = r.headers['replay-nonce'] || null;
    }

    const protectedHeader = {
      alg: 'ES256',
      nonce: this.nonce,
      url,
      ...(useJwk ? { jwk: this.jwk } : { kid: this.kid }),
    };

    const protectedB64 = base64url(JSON.stringify(protectedHeader));
    const payloadB64 = payload === null ? '' : base64url(JSON.stringify(payload));
    const sig = crypto.sign('sha256', Buffer.from(`${protectedB64}.${payloadB64}`), {
      key: this.accountKey,
      dsaEncoding: 'ieee-p1363',
    });

    const res = await httpJsonRequest(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/jose+json' },
      body: JSON.stringify({
        protected: protectedB64,
        payload: payloadB64,
        signature: base64url(sig),
      }),
      rejectUnauthorized: this.rejectUnauthorized,
    });
    if (res.headers['replay-nonce']) this.nonce = res.headers['replay-nonce'];
    return res;
  }

  async issueOrRenew({ force = false } = {}) {
    if (!force && !this.needsRenewal()) return { renewed: false };
    if (this.domains.length === 0) throw new Error('ACME requires at least one domain');
    if (!this.acmeWebroot) throw new Error('ACME HTTP-01 requires acmeWebroot');

    // 1. Fetch ACME directory
    const dirRes = await httpJsonRequest(this.directoryUrl, { rejectUnauthorized: this.rejectUnauthorized });
    if (dirRes.status !== 200 || !dirRes.json) {
      throw new Error(`Failed to fetch ACME directory (${dirRes.status})`);
    }
    this.directory = dirRes.json;

    // 2. Register / locate ACME account
    const acctRes = await this._signedPost(
      this.directory.newAccount,
      {
        termsOfServiceAgreed: true,
        ...(this.email ? { contact: [`mailto:${this.email}`] } : {}),
      },
      { useJwk: true }
    );
    if (acctRes.status < 200 || acctRes.status >= 300) {
      throw new Error(`ACME account registration failed (${acctRes.status})`);
    }
    this.kid = acctRes.headers.location || this.kid;

    // 3. Create new order
    const orderRes = await this._signedPost(this.directory.newOrder, {
      identifiers: this.domains.map((d) => ({ type: 'dns', value: d })),
    });
    if (orderRes.status < 200 || orderRes.status >= 300 || !orderRes.json) {
      throw new Error(`ACME newOrder failed (${orderRes.status})`);
    }
    const orderUrl = orderRes.headers.location;
    let order = orderRes.json;

    // 4. Complete HTTP-01 challenge for each authorization
    const challengeDir = path.join(this.acmeWebroot, '.well-known', 'acme-challenge');
    fs.mkdirSync(challengeDir, { recursive: true });
    const writtenFiles = [];

    try {
      for (const authzUrl of order.authorizations || []) {
        const authzRes = await this._signedPost(authzUrl, null);
        const httpChallenge = (authzRes.json?.challenges || []).find((c) => c.type === 'http-01');
        if (!httpChallenge) throw new Error('ACME server did not offer http-01 challenge');

        const tokenFile = path.join(challengeDir, httpChallenge.token);
        fs.writeFileSync(tokenFile, `${httpChallenge.token}.${this.thumbprint}`, 'utf8');
        writtenFiles.push(tokenFile);

        await this._signedPost(httpChallenge.url, {});

        // Poll authorization until valid
        for (let i = 0; i < 15; i++) {
          const check = await this._signedPost(authzUrl, null);
          if (check.json?.status === 'valid') break;
          if (check.json?.status === 'invalid') throw new Error('ACME HTTP-01 challenge failed validation');
          await new Promise((r) => setTimeout(r, 150));
        }
      }
    } finally {
      for (const f of writtenFiles) {
        try {
          fs.unlinkSync(f);
        } catch {
          // ignore cleanup failure
        }
      }
    }

    // 5. Generate domain key + CSR and finalize order
    const { privateKey: domainKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const csrDer = buildCsrDer(this.domains, domainKey);
    const finRes = await this._signedPost(order.finalize, { csr: base64url(csrDer) });
    if (finRes.status < 200 || finRes.status >= 300) {
      throw new Error(`ACME finalize failed (${finRes.status})`);
    }
    order = finRes.json || order;

    for (let i = 0; i < 15 && !order.certificate && orderUrl; i++) {
      const poll = await this._signedPost(orderUrl, null);
      if (poll.json) order = poll.json;
      if (order.certificate) break;
      await new Promise((r) => setTimeout(r, 150));
    }

    if (!order.certificate) throw new Error('ACME order did not yield a certificate URL');

    // 6. Download certificate PEM chain & write atomically
    const certRes = await this._signedPost(order.certificate, null);
    if (certRes.status !== 200 || !certRes.text.includes('BEGIN CERTIFICATE')) {
      throw new Error(`ACME certificate download failed (${certRes.status})`);
    }

    const keyPem = domainKey.export({ type: 'pkcs8', format: 'pem' });
    const certPem = certRes.text;

    if (this.certPath && this.keyPath) {
      fs.mkdirSync(path.dirname(this.certPath), { recursive: true });
      fs.mkdirSync(path.dirname(this.keyPath), { recursive: true });
      fs.writeFileSync(this.keyPath, keyPem, { mode: 0o600 });
      fs.writeFileSync(this.certPath, certPem, { mode: 0o644 });
    }

    if (typeof this.onCertificateRenewed === 'function') {
      await this.onCertificateRenewed({ cert: certPem, key: keyPem });
    }

    return { renewed: true, cert: certPem, key: keyPem };
  }

  start() {
    if (this.timer) return;
    this.timer = setInterval(() => {
      this.issueOrRenew().catch((err) => console.error('[web-shield] ACME renewal failed:', err.message));
    }, this.checkIntervalMs);
    if (this.timer.unref) this.timer.unref();
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
}
