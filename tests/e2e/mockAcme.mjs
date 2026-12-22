// Minimal local RFC 8555 CA for testing. Signs with openssl. Options: DELAY_MS (validation latency), BAD_NONCE_ONCE.
import http from 'node:http'; import crypto from 'node:crypto'; import fs from 'node:fs'; import { execFileSync } from 'node:child_process';
const b64u = (s) => Buffer.from(s, 'base64url');
export function startMockAcme({ port, challengePort, delayMs = 0, badNonceOnce = false, dir = process.env.E2E_CA_DIR } = {}) {
  const base = `http://127.0.0.1:${port}`; const st = { accounts: new Set(), orders: {}, authz: {}, nonces: new Set(), log: [], badSent: false };
  const nonce = () => { const n = crypto.randomBytes(12).toString('base64url'); st.nonces.add(n); return n; };
  const srv = http.createServer((req, res) => {
    let body = ''; req.on('data', (d) => (body += d)); req.on('end', async () => {
      const send = (code, obj, h = {}) => { res.writeHead(code, { 'content-type': typeof obj === 'string' ? 'application/pem-certificate-chain' : 'application/json', 'replay-nonce': nonce(), ...h }); res.end(typeof obj === 'string' ? obj : JSON.stringify(obj)); };
      if (req.url === '/directory') return send(200, { newNonce: `${base}/nonce`, newAccount: `${base}/acct`, newOrder: `${base}/order` });
      if (req.url === '/nonce') return send(200, {});
      const j = JSON.parse(body); const prot = JSON.parse(b64u(j.protected)); const payload = j.payload ? JSON.parse(b64u(j.payload)) : null;
      st.log.push(req.url);
      if (!st.nonces.delete(prot.nonce)) return send(400, { type: 'urn:ietf:params:acme:error:badNonce', detail: 'bad nonce' });
      if (badNonceOnce && !st.badSent && req.url === '/order') { st.badSent = true; return send(400, { type: 'urn:ietf:params:acme:error:badNonce' }); }
      let jwk = prot.jwk; if (!jwk) { if (!st.accounts.has(prot.kid)) return send(401, { type: 'unauthorized' }); }
      const key = jwk ? crypto.createPublicKey({ key: jwk, format: 'jwk' }) : st.keys[prot.kid];
      if (!crypto.verify('sha256', Buffer.from(`${j.protected}.${j.payload}`), { key, dsaEncoding: 'ieee-p1363' }, b64u(j.signature))) return send(403, { type: 'badSignature' });
      st.keys ??= {};
      if (req.url === '/acct') { const kid = `${base}/acct/${crypto.createHash('sha1').update(JSON.stringify(jwk)).digest('hex').slice(0, 8)}`; st.accounts.add(kid); st.keys[kid] = key; st.thumb = crypto.createHash('sha256').update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest('base64url'); return send(201, { status: 'valid' }, { location: kid }); }
      if (req.url === '/order') { const id = crypto.randomBytes(4).toString('hex'); const token = crypto.randomBytes(16).toString('base64url');
        st.orders[id] = { ids: payload.identifiers, status: 'pending', token, startedAt: 0 }; st.authz[id] = id;
        return send(201, { status: 'pending', authorizations: [`${base}/authz/${id}`], finalize: `${base}/fin/${id}` }, { location: `${base}/order/${id}` }); }
      const id = req.url.split('/').pop(); const o = st.orders[id];
      if (req.url.startsWith('/chal/')) { o.startedAt = Date.now(); o.validating = (async () => {
        await new Promise((r) => setTimeout(r, delayMs));
        const r = await fetch(`http://127.0.0.1:${challengePort}/.well-known/acme-challenge/${o.token}`, { headers: { host: o.ids[0].value } }).then((x) => x.text()).catch(() => '');
        o.status = r === `${o.token}.${st.thumb}` ? 'valid' : 'invalid'; st.log.push(`validated:${o.status}`); })(); return send(200, { status: 'pending' }); }
      if (req.url.startsWith('/authz/')) return send(200, { status: o.status, challenges: [{ type: 'http-01', url: `${base}/chal/${id}`, token: o.token }] });
      if (req.url.startsWith('/fin/')) { if (o.status !== 'valid') return send(403, { type: 'urn:ietf:params:acme:error:orderNotReady' });
        const csr = `${dir}/${id}.csr`; fs.writeFileSync(csr, Buffer.from(payload.csr, 'base64url'));
        try { execFileSync('openssl', ['req', '-inform', 'DER', '-in', csr, '-verify', '-noout'], { stdio: 'pipe' }); } catch (e) { st.log.push('CSR-INVALID'); return send(400, { type: 'badCSR' }); }
        const san = o.ids.map((i) => `DNS:${i.value}`).join(','); fs.writeFileSync(`${dir}/${id}.ext`, `subjectAltName=${san}\n`);
        execFileSync('openssl', ['x509', '-req', '-inform', 'DER', '-in', csr, '-CA', `${dir}/ca.pem`, '-CAkey', `${dir}/ca.key`, '-CAcreateserial', '-days', '60', '-out', `${dir}/${id}.pem`, '-extfile', `${dir}/${id}.ext`], { stdio: 'pipe' }).toString();
        const csrOk = execFileSync('openssl', ['req', '-inform', 'DER', '-in', csr, '-noout', '-text']).toString(); st.log.push(csrOk.includes(`DNS:${o.ids[0].value}`) ? 'CSR-SAN-OK' : 'CSR-SAN-MISSING');
        o.status = 'issued'; return send(200, { status: 'valid', certificate: `${base}/cert/${id}` }); }
      if (req.url.startsWith('/order/')) return send(200, { status: o.status === 'issued' ? 'valid' : 'pending', certificate: `${base}/cert/${id}` });
      if (req.url.startsWith('/cert/')) return send(200, fs.readFileSync(`${dir}/${id}.pem`, 'utf8') + fs.readFileSync(`${dir}/ca.pem`, 'utf8'));
      send(404, {});
    });
  });
  return new Promise((r) => srv.listen(port, '127.0.0.1', () => r({ srv, st })));
}
