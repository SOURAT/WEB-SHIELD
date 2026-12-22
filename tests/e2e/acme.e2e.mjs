import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http'; import crypto from 'node:crypto';
import { startMockAcme } from './mockAcme.mjs';
// End-to-end helper: runs against a local RFC 8555 CA / real WebSocket servers. Needs the openssl CLI.
// A file:// URL keeps dynamic imports and paths working on Windows as well as Linux/macOS.
const repo = new URL('../../', import.meta.url).href;
const labDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shield-e2e-'));
const caDir = path.join(labDir, 'ca');
fs.mkdirSync(caDir);
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', path.join(caDir, 'ca.key'), '-out', path.join(caDir, 'ca.pem'), '-days', '2', '-subj', '/CN=Lab Test CA'], { stdio: 'ignore' });
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', path.join(labDir, 'ws.key'), '-out', path.join(labDir, 'ws.pem'), '-days', '2', '-subj', '/CN=localhost'], { stdio: 'ignore' });
process.env.E2E_CA_DIR = caDir;
process.chdir(labDir);

const { AcmeManager } = await import(`${repo}modules/acmeClient.js`);
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'acmelab-')); const web = path.join(root, 'web');
// stand-in for the shield's port-80 redirector, serving only the challenge directory
const chal = http.createServer((q, s) => { const f = path.join(web, q.url); fs.existsSync(f) ? (s.writeHead(200), s.end(fs.readFileSync(f))) : (s.writeHead(404), s.end()); });
await new Promise((r) => chal.listen(58080, '127.0.0.1', r));
const line = (ok, n, x = '') => console.log(`${ok ? 'PASS' : 'FAIL'} | ${n} ${x}`);
async function run(name, mock, mutate) {
  const { srv, st } = await startMockAcme({ port: 58081 + Math.floor(Math.random() * 500), challengePort: 58080, ...mock }); const p = srv.address().port;
  const dir = path.join(root, name); const m = new AcmeManager({ domains: ['shield.test', 'www.shield.test'], directoryUrl: `http://127.0.0.1:${p}/directory`, acmeWebroot: web, pollIntervalMs: 100, certPath: `${dir}/c.pem`, keyPath: `${dir}/k.pem` });
  mutate?.(m); let err = null, res = null; try { res = await m.issueOrRenew({ force: true }); } catch (e) { err = e.message; }
  srv.close(); return { m, st, err, res, dir };
}
let r = await run('fast', {});
line(!r.err && r.res?.renewed, 'issues a certificate from a fast CA', r.err ?? '');
line(r.st.log.includes('CSR-SAN-OK') && !r.st.log.includes('CSR-INVALID'), 'hand-built CSR is valid and carries both SAN names');
if (!r.err) { const x = new crypto.X509Certificate(fs.readFileSync(`${r.dir}/c.pem`)); line(x.checkHost('www.shield.test') !== undefined, 'issued cert covers www.shield.test'); line(x.checkPrivateKey(crypto.createPrivateKey(fs.readFileSync(`${r.dir}/k.pem`))), 'key on disk matches cert'); }
r = await run('slow', { delayMs: 4000 }); line(!r.err, 'issues when the CA takes 4s to validate (real CAs do)', r.err ?? '');
r = await run('nonce', { badNonceOnce: true }); line(!r.err, 'recovers from a one-off badNonce', r.err ?? '');
const a = await run('acct', {}); const b = await run('acct', {}); // fresh manager = restart
line(a.m.thumbprint === b.m.thumbprint, 'account key survives restarts (else a new CA account per restart)');
r = await run('evil', {}, (m) => { m.acmeWebroot = web; }); 
process.exit(0);
