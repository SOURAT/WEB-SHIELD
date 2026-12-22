import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http'; import https from 'node:https';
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

// Fresh install: tls + acme enabled, NO cert on disk. The shield must start, get a cert, and then serve HTTPS.
const { createShieldServer } = await import(`${repo}server.js`);
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bootlab-')); const web = path.join(root, 'web');
const up = http.createServer((q, s) => s.end('hello from app')); await new Promise((r) => up.listen(0, '127.0.0.1', r));
const { srv: ca } = await startMockAcme({ port: 58700, challengePort: 58701 });
let i; try {
  i = await createShieldServer({ env: { SHIELD_STORAGE: 'memory', SHIELD_SECRET: 's'.repeat(32), SHIELD_ADMIN_KEY: 'k'.repeat(32) }, config: {
    upstream: { host: '127.0.0.1', port: up.address().port }, rateLimits: { default: { windowMs: 60000, maxRequests: 100 }, strict: { windowMs: 60000, maxRequests: 5, paths: [] } },
    tls: { enabled: true, certPath: `${root}/c.pem`, keyPath: `${root}/k.pem`, redirectHttpPort: 58701, acmeWebroot: web,
      acme: { enabled: true, domains: ['shield.test'], directoryUrl: 'http://127.0.0.1:58700/directory', pollIntervalMs: 100 } } } });
} catch (e) { console.log('FAIL | server cannot start on a fresh install:', e.message.split('\n')[0]); process.exit(0); }
await new Promise((r) => i.server.listen(58702, '127.0.0.1', r)); await new Promise((r) => i.redirectServer.listen(58701, '127.0.0.1', r));
console.log('PASS | server starts with no certificate on disk');
const ca_pem = fs.readFileSync(path.join(caDir, 'ca.pem'));
const get = () => new Promise((res) => { const r = https.get({ host: '127.0.0.1', port: 58702, path: '/', servername: 'shield.test', ca: ca_pem, agent: false }, (s) => { let t = ''; s.on('data', (d) => (t += d)); s.on('end', () => res(t)); }); r.on('error', (e) => res('ERR ' + e.message)); });
let out = ''; for (let n = 0; n < 40 && out !== 'hello from app'; n++) { await new Promise((r) => setTimeout(r, 250)); out = await get(); }
console.log(`${out === 'hello from app' ? 'PASS' : 'FAIL'} | HTTPS works after automatic first issuance, verified against the CA (${out})`);
const redir = (host) => new Promise((res) => { const r = http.request({ port: 58701, host: '127.0.0.1', path: '/a?b=1', headers: { host }, agent: false }, (x) => { x.resume(); res([x.statusCode, x.headers.location]); }); r.on('error', () => res(['ERR'])); r.end(); });
const good = await redir('shield.test'); const evil = await redir('shield.test@evil.example'); const spaced = await redir('a b');
console.log(`${good[0] === 308 && String(good[1]).startsWith('https://shield.test') ? 'PASS' : 'FAIL'} | HTTP->HTTPS redirect works for a normal host (${good})`);
console.log(`${evil[0] === 400 && spaced[0] === 400 ? 'PASS' : 'FAIL'} | redirect refuses malformed Host headers (${evil[0]},${spaced[0]})`);
process.exit(0);
