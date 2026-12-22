import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http'; import https from 'node:https'; import crypto from 'node:crypto'; import net from 'node:net';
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

const { createShieldServer } = await import(`${repo}server.js`);
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
function wsServer(srv) { srv.on('upgrade', (req, sock) => { sock.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${crypto.createHash('sha1').update(req.headers['sec-websocket-key'] + GUID).digest('base64')}\r\n\r\n`);
  sock.on('data', (d) => { const len = d[1] & 127, m = d.subarray(2, 6), pl = Buffer.from(d.subarray(6, 6 + len).map((b, i) => b ^ m[i % 4])); sock.write(Buffer.concat([Buffer.from([0x81, pl.length + 5]), Buffer.from('echo:'), pl])); }); sock.on('error', () => {}); }); return srv; }
const plain = wsServer(http.createServer((q, s) => s.end('plain http'))); await new Promise((r) => plain.listen(0, '127.0.0.1', r));
const tlsb = wsServer(https.createServer({ key: fs.readFileSync('ws.key'), cert: fs.readFileSync('ws.pem') }, (q, s) => s.end('tls http'))); await new Promise((r) => tlsb.listen(0, '127.0.0.1', r));
const nows = http.createServer((q, s) => s.end('not a websocket server')); await new Promise((r) => nows.listen(0, '127.0.0.1', r));
const env = { SHIELD_STORAGE: 'memory', SHIELD_SECRET: 's'.repeat(32), SHIELD_ADMIN_KEY: 'k'.repeat(32) };
const mk = async (upstream, websocket = {}) => { const i = await createShieldServer({ env, config: { upstream, websocket, rateLimits: { default: { windowMs: 60000, maxRequests: 1000 }, strict: { windowMs: 60000, maxRequests: 5, paths: [] } } } }); await new Promise((r) => i.server.listen(0, '127.0.0.1', r)); return i; };
const line = (ok, n, x = '') => console.log(`${ok ? 'PASS' : 'FAIL'} | ${n} ${x}`);
const open = (port, { origin, send = 'hi' } = {}) => new Promise((res) => { const c = net.connect(port, '127.0.0.1'); let buf = Buffer.alloc(0); const t = setTimeout(() => { c.destroy(); res({ status: 'timeout', echo: '' }); }, 2000);
  c.write(`GET /socket HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\n${origin ? `Origin: ${origin}\r\n` : ''}\r\n`);
  c.on('data', (d) => { buf = Buffer.concat([buf, d]); const txt = buf.toString('latin1'); if (txt.startsWith('HTTP/1.1 101') && !c._sent && txt.includes('\r\n\r\n')) { c._sent = true; const m = crypto.randomBytes(4), pl = Buffer.from(send); c.write(Buffer.concat([Buffer.from([0x81, 0x80 | pl.length]), m, Buffer.from(pl.map((b, i) => b ^ m[i % 4]))])); }
    if (txt.includes('echo:') || (/^HTTP\/1.1 [^1]/.test(txt) && txt.includes('\r\n\r\n'))) { clearTimeout(t); c.destroy(); res({ status: Number(txt.slice(9, 12)), echo: txt.includes('echo:' + send) ? 'echo ok' : '' }); } });
  c.on('error', () => {}); c.on('close', () => { clearTimeout(t); res({ status: 'closed', echo: '' }); }); });
let i = await mk({ host: '127.0.0.1', port: plain.address().port }); let r = await open(i.server.address().port);
line(r.status === 101 && r.echo === 'echo ok', 'WebSocket message round-trips through the shield (ws://)', JSON.stringify(r)); await i.close();
i = await mk({ host: '127.0.0.1', port: tlsb.address().port, protocol: 'https', rejectUnauthorized: false }); r = await open(i.server.address().port);
line(r.status === 101 && r.echo === 'echo ok', 'WebSocket round-trips to an https backend (wss upstream, self-signed + rejectUnauthorized:false)', JSON.stringify(r)); await i.close();
i = await mk({ host: '127.0.0.1', port: tlsb.address().port, protocol: 'https' }); r = await open(i.server.address().port);
line(r.status !== 101, 'self-signed https backend is rejected when rejectUnauthorized is on', JSON.stringify(r)); await i.close();
i = await mk({ host: '127.0.0.1', port: nows.address().port }); r = await open(i.server.address().port);
line(r.status !== 101 && r.status !== 'timeout', 'backend that ignores Upgrade is refused, not tunnelled', JSON.stringify(r)); await i.close();
i = await mk({ host: '127.0.0.1', port: plain.address().port }, { allowedOrigins: ['https://good.test'] });
let bad = await open(i.server.address().port, { origin: 'https://evil.test' }); let good = await open(i.server.address().port, { origin: 'https://good.test' });
line(bad.status === 403 && good.status === 101, 'cross-site WebSocket hijack blocked by Origin check', `evil=${bad.status} good=${good.status}`); await i.close();
i = await mk({ host: '127.0.0.1', port: plain.address().port }, { maxPerIp: 2 }); const socks = []; const hold = () => new Promise((res) => { const c = net.connect(i.server.address().port, '127.0.0.1'); c.on('error', () => {}); let d = ''; c.on('data', (x) => { d += x; if (d.includes('\r\n\r\n')) res(Number(d.slice(9, 12))); }); socks.push(c);
  c.write(`GET /s HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\n\r\n`); });
const codes = []; for (let n = 0; n < 4; n++) codes.push(await hold()); socks.forEach((c) => c.destroy());
line(codes.filter((c) => c === 101).length === 2 && codes.includes(429), 'per-IP WebSocket cap enforced', `(${codes})`); await i.close();
process.exit(0);
