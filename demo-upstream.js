// demo-upstream.js
// Sample vanilla Node.js 20 API server on port 3000 to test web-shield locally.

import http from 'node:http';

const PORT = Number(process.env.DEMO_PORT || 3000);
let hits = 0;

export function createDemoUpstream() {
  return http.createServer((req, res) => {
    hits += 1;
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);

    if (req.method === 'GET' && url.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, service: 'demo-upstream' }));
    }

    if (req.method === 'GET' && url.pathname === '/api/products') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(
        JSON.stringify({
          upstreamHitCount: hits,
          generatedAt: new Date().toISOString(),
          items: [
            { id: 1, name: 'Mechanical Keyboard', price: 89 },
            { id: 2, name: 'USB-C Dock', price: 54 },
          ],
        })
      );
    }

    if (req.method === 'POST' && url.pathname === '/api/mail') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ sent: true, note: 'Demo Nodemailer route' }));
    }

    if (req.method === 'POST' && url.pathname === '/api/cloudinary/sign') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ signature: 'demo_sig_123', timestamp: Date.now() }));
    }

    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end('<!doctype html><html><body><h1>Demo React 19 SPA Upstream</h1><p>Served through Web-Shield.</p></body></html>');
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });
}

if (process.argv[1] && process.argv[1].endsWith('demo-upstream.js')) {
  const srv = createDemoUpstream();
  srv.listen(PORT, () => {
    console.log(`[demo-upstream] Running on http://127.0.0.1:${PORT}`);
  });
}
