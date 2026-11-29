/*
 * Test üçün sadə backend. Əsl Grumble backend-i əvəzinə WAF-ı yoxlamaq üçün işlədirəm.
 * Heç bir paket tələb etmir: node test-backend/server.js
 */
const http = require('http');

const PORT = parseInt(process.env.PORT || '5000', 10);
const alerts = [];

function readBody(req, cb) {
  const parts = [];
  req.on('data', (d) => parts.push(d));
  req.on('end', () => cb(Buffer.concat(parts)));
}

function json(res, code, obj) {
  const data = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) });
  res.end(data);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');

  if (req.method === 'POST' && url.pathname === '/internal/waf-alert') {
    return readBody(req, (body) => {
      try {
        const a = JSON.parse(body.toString());
        alerts.push(a);
        console.log('[waf-alert]', a.type, a.ip, a.method, a.uri);
        json(res, 200, { ok: true });
      } catch (e) {
        json(res, 400, { ok: false });
      }
    });
  }

  if (req.method === 'GET' && url.pathname === '/admin/alerts') {
    return json(res, 200, alerts);
  }

  if (url.pathname === '/big') {
    const mb = parseInt(url.searchParams.get('mb') || '1', 10);
    const chunk = Buffer.alloc(1024 * 1024, 'x');
    res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': mb * chunk.length });
    let i = 0;
    const write = () => {
      while (i < mb) {
        i++;
        if (!res.write(chunk)) return res.once('drain', write);
      }
      res.end();
    };
    return write();
  }

  if (url.pathname === '/slow') {
    return setTimeout(() => json(res, 200, { slow: true }), 1500);
  }

  if (url.pathname === '/api/complaints') {
    return readBody(req, (body) => {
      json(res, 200, {
        method: req.method,
        query: Object.fromEntries(url.searchParams),
        bodyBytes: body.length,
        body: body.toString().slice(0, 200),
        xForwardedFor: req.headers['x-forwarded-for'] || null,
        connection: req.headers['connection'] || null,
        expect: req.headers['expect'] || null,
      });
    });
  }

  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('backend isleyir\n');
});

server.listen(PORT, '127.0.0.1', () => console.log('test backend ' + PORT + ' portunda'));
