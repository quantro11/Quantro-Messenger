// Isolated benchmark of the real health handler. No external backend or credentials.
import http from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import health from '../api/health.js';

const server = http.createServer((req, res) => {
  if (req.method !== 'GET' || req.url !== '/api/health') {
    res.writeHead(404).end();
    return;
  }
  req.query = {};
  res.status = code => { res.statusCode = code; return res; };
  res.json = body => res.end(JSON.stringify(body));
  health(req, res);
});
await new Promise((resolve, reject) => {
  server.on('error', reject);
  server.listen(0, '127.0.0.1', resolve);
});
try {
  const child = spawn(process.execPath, [
    fileURLToPath(new URL('./load-test.mjs', import.meta.url)),
    'http://127.0.0.1:' + server.address().port, '10', '100',
  ], { stdio: 'inherit' });
  await new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('exit', code => code === 0 ? resolve() : reject(new Error('Loopback benchmark failed')));
  });
} finally {
  server.close();
}
