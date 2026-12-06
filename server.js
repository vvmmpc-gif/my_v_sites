// Простой статический сервер для предпросмотра сайта.
// Принимает --host и --port из командной строки, по умолчанию 127.0.0.1:7100.
const http = require('http');
const fs = require('fs');
const path = require('path');

const args = process.argv.slice(2);
function arg(name, dflt) {
  const i = args.indexOf('--' + name);
  if (i !== -1 && args[i + 1]) return args[i + 1];
  const eq = args.find(a => a.startsWith('--' + name + '='));
  if (eq) return eq.split('=')[1];
  return dflt;
}
const HOST = arg('host', '127.0.0.1');
const PORT = parseInt(arg('port', '7100'), 10);
const ROOT = path.normalize(__dirname);

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
  '.png': 'image/png', '.webp': 'image/webp',
  '.svg': 'image/svg+xml', '.ico': 'image/x-icon',
  '.woff': 'font/woff', '.woff2': 'font/woff2',
  '.mp4': 'video/mp4'
};

// Безопасность: не даём необработанным ошибкам ронять процесс (DoS-защита).
process.on('uncaughtException', (err) => {
  console.error('Необработанная ошибка (сервер продолжает работу):', err.message);
});
process.on('unhandledRejection', (reason) => {
  console.error('Необработанный rejection:', reason);
});

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy':
    "default-src 'self'; " +
    "script-src 'unsafe-inline'; " +
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
    "font-src 'self' https://fonts.gstatic.com; " +
    "img-src 'self' data:; " +
    "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
};

http.createServer((req, res) => {
  try {
    // Безопасный разбор URL: некорректный экранированный запрос -> 400, а не падение.
    let urlPath;
    try {
      urlPath = decodeURIComponent(req.url.split('?')[0]);
    } catch {
      res.writeHead(400, SECURITY_HEADERS); res.end('Bad request'); return;
    }
    // Null-байт в пути -> 400 (иначе fs бросит синхронную ошибку).
    if (urlPath.includes('\0')) {
      res.writeHead(400, SECURITY_HEADERS); res.end('Bad request'); return;
    }
    if (urlPath === '/') urlPath = '/index.html';
    const filePath = path.normalize(path.join(ROOT, urlPath));
    // Защита от path traversal: итоговый путь обязан оставаться внутри ROOT.
    const rel = path.relative(ROOT, filePath);
    if (rel.startsWith('..') || path.isAbsolute(rel)) {
      res.writeHead(403, SECURITY_HEADERS); res.end('Forbidden'); return;
    }
    fs.readFile(filePath, (err, data) => {
      if (err) { res.writeHead(404, SECURITY_HEADERS); res.end('Not found'); return; }
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': MIME[path.extname(filePath).toLowerCase()] || 'application/octet-stream'
      });
      res.end(data);
    });
  } catch (err) {
    // Любая непредвиденная ошибка обработки -> 500, процесс продолжает работать.
    try { res.writeHead(500, SECURITY_HEADERS); res.end('Internal error'); }
    catch { /* соединение уже закрыто */ }
    console.error('Ошибка обработки запроса:', err.message);
  }
}).listen(PORT, HOST, () => {
  console.log(`Сайт стилиста: http://${HOST}:${PORT}/`);
});
