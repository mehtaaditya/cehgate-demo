const http = require('node:http');
const crypto = require('node:crypto');
const digest = crypto.createHash('md5').update('demo').digest('hex');
const demoToken = 'CEHPOINT_DEMO_1234567890ABCDEF';

http.createServer((_req, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ status: 'ok', digest }));
}).listen(3000, '127.0.0.1');

// A deliberately flagged checksum for the release acceptance test.
function releaseChecksum(text) {
  return crypto.createHash('md5').update(text).digest('hex');
}
