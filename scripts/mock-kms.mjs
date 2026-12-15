#!/usr/bin/env node
import crypto from 'node:crypto';
import http from 'node:http';

const port = Number(process.env.VAULT_MOCK_KMS_PORT || 8300);
const activeVersion = Number(process.env.VAULT_MOCK_KMS_ACTIVE_VERSION || 1);
let keys;
if (process.env.VAULT_MOCK_KMS_KEYS) {
  keys = JSON.parse(process.env.VAULT_MOCK_KMS_KEYS);
} else {
  keys = {
    [String(activeVersion)]: crypto.randomBytes(32).toString('base64url')
  };
}

const server = http.createServer((req, res) => {
  if (req.method !== 'POST' || req.url !== '/api/v1/internal/kms/keys:unwrap') {
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'not found' }));
    return;
  }
  let raw = '';
  req.on('data', (chunk) => { raw += chunk; });
  req.on('end', () => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ activeVersion, keys }));
  });
});

server.listen(port, '127.0.0.1', () => {
  console.log(`mock KMS listening on http://127.0.0.1:${port}/api/v1/internal/kms/keys:unwrap`);
  console.log(`active version: ${activeVersion}, key versions: ${Object.keys(keys).join(',')}`);
});
