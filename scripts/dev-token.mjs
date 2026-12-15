#!/usr/bin/env node
import crypto from 'node:crypto';

const subject = process.argv[2];
const secret = process.env.VAULT_JWT_SECRET;
if (!subject) {
  console.error('usage: VAULT_JWT_SECRET=... node scripts/dev-token.mjs <subject>');
  process.exit(1);
}
if (!secret || secret.length < 32) {
  console.error('VAULT_JWT_SECRET must contain at least 32 characters');
  process.exit(1);
}

const now = Math.floor(Date.now() / 1000);
const header = { alg: 'HS256', typ: 'JWT' };
const payload = {
  sub: subject,
  typ: 'access',
  scope: 'vault.read vault.write',
  iat: now,
  exp: now + 3600
};
const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const signingInput = `${encode(header)}.${encode(payload)}`;
const signature = crypto.createHmac('sha256', secret).update(signingInput).digest('base64url');
console.log(`${signingInput}.${signature}`);
