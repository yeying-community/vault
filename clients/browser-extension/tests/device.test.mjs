import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDeviceProofHeaders,
  exportDevicePublicKey,
  generateDeviceKeyPair
} from '../device.js';

function fromBase64Url(value) {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

test('builds a verifiable Ed25519 device proof', async () => {
  const keyPair = await generateDeviceKeyPair();
  const publicKey = await exportDevicePublicKey(keyPair);
  const body = { itemType: 'login' };
  const headers = await buildDeviceProofHeaders({
    method: 'POST',
    path: '/api/v1/public/vaults/v1/items/item-1',
    body,
    deviceId: 'device-1',
    privateKey: keyPair.privateKey
  });
  const bodyText = JSON.stringify(body);
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(bodyText));
  let binary = '';
  for (const byte of new Uint8Array(digest)) binary += String.fromCharCode(byte);
  const bodyHash = btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const canonical = `POST\n/api/v1/public/vaults/v1/items/item-1\n${headers['x-vault-timestamp']}\n${headers['x-vault-nonce']}\n${bodyHash}`;
  const verifyKey = await crypto.subtle.importKey(
    'raw',
    fromBase64Url(publicKey),
    { name: 'Ed25519' },
    false,
    ['verify']
  );
  const valid = await crypto.subtle.verify(
    { name: 'Ed25519' },
    verifyKey,
    fromBase64Url(headers['x-vault-signature']),
    new TextEncoder().encode(canonical)
  );
  assert.equal(valid, true);
});
