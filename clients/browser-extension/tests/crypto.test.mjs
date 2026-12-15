import test from 'node:test';
import assert from 'node:assert/strict';
import { deriveVaultKey, decryptSecret, encryptSecret } from '../crypto.js';

test('encrypts and decrypts a credential payload', async () => {
  const key = await deriveVaultKey('correct horse battery staple', 'vault-123');
  const payload = { origin: 'https://example.com', username: 'alice', password: 's3cret' };
  const encrypted = await encryptSecret(key, payload, 'vault-123:item-1');
  const decrypted = await decryptSecret(key, encrypted, 'vault-123:item-1');
  assert.deepEqual(decrypted, payload);
});

test('rejects wrong AAD', async () => {
  const key = await deriveVaultKey('correct horse battery staple', 'vault-123');
  const encrypted = await encryptSecret(key, { password: 'x' }, 'aad-a');
  await assert.rejects(() => decryptSecret(key, encrypted, 'aad-b'));
});
