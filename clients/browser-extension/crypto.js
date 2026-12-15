const PBKDF2_ITERATIONS = 600_000;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function toBase64Url(bytes) {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(value) {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(value.length / 4) * 4, '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export async function deriveVaultKey(masterPassword, vaultId) {
  if (!masterPassword) throw new Error('master password is required');
  if (!vaultId) throw new Error('vaultId is required');
  const material = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(masterPassword),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: textEncoder.encode(`yeying-vault:${vaultId}`),
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256'
    },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function deriveNameKey(masterPassword) {
  return deriveVaultKey(masterPassword, 'vault-name');
}

export async function encryptSecret(key, value, aad) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = textEncoder.encode(JSON.stringify(value));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: textEncoder.encode(aad || '') },
    key,
    plaintext
  );
  return {
    ciphertext: toBase64Url(ciphertext),
    nonce: toBase64Url(nonce),
    aad: aad || ''
  };
}

export async function decryptSecret(key, payload, aad) {
  const plaintext = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: fromBase64Url(payload.nonce),
      additionalData: textEncoder.encode(aad || '')
    },
    key,
    fromBase64Url(payload.ciphertext)
  );
  return JSON.parse(textDecoder.decode(plaintext));
}
