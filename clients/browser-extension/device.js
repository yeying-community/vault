const textEncoder = new TextEncoder();

function toBase64Url(bytes) {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function sha256Base64Url(value) {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(value));
  return toBase64Url(digest);
}

export async function generateDeviceKeyPair() {
  if (!crypto.subtle) throw new Error('当前浏览器不支持 WebCrypto');
  return crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
}

export async function exportDevicePublicKey(keyPair) {
  const jwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  if (!jwk.x) throw new Error('无法导出 Ed25519 公钥');
  return jwk.x;
}

export async function exportDevicePrivateKeyJwk(privateKey) {
  return crypto.subtle.exportKey('jwk', privateKey);
}

export async function importDevicePrivateKey(jwk) {
  return crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['sign']);
}

export async function buildDeviceProofHeaders({ method, path, body, deviceId, privateKey }) {
  if (!deviceId) throw new Error('deviceId is required');
  if (!privateKey) throw new Error('device private key is required');
  const bodyText = body ? JSON.stringify(body) : '';
  const timestamp = Math.floor(Date.now() / 1000);
  const nonce = crypto.randomUUID();
  const bodyHash = await sha256Base64Url(bodyText);
  const canonical = `${method}\n${path}\n${timestamp}\n${nonce}\n${bodyHash}`;
  const signature = await crypto.subtle.sign(
    { name: 'Ed25519' },
    privateKey,
    textEncoder.encode(canonical)
  );
  return {
    'x-vault-device-id': deviceId,
    'x-vault-timestamp': String(timestamp),
    'x-vault-nonce': nonce,
    'x-vault-signature': toBase64Url(signature)
  };
}
