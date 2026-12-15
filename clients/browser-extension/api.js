import { buildDeviceProofHeaders } from './device.js';

export class VaultApi {
  constructor(baseUrl, token, device = null) {
    this.baseUrl = String(baseUrl || '').replace(/\/$/, '');
    this.token = String(token || '');
    this.device = device;
  }

  async request(method, path, body, options = {}) {
    const bodyText = body ? JSON.stringify(body) : undefined;
    const signed = options.signed !== false && this.device?.deviceId && this.device?.privateKey;
    const proofHeaders = signed
      ? await buildDeviceProofHeaders({
          method,
          path,
          body,
          deviceId: this.device.deviceId,
          privateKey: this.device.privateKey
        })
      : {};
    const response = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${this.token}`,
        ...(body ? { 'Content-Type': 'application/json' } : {}),
        ...proofHeaders
      },
      body: bodyText
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok || payload.code !== 'OK') {
      throw new Error(payload.message || `${method} ${path} failed with HTTP ${response.status}`);
    }
    return payload.data;
  }

  registerDevice(publicKey) {
    return this.request('POST', '/api/v1/public/devices', {
      name: 'YeYing Browser Extension',
      platform: 'browser',
      publicKey,
      publicKeyAlgorithm: 'ed25519'
    }, { signed: false });
  }

  listVaults() {
    return this.request('GET', '/api/v1/public/vaults');
  }

  createVault(nameCiphertext, nameNonce, nameAad) {
    return this.request('POST', '/api/v1/public/vaults', { nameCiphertext, nameNonce, nameAad });
  }

  exportVault(vaultId) {
    return this.request('GET', `/api/v1/public/vaults/${vaultId}/export`);
  }

  putItem(vaultId, itemId, item) {
    return this.request('PUT', `/api/v1/public/vaults/${vaultId}/items/${encodeURIComponent(itemId)}`, item);
  }
}
