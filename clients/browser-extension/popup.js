import { VaultApi } from './api.js';
import { decryptSecret, deriveNameKey, deriveVaultKey, encryptSecret } from './crypto.js';
import {
  exportDevicePublicKey,
  generateDeviceKeyPair
} from './device.js';
import { clearDevice, loadDevice, saveDevice } from './device-store.js';

const $ = (id) => document.getElementById(id);
let vaultKey = null;
let currentVaultId = '';
let currentItems = [];
let currentKeyEpoch = 1;

function setStatus(message, error = false) {
  const status = $('status');
  status.textContent = message;
  status.style.color = error ? '#c53030' : '#315efb';
}

async function storageGet() {
  return new Promise((resolve) => chrome.storage.local.get(['apiUrl', 'token', 'vaultId'], resolve));
}

async function storageSet(value) {
  return new Promise((resolve) => chrome.storage.local.set(value, resolve));
}

async function getApi() {
  const settings = await storageGet();
  const baseUrl = $('apiUrl').value.trim();
  const token = $('token').value.trim();
  const stored = await loadDevice();
  if (stored?.deviceId && stored?.privateKey) {
    return new VaultApi(baseUrl, token, {
      deviceId: stored.deviceId,
      privateKey: stored.privateKey
    });
  }

  const unsignedApi = new VaultApi(baseUrl, token);
  const keyPair = await generateDeviceKeyPair();
  const publicKey = await exportDevicePublicKey(keyPair);
  const device = await unsignedApi.registerDevice(publicKey);
  const privateJwk = await crypto.subtle.exportKey('jwk', keyPair.privateKey);
  const nonExportablePrivateKey = await crypto.subtle.importKey(
    'jwk',
    privateJwk,
    { name: 'Ed25519' },
    false,
    ['sign']
  );
  await saveDevice(device.deviceId, nonExportablePrivateKey);
  setStatus('设备已登记');
  return new VaultApi(baseUrl, token, {
    deviceId: device.deviceId,
    privateKey: nonExportablePrivateKey
  });
}

async function loadSettings() {
  const settings = await storageGet();
  $('apiUrl').value = settings.apiUrl || 'http://127.0.0.1:8200';
  $('token').value = settings.token || '';
  $('vaultId').value = settings.vaultId || '';
}

async function saveSettings() {
  const previous = await storageGet();
  const apiUrl = $('apiUrl').value.trim();
  const changedApi = Boolean(previous.apiUrl && previous.apiUrl !== apiUrl);
  await storageSet({
    apiUrl,
    token: $('token').value.trim(),
    vaultId: $('vaultId').value.trim()
  });
  if (changedApi) await clearDevice();
  setStatus('设置已保存');
}

async function unlock() {
  const vaultId = $('vaultId').value.trim();
  const masterPassword = $('masterPassword').value;
  if (!vaultId) throw new Error('请先填写 vaultId');
  vaultKey = await deriveVaultKey(masterPassword, vaultId);
  currentVaultId = vaultId;
  await storageSet({ vaultId });
  await refreshItems();
}

async function createVault() {
  const masterPassword = $('masterPassword').value;
  const nameKey = await deriveNameKey(masterPassword);
  const encryptedName = await encryptSecret(nameKey, { name: 'YeYing Vault' }, 'vault-name');
  const vault = await (await getApi()).createVault(encryptedName.ciphertext, encryptedName.nonce, encryptedName.aad);
  $('vaultId').value = vault.vaultId;
  currentVaultId = vault.vaultId;
  currentKeyEpoch = vault.keyEpoch || 1;
  vaultKey = await deriveVaultKey(masterPassword, vault.vaultId);
  await storageSet({ vaultId: vault.vaultId });
  await refreshItems();
}

async function refreshItems() {
  const vaultId = $('vaultId').value.trim();
  if (!vaultId) throw new Error('请先填写 vaultId');
  if (!vaultKey) vaultKey = await deriveVaultKey($('masterPassword').value, vaultId);
  const bundle = await (await getApi()).exportVault(vaultId);
  currentVaultId = vaultId;
  currentKeyEpoch = bundle.vault?.keyEpoch || 1;
  currentItems = [];
  for (const item of bundle.items) {
    if (item.deleted || !item.ciphertext) continue;
    try {
      const payload = await decryptSecret(
        vaultKey,
        { ciphertext: item.ciphertext, nonce: item.nonce },
        item.aad || `${vaultId}:${item.itemId}`
      );
      currentItems.push({ ...item, payload });
    } catch {
      currentItems.push({ ...item, payload: null, decryptError: true });
    }
  }
  renderItems();
  setStatus(`已加载 ${currentItems.length} 条`);
}

function renderItems() {
  const container = $('items');
  container.innerHTML = '';
  if (!currentItems.length) {
    container.innerHTML = '<div class="muted">暂无条目</div>';
    return;
  }
  for (const item of currentItems) {
    const row = document.createElement('div');
    row.className = 'item';
    const title = document.createElement('div');
    title.textContent = item.payload ? `${item.payload.origin || '未设置站点'} · ${item.payload.username || ''}` : '无法解密条目';
    const meta = document.createElement('div');
    meta.className = 'muted';
    meta.textContent = `revision ${item.revision}`;
    const fill = document.createElement('button');
    fill.textContent = '填充当前页面';
    fill.className = 'secondary';
    fill.addEventListener('click', async () => {
      if (!item.payload) return setStatus('条目无法解密', true);
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      const tabId = tabs[0]?.id;
      if (!tabId) return setStatus('找不到当前标签页', true);
      chrome.tabs.sendMessage(tabId, {
        type: 'YEYING_VAULT_FILL',
        username: item.payload.username || '',
        password: item.payload.password || ''
      }, (response) => {
        if (chrome.runtime.lastError || !response?.ok) {
          setStatus(response?.error || chrome.runtime.lastError?.message || '填充失败', true);
        } else {
          setStatus('已填充当前页面');
        }
      });
    });
    row.append(title, meta, fill);
    container.appendChild(row);
  }
}

async function saveLogin() {
  const vaultId = $('vaultId').value.trim();
  const masterPassword = $('masterPassword').value;
  if (!vaultId) throw new Error('请先填写 vaultId');
  const itemId = `login-${crypto.randomUUID()}`;
  const key = vaultKey || await deriveVaultKey(masterPassword, vaultId);
  const aad = `${vaultId}:${itemId}`;
  const payload = {
    origin: $('origin').value.trim(),
    username: $('username').value.trim(),
    password: $('password').value,
    updatedAt: new Date().toISOString()
  };
  const encrypted = await encryptSecret(key, payload, aad);
  await (await getApi()).putItem(vaultId, itemId, {
    itemType: 'login',
    ciphertext: encrypted.ciphertext,
    nonce: encrypted.nonce,
    aad: encrypted.aad,
    expectedRevision: 0,
    keyEpoch: currentKeyEpoch
  });
  $('password').value = '';
  await refreshItems();
}

function bind(id, handler) {
  $(id).addEventListener('click', async () => {
    try {
      await handler();
    } catch (error) {
      setStatus(error instanceof Error ? error.message : String(error), true);
    }
  });
}

bind('saveSettings', saveSettings);
bind('unlock', unlock);
bind('createVault', createVault);
bind('refresh', refreshItems);
bind('saveLogin', saveLogin);
loadSettings().catch((error) => setStatus(error.message, true));
