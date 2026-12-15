# YeYing Vault Browser Extension MVP

这是一个 Manifest V3 浏览器扩展骨架，验证 Vault 客户端的核心闭环：

- 本地用 master password + vaultId 派生 AES-GCM key。
- 通过 Vault API 保存和读取客户端密文。
- 从 `/api/v1/public/vaults/{vaultId}/export` 拉取条目并在本地解密。
- 将用户名/密码填充到当前页面。
- 自动生成 Ed25519 设备密钥并登记 Vault 设备。
- 对 API 请求生成设备证明头，支持服务端 `VAULT_REQUIRE_DEVICE_PROOF=true`。
- Passkey 条目可以以 `itemType=passkey` 的客户端密文形式保存；本扩展目前不实现浏览器平台 Passkey provider。

## 使用

1. 在 Chrome/Edge 打开 `chrome://extensions`。
2. 开启开发者模式，选择“加载已解压的扩展程序”。
3. 选择本目录。
4. 在 popup 中填写 Vault API 地址、Node 签发的 Vault token、vaultId 和 master password。
5. 点击“解锁保险库”，然后保存登录或填充当前页面。

## 安全边界

- master password 不写入 chrome.storage，也不发送给 Vault。
- token 暂存在 `chrome.storage.local`，生产版本应改为短时内存 token。
- 设备私钥以非导出 CryptoKey 形式存入 IndexedDB，不再保存可导出的 JWK。
- 当前 PBKDF2 迭代次数为 600000，使用 vaultId 作为 salt。
- 当前没有实现 Passkey platform authenticator、自动保存提示、密码生成、共享 UI 和移动端自动填充。
