# 浏览器扩展

`clients/browser-extension/` 是当前 Vault 的 Manifest V3 客户端 MVP。

## 能力

- master password + vaultId 派生 AES-GCM key
- 创建和读取加密保险库
- 保存登录条目
- 从 `/api/v1/public/vaults/{vaultId}/export` 拉取密文
- 本地解密并填充当前页面的用户名和密码
- 生成 Ed25519 设备密钥并发送设备证明签名

## 使用

1. 启动 Vault。
2. 通过 Node `POST /api/v1/public/auth/vault/token` 或本地开发脚本获取 Vault token。
3. 在 `chrome://extensions` 加载 `clients/browser-extension`。
4. 填写 Vault API、token、vaultId 和 master password。
5. 解锁、保存登录或填充当前页面。

## 安全边界

- master password 不上传、不写入 storage。
- token 暂存在 `chrome.storage.local`；生产版本应改为短时内存 token。
- 设备私钥以非导出 CryptoKey 形式存入 IndexedDB。
- 当前扩展不实现 Passkey 平台认证器、自动保存提示、密码生成、移动端自动填充。
- 移动端系统级自动填充需要独立原生 App。
