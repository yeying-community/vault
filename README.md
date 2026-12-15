# YeYing Vault

YeYing Vault 是独立的 Rust 加密保险库服务，为社区密码管理器提供**密文同步、设备签名、分享密钥信封、恢复密钥信封和审计控制面**。

本仓库包含 Vault 服务和浏览器扩展。服务通过 `scripts/package.sh` 独立发布为 `vault-service`，部署步骤见[部署与运维](docs/operations/部署.md)。[YeYing Node](https://github.com/yeying-community/node) 提供短期访问令牌和验签公钥。

> 状态：基础后端 MVP。尚未达到生产密码管理器的安全要求，正式上线前必须完成独立安全审计、客户端端到端加密、浏览器扩展/移动端自动填充和 Passkey 平台集成。

## 目录说明

```text
vault/
├── crates/vault-core/              # 领域模型、信封加密、key ring
├── crates/vault-server/            # HTTP API、认证、同步、分享、恢复、KMS
├── migrations/                     # PostgreSQL migration
├── scripts/                        # starter、health、test、package、upgrade
├── clients/browser-extension/      # Manifest V3 客户端 MVP
├── docs/                           # 核心概念、部署、客户端和 OpenAPI 文档
├── .env.example                    # 本地配置模板
├── openapi.yaml                    # OpenAPI 3.1 契约
└── README.md
```

## 本地环境要求

- Rust stable 1.85+
- PostgreSQL 16+
- Chrome/Edge（浏览器扩展调试）
- `curl`、`python3`（健康检查和 smoke 脚本）

## 边界

Vault 服务负责：

- 用户加密保险库与条目的密文存储
- 设备注册、撤销、Ed25519 公钥登记和请求签名验证
- 基于 `serverSeq` 的增量变更同步
- 基于 `expectedRevision` 的乐观并发冲突检测
- 分享密钥信封与只读/可写权限控制
- 恢复密钥信封
- 服务端信封加密
- 审计事件和基础账号隔离
- 验证 Node 签发的短期访问令牌

Vault 服务不负责：

- 保存用户主密码
- 解密用户密码或条目明文
- 密码生成、自动填充、浏览器扩展
- Passkey 认证器实现
- 服务端明文搜索
- 代替 Node 成为社区身份提供方

推荐部署关系：

```text
浏览器扩展 / 移动 App / 桌面客户端
        │  客户端端到端加密，只上传密文
        ▼
yeying-vault (Rust, 本目录)
        │
        ├── PostgreSQL：账号、设备、保险库、条目、分享、恢复、审计
        └── 服务端主密钥：对已加密客户端密文再做信封加密
        ▲
        │ Bearer JWT
        │
      Node IdP
```

## API

所有业务接口都要求 `Authorization: Bearer <JWT>`。

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/health/live` | 进程存活检查 |
| `GET` | `/health/ready` | PostgreSQL 就绪检查 |
| `GET` | `/api/v1/public/devices` | 当前主体的设备列表 |
| `POST` | `/api/v1/public/devices` | 登记设备公钥 |
| `DELETE` | `/api/v1/public/devices/{deviceId}` | 撤销设备 |
| `GET` | `/api/v1/public/vaults` | 当前主体拥有或已接受的保险库 |
| `POST` | `/api/v1/public/vaults` | 创建保险库 |
| `GET` | `/api/v1/public/vaults/{vaultId}` | 读取保险库元数据 |
| `DELETE` | `/api/v1/public/vaults/{vaultId}` | 软删除保险库，仅 owner |
| `PUT` | `/api/v1/public/vaults/{vaultId}/items/{itemId}` | 创建或更新加密条目 |
| `GET` | `/api/v1/public/vaults/{vaultId}/items/{itemId}` | 读取加密条目 |
| `DELETE` | `/api/v1/public/vaults/{vaultId}/items/{itemId}?expectedRevision=N` | 删除条目并生成墓碑 |
| `GET` | `/api/v1/public/vaults/{vaultId}/changes?since=N&limit=M` | 增量拉取变更 |
| `GET` | `/api/v1/public/vaults/{vaultId}/export` | 导出客户端加密保险库包 |
| `POST` | `/api/v1/public/vaults/{vaultId}/rotations` | 推进保险库 key epoch 并更新分享/恢复信封 |
| `POST` | `/api/v1/public/vaults/{vaultId}/shares` | owner 创建分享密钥信封 |
| `GET` | `/api/v1/public/vaults/{vaultId}/shares` | owner 查看保险库分享 |
| `DELETE` | `/api/v1/public/vaults/{vaultId}/shares/{shareId}` | owner 撤销分享 |
| `GET` | `/api/v1/public/shares` | 当前主体收到的分享 |
| `GET` | `/api/v1/public/shares/{shareId}` | 查看单条分享 |
| `POST` | `/api/v1/public/shares/{shareId}/acceptances` | 接收方接受分享 |
| `PUT` | `/api/v1/public/vaults/{vaultId}/recovery` | owner 写入或更新恢复密钥信封 |
| `GET` | `/api/v1/public/vaults/{vaultId}/recovery` | owner 读取恢复密钥信封 |
| `DELETE` | `/api/v1/public/vaults/{vaultId}/recovery` | owner 删除恢复密钥信封 |
| `GET` | `/api/v1/public/openapi` | OpenAPI 3.1 规范 |

### 条目写入语义

`PUT` 请求示例：

```json
{
  "itemType": "login",
  "ciphertext": "客户端 AEAD 密文",
  "nonce": "客户端 nonce",
  "aad": "客户端 AAD",
  "expectedRevision": 0
}
```

- `expectedRevision=0` 表示创建。
- 更新时必须提交当前 revision，否则返回 `409`。
- 冲突响应会返回 `currentRevision` 和 `currentServerSeq`。
- `ciphertext` 是客户端已经加密后的密文；Vault 服务不会尝试解密。
- `itemType` 当前作为非敏感元数据保存。后续可以将类型也移入客户端密文。

### 同步语义

`GET /api/v1/public/vaults/{vaultId}/changes?since=N` 返回 `serverSeq > N` 的变更，包括删除墓碑：

```json
{
  "code": "OK",
  "message": "ok",
  "data": {
    "changes": [
      {
        "itemId": "item-1",
        "itemType": "login",
        "ciphertext": "客户端密文",
        "nonce": "客户端 nonce",
        "aad": "客户端 AAD",
        "revision": 2,
        "serverSeq": 42,
        "deleted": false,
        "createdAt": "2026-12-04T00:00:00Z",
        "updatedAt": "2026-12-04T00:00:00Z"
      }
    ],
    "nextCursor": 42,
    "hasMore": false
  },
  "timestamp": 0
}
```

客户端应保存 `nextCursor`，下次请求使用 `since=nextCursor`。

### 分享语义

- owner 使用接收方公钥封装保险库密钥，生成 `envelopeCiphertext`。
- Vault 只保存该密钥信封，不能解封。
- 分享初始状态为 `pending`，接收方调用 `accept` 后变为 `active`。
- `permission=read`：可读取保险库、条目和变更，不能写入。
- `permission=write`：可读取和写入条目。
- 撤销分享立即生效；接收方后续访问返回 `404`。
- 保险库列表中的 `access` 字段表示 `owner`、`read` 或 `write`。

创建分享示例：

```json
{
  "recipientSubject": "did:yeying:wid_recipient",
  "permission": "read",
  "envelopeCiphertext": "接收方公钥加密后的保险库密钥",
  "envelopeNonce": "客户端 nonce",
  "envelopeAad": "客户端 AAD"
}
```

### 恢复语义

- owner 将恢复密钥封装的保险库密钥作为 `envelopeCiphertext` 上传。
- Vault 只保存恢复信封，不持有恢复密钥。
- 当前恢复信封只允许 owner 读取；后续接入 Node 身份恢复授权后，可增加短期 `vault.recovery` scope。
- 恢复流程必须由客户端解密并验证，Vault 不提供明文恢复接口。

### 设备请求签名与防重放

设备注册时 `publicKey` 必须是 32 字节 Ed25519 公钥的 URL-safe base64，`publicKeyAlgorithm` 当前只支持 `ed25519`。

开启强制设备证明：

```dotenv
VAULT_REQUIRE_DEVICE_PROOF=true
VAULT_DEVICE_PROOF_SKEW_SECONDS=300
```

请求头：

```text
Authorization: Bearer <JWT>
X-Vault-Device-Id: <deviceId>
X-Vault-Timestamp: <unix seconds>
X-Vault-Nonce: <至少16字符的随机值>
X-Vault-Signature: <Ed25519 signature, URL-safe base64>
```

签名原文：

```text
METHOD
PATH_AND_QUERY
TIMESTAMP
NONCE
BASE64URL(SHA256(request_body))
```

其中：

- `METHOD` 是 HTTP 方法，例如 `GET`、`POST`。
- `PATH_AND_QUERY` 包含路径和查询参数。
- `TIMESTAMP` 与当前时间偏差不得超过配置的 skew。
- `NONCE` 会写入 `vault_device_nonces`，重复使用会被拒绝。
- `request_body` 是原始请求体字节；GET 使用空字节串。
- 首个设备注册允许通过 access token 完成 bootstrap；已有设备后，注册新设备也要求设备签名。
- `VAULT_REQUIRE_DEVICE_PROOF=false` 时仍可兼容无签名的开发/迁移流量；如果请求携带任一设备证明头，则仍会校验。

### 保险库 key epoch 轮换

分享撤销或成员变更后，客户端应生成新的保险库密钥并调用：

```http
POST /api/v1/public/vaults/{vaultId}/rotations
```

```json
{
  "keyEpoch": 2,
  "shares": [
    {
      "shareId": "share-uuid",
      "envelopeCiphertext": "新保险库密钥的接收方公钥信封",
      "envelopeNonce": "client nonce",
      "envelopeAad": "client aad"
    }
  ],
  "recoveryEnvelope": {
    "envelopeCiphertext": "新保险库密钥的恢复密钥信封",
    "envelopeNonce": "client nonce",
    "envelopeAad": "client aad"
  }
}
```

规则：

- `keyEpoch` 必须严格等于当前 epoch + 1。
- 所有非撤销分享必须提供新信封；缺少任何一个会被拒绝。
- 如果已配置恢复信封，必须同时提供新的恢复信封。
- 客户端随后用新保险库密钥重新加密条目，并通过 `PUT item` 写入 `keyEpoch`。
- 服务端只校验和执行元数据推进，不持有保险库密钥，也不执行重加密。
- `GET /api/v1/public/vaults/{vaultId}/export` 可导出当前加密条目；Passkey 作为 `itemType=passkey` 的客户端密文条目导入导出，服务端不解析 Passkey 私钥。

### 限流与配额

```dotenv
VAULT_RATE_LIMIT_PER_MINUTE=600
VAULT_RATE_LIMIT_BURST=60
VAULT_MAX_VAULTS_PER_SUBJECT=100
VAULT_MAX_ITEMS_PER_VAULT=10000
```

- 限流按 JWT subject 的内存令牌桶执行，返回 `429 TOO_MANY_REQUESTS`。
- 当前限流是单实例内存实现；多实例部署后续应迁移到 Redis 或共享限流服务。
- 每个主体创建保险库数量和每个保险库存活条目数量受配额限制。

### OpenAPI

启动服务后可访问：

```text
GET /api/v1/public/openapi
```

仓库根目录的 [openapi.yaml](openapi.yaml) 覆盖健康检查、设备、保险库、条目、同步、导出、分享、恢复和 key epoch 轮换。

## 本地快速开始

### 1. 准备 PostgreSQL

准备一个可访问的 PostgreSQL 16+ 数据库，并创建数据库，例如：

```sql
CREATE DATABASE yeying_vault;
```

### 2. 生成服务端主密钥

```bash
cargo run -p yeying-vault-server --bin yeying-vault -- generate-master-key
```

把输出写入 `VAULT_MASTER_KEY`。

### 3. 配置环境

```bash
cp .env.example .env
```

至少设置：

```dotenv
DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/yeying_vault
VAULT_JWT_SECRET=至少32个字符的JWT签名密钥
# 或者改用 EdDSA + JWKS：
# VAULT_JWKS_URL=https://node.example/.well-known/jwks.json
# VAULT_JWT_AUDIENCE=yeying-vault
# VAULT_JWT_ISSUER=did:web:node.example
VAULT_MASTER_KEY=上一步生成的base64主密钥
# 或者使用多版本 key ring：
# VAULT_MASTER_KEYS={"1":"旧密钥base64","2":"新密钥base64"}
# VAULT_ACTIVE_MASTER_KEY_VERSION=2
VAULT_REQUIRE_DEVICE_PROOF=false
VAULT_DEVICE_PROOF_SKEW_SECONDS=300
```

### 4. 启动服务

```bash
cargo build -p yeying-vault-server
./scripts/starter.sh start
```

服务默认监听 `127.0.0.1:8200`。启动时会自动执行 `migrations/`。停止和重启：

```bash
./scripts/starter.sh stop
./scripts/starter.sh restart
```

也可以直接前台运行：

```bash
cargo run -p yeying-vault-server --bin yeying-vault
```

### 5. 生成开发令牌

```bash
export VAULT_JWT_SECRET='至少32个字符的JWT签名密钥'
node scripts/dev-token.mjs did:yeying:wid_demo
```

### 6. 调用示例

```bash
TOKEN="$(node scripts/dev-token.mjs did:yeying:wid_demo)"

curl -sS http://127.0.0.1:8200/api/v1/public/devices \
  -H "Authorization: Bearer $TOKEN"

curl -sS http://127.0.0.1:8200/api/v1/public/vaults \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "nameCiphertext": "client-encrypted-name",
    "nameNonce": "client-name-nonce",
    "nameAad": "vault-name"
  }'
```

## 配置说明

Vault 使用 `.env` 和进程环境变量，模板为 `.env.example`。本地至少需要：

- `DATABASE_URL`：PostgreSQL 连接串
- `VAULT_JWT_SECRET` 或 `VAULT_JWKS_URL`：Vault token 验证方式
- `VAULT_MASTER_KEY` 或 `VAULT_MASTER_KEYS`：服务端信封密钥
- `VAULT_BIND_ADDR`：监听地址，默认 `127.0.0.1:8200`

生产环境通过 KMS/HSM 或 key ring 提供密钥；不得把真实密钥写入仓库。

## 测试

```bash
./scripts/test.sh --suite unit
TEST_DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/yeying_vault_test' \
  ./scripts/test.sh --suite integration
```

完整测试、smoke 和报告格式见 [部署与运维](docs/operations/部署.md)。

集成测试会执行 migration，并清空测试库中的 Vault 表。

## Node 集成

Vault 支持两种 access token 验证模式：

### HS256 兼容模式

未配置 `VAULT_JWKS_URL` 时，使用 `VAULT_JWT_SECRET` 验证 Node 当前 HS256 access token：

- 支持标准 `sub`，也兼容 Node 当前使用的 `address` claim。
- `typ` 必须是 `access`。
- 如果令牌包含 `scope`，会按 `vault.read` / `vault.write` 校验。
- Node 现有 access token 没有 scope，因此本服务暂时兼容“无 scope 即放行”。

### Node 签发 Vault token

Node 新增：

```http
POST /api/v1/public/auth/vault/token
Authorization: Bearer <Node access token>
```

请求：

```json
{
  "deviceId": "optional-device-id",
  "scopes": ["vault.read", "vault.write"]
}
```

响应中的 token 使用 Node Issuer 的 EdDSA active key 签名，包含：

```text
iss, sub, aud=yeying-vault, typ=access, scope, deviceId, iat, nbf, exp, jti
```

Vault 配置 `VAULT_JWKS_URL` 指向 Node 的 `/.well-known/jwks.json` 即可验证该 token。

### EdDSA + JWKS 模式

设置 `VAULT_JWKS_URL` 后，Vault 会优先使用远程 JWKS 验证 EdDSA token：

```dotenv
VAULT_JWKS_URL=https://node.example/.well-known/jwks.json
VAULT_JWT_AUDIENCE=yeying-vault
VAULT_JWT_ISSUER=did:web:node.example
```

特点：

- JWKS 缓存 300 秒；遇到未知 `kid` 会重新拉取。
- 只接受 `alg=EdDSA` 的 token。
- 要求 `kid`、`typ=access`、`exp`。
- 可配置 `aud` 和 `iss` 强制校验。
- 不需要 Vault 持有 Node 的 JWT 签名密钥。

需要注意：

1. 客户端通过 Node 获取专用短时 Vault token，令牌包含 `aud`（默认 `yeying-vault`）、`scope` 和可选的 `deviceId`。
2. 不应把 Node 的身份 VC 直接当作 Vault access token；`typ=access` 校验会拒绝普通 VC。
3. Vault 登录只证明身份，不能解锁用户保险库；保险库解锁密钥必须由客户端主密码/设备密钥派生。

## 服务端加密

Vault 服务对客户端密文再做一层 AES-256-GCM 信封加密：

- 默认 `VAULT_MASTER_KEY` 必须是 32 字节 URL-safe base64，并映射到 key version 1。
- 支持通过 `VAULT_MASTER_KEYS` JSON 对象配置多版本密钥。
- `VAULT_ACTIVE_MASTER_KEY_VERSION` 指定新写入使用的版本；未指定时取最高版本。
- 每个密文都携带 `keyVersion`，读取时按版本选择对应密钥。
- AAD 绑定 `vaultId`、`itemId`、`shareId` 或 `recoveryId`，防止密文换位。
- 数据库只保存信封密文、信封 nonce、key version 和必要的客户端同步元数据。
- `VAULT_MASTER_KEY` / `VAULT_MASTER_KEYS` 丢失意味着服务端信封数据不可恢复，必须纳入 KMS/HSM 和备份体系。
- 正式环境建议将本地 key ring 替换为 KMS/HSM 信封密钥，不在进程环境变量中长期保存。

### 主密钥轮换

多版本 key ring 示例：

```dotenv
VAULT_MASTER_KEYS={"1":"旧密钥base64","2":"新密钥base64"}
VAULT_ACTIVE_MASTER_KEY_VERSION=2
```

轮换规则：

1. 先把新版本加入 `VAULT_MASTER_KEYS`，保留旧版本。
2. 将 `VAULT_ACTIVE_MASTER_KEY_VERSION` 指向新版本并重启。
3. 新写入使用新版本；旧记录仍可用旧版本解密。
4. 执行 rewrap 维护任务，把所有服务端信封重加密到 active version：

   ```bash
   VAULT_REWRAP_BATCH_SIZE=500 ./target/debug/yeying-vault rewrap-keys
   ```

5. rewrap 只输出处理计数，不输出密钥或明文。
6. 在完成全量重加密和备份验证前，不得删除旧版本密钥。
7. rewrap 通过乐观 key-version 条件更新，若并发写入产生新版本记录，可再次执行直到旧版本计数为 0。

## 客户端

### 浏览器扩展 MVP

`clients/browser-extension/` 提供了一个 Manifest V3 扩展骨架：

- master password + vaultId 本地派生 AES-GCM key
- 通过 Vault API 保存和读取客户端密文
- 从 export 接口拉取并本地解密条目
- 填充当前页面的用户名和密码
- 支持 `itemType=passkey` 的密文条目导入导出；暂不实现平台 Passkey provider

测试：

```bash
cd clients/browser-extension
npm test
```

安全边界：

- master password 不写入 storage，也不发送给 Vault。
- token 暂存在 `chrome.storage.local`，生产版本应改为短时内存 token + 设备证明。
- 移动端自动填充和平台 Passkey 认证器需要原生 App/系统 API，不能用当前扩展替代。

## KMS/HSM 对接

默认使用本地 key ring。生产环境可以通过 HTTP KMS/HSM 网关在启动时解封 key ring：

```dotenv
VAULT_KMS_URL=https://kms-gateway.internal/api/v1/internal/kms/keys:unwrap
VAULT_KMS_TOKEN=可选BearerToken
# 或 VAULT_KMS_TOKEN_FILE=/run/secrets/kms-token
VAULT_KMS_KEY_ID=可选密钥ID
VAULT_KMS_TIMEOUT_SECONDS=5
VAULT_KMS_CA_FILE=/etc/yeying-vault/kms-ca.pem
VAULT_KMS_CLIENT_CERT_FILE=/etc/yeying-vault/kms-client.pem
VAULT_KMS_CLIENT_KEY_FILE=/etc/yeying-vault/kms-client-key.pem
```

请求：

```http
POST /api/v1/internal/kms/keys:unwrap
Authorization: Bearer <token>
Content-Type: application/json

{"keyId":"optional-key-id"}
```

响应：

```json
{
  "activeVersion": 2,
  "keys": {
    "1": "base64-32-byte-key",
    "2": "base64-32-byte-key"
  }
}
```

规则：

- `VAULT_KMS_URL` 优先于 `VAULT_MASTER_KEY` / `VAULT_MASTER_KEYS`。
- 网关必须通过 TLS、mTLS 或本机可信 sidecar 通道提供接口。
- Vault 只在启动时解封 key ring，之后在进程内存中完成高频信封加密。
- 明文密钥不会写入日志、数据库或响应。
- KMS 网关不可用或返回非法 key ring 时，服务启动失败。
- HSM 可以通过 sidecar 适配：由 sidecar 负责 PKCS#11/KMIP/厂商 API，对 Vault 暴露上述 HTTP 接口。

本地联调可以使用：

```bash
VAULT_MOCK_KMS_KEYS='{"1":"base64key"}' VAULT_MOCK_KMS_ACTIVE_VERSION=1 node scripts/mock-kms.mjs
```

然后：

```bash
VAULT_KMS_URL=http://127.0.0.1:8300/api/v1/internal/kms/keys:unwrap   ./target/debug/yeying-vault
```

## 数据表

- `vault_accounts`：主体账号
- `vault_devices`：设备、Ed25519 公钥和公钥算法
- `vault_device_nonces`：设备签名 nonce，防重放
- `vaults`：保险库元数据
- `vault_items`：加密条目与墓碑
- `vault_shares`：分享状态和接收方密钥信封
- `vault_recovery_envelopes`：恢复密钥信封
- `vault_audit_events`：审计事件

## 后续工作

1. UCAN 原生验证（当前已支持 Node EdDSA JWT + JWKS）
2. 生产 HSM 厂商适配器（当前已提供 HTTP KMS/HSM 网关 + mTLS）
3. 移动端原生客户端与系统自动填充
4. 平台 Passkey 认证器（iOS AuthenticationServices / Android Credential Manager / Windows WebAuthn）
5. 独立安全审计、渗透测试和灾备演练

## 本地验证方式

```bash
./scripts/health-check.sh --level readiness
./scripts/health-check.sh --level all --format json
./scripts/test.sh --suite unit
TEST_DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/yeying_vault_test' \
  ./scripts/test.sh --suite integration
```

服务日志默认写入：

```text
logs/api.log.<date>
logs/vault.log.<date>
logs/error.log.<date>
logs/audit.log.<date>
```

## 常见问题

### 配置文件不存在

```bash
cp .env.example .env
```

然后填写 `DATABASE_URL`、`VAULT_JWT_SECRET` 或 `VAULT_JWKS_URL`、`VAULT_MASTER_KEY`。

### 端口被占用

修改 `VAULT_BIND_ADDR`，或停止占用 `8200` 的进程后执行 `./scripts/starter.sh restart`。

### 数据库 migration 失败

先检查 PostgreSQL 连接和 `migrations/` 状态。生产环境不得仅凭进程启动判断成功，必须使用备份恢复或经过评审的 forward-fix。

### 浏览器扩展无法调用 API

确认 Vault 地址在扩展的 `host_permissions` 中，token 未过期，并且请求路径以 `/api/v1/public/` 开头。

## 相关文档

- [文档索引](docs/README.md)
- [核心概念](docs/architecture/核心概念.md)
- [部署与运维](docs/operations/部署.md)
- [生产就绪检查](docs/operations/生产就绪检查.md)
- [浏览器扩展](docs/clients/browser-extension.md)
- [OpenAPI](docs/openapi/README.md)
- 社区规范：`book/yeying/specification/`
