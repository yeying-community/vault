# YeYing Vault 文档索引

本文是仓库 `docs/` 目录的索引，说明 Vault 的阅读顺序、文档职责和权威来源。

## 项目职责

Vault 是社区密码管理器的独立 Rust 后端，负责：

- 客户端加密保险库和条目的密文同步
- 设备、分享密钥信封、恢复密钥信封和 key epoch 元数据
- 服务端信封加密、审计、限流和配额
- 验证 Node 签发的短时 Vault token

Vault 不保存用户主密码，不执行浏览器自动填充，也不是 Passkey 平台认证器。

## 推荐阅读顺序

1. [核心概念](architecture/核心概念.md)：Vault、Vault token、key epoch、信封和同步术语。
2. [部署与运维](operations/部署.md)：安装包、starter、健康检查、测试、迁移和回滚。
3. [生产就绪检查](operations/生产就绪检查.md)：公开生产前的阻断项、验证清单和试点范围。
4. [浏览器扩展](clients/browser-extension.md)：当前客户端 MVP 和使用边界。
5. [OpenAPI](openapi/README.md)：接口契约入口。

## 目录职责

| 目录 | 职责 |
| --- | --- |
| `architecture/` | 稳定概念、边界和术语 |
| `operations/` | 安装、启动、健康检查、测试、升级和回滚 |
| `clients/` | 客户端使用方式和安全边界 |
| `openapi/` | OpenAPI 契约说明 |

## 权威来源

| 信息 | 权威来源 |
| --- | --- |
| 术语和边界 | `architecture/核心概念.md` |
| HTTP 接口 | `../openapi.yaml` |
| 运行参数 | `../.env.example` 和 `operations/部署.md` |
| 代码行为 | `../crates/` 与自动化测试 |
| 社区工程规范 | `book/yeying/specification/` |

## 状态规则

- 当前实现：代码、迁移和测试已经存在。
- 待实现：文档必须明确标为待实现，不得写成既有事实。
- 实验性：仅用于内部验证，不承诺兼容。
- 已废弃：保留说明并链接替代方案。

## 维护要求

新增、移动或删除文档时，必须同步更新本索引和根 README 的文档入口。
