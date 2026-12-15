# Vault 部署辅助文件

- `nginx.conf.example`：生产 TLS 反向代理示例。
- Vault 只监听 `127.0.0.1:8200` 或私网地址。
- `/api/v1/internal/` 必须禁止公网访问。
- 浏览器扩展通过 `host_permissions` 直接访问 Vault API；社区 Web 前端如跨域调用，需要在反向代理层明确配置 CORS。
- 健康检查可以公开，但不要暴露数据库地址、KMS 地址或内部拓扑。
