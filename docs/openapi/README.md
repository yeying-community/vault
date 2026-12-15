# Vault OpenAPI

Vault 的机器可读契约位于 [`../../openapi.yaml`](../../openapi.yaml)。

运行服务后可访问：

```text
GET /api/v1/public/openapi
```

接口统一使用：

```text
/api/v1/public/<resource>
```

错误响应包含稳定 `code`、`message` 和 `request_id`。客户端只应依赖 `code` 判断错误。
