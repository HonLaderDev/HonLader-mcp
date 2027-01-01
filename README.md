# HonLader-mcp

让 AI agent 完整读写管理 HonLader Console 与本地运行栈的 MCP 服务器（Go，stdio 传输）。

- **首次授权**：调用 `honlader_login` 拿到一个 URL，用户在浏览器打开并完成 ZITADEL 登录；MCP 后台轮询登录结果并接管会话，之后所有管理/运维工具自动可用。
- **不绕过权限模型**：所有 Console 管理请求经由 `HonLader-console-bff` 的 `/api/v1/*` 发出，沿用当前登录管理员身份、CSRF、组织范围校验与审计，不直连 ZITADEL PAT。
- **工具由 OpenAPI 生成**：52 个 Console 读写工具直接从 `HonLader-console-bff/openapi/openapi.bundle.yaml` 生成，避免字段漂移。
- **高风险写操作需确认**：删除、改密、轮换密钥、修改策略等默认只返回请求预览，需再次传入 `confirm: true` 才执行。

## 接入

```bash
go build -o bin/honlader-mcp ./cmd/server
```

在 Claude Code / CodeBuddy 的 MCP 配置中加入：

```json
{
  "mcpServers": {
    "honlader": {
      "command": "/abs/path/to/HonLader-mcp/bin/honlader-mcp",
      "env": {
        "HONLADER_RUNTIME_DIR": "/abs/path/to/HonLader-server-runtime"
      }
    }
  }
}
```

可选环境变量：

| 变量 | 说明 |
| --- | --- |
| `HONLADER_RUNTIME_DIR` | 运行数据目录；用于推导 BFF 地址与会话持久化路径 |
| `HONLADER_BFF_URL` | 显式指定 BFF 地址，默认由 `config.yaml` 的 `domain` + `external_port` 推导，缺省 `http://localhost:8080` |
| `HONLADER_LAUNCHER` | 显式指定 `honlader_server.py` 路径；默认在同级 `HonLader-server` 目录自动探测 |
| `HONLADER_MCP_STATE` | 会话文件位置（chmod 0600）；默认 `<运行目录>/data/run/mcp-session.json` |
| `HONLADER_MCP_DEBUG` | 设为 `1` 时向 stderr 输出请求调试日志 |

## 登录流程

1. Agent 调用 `honlader_login`，得到 `http://localhost:8080/oauth/v2/authorize?...`。
2. 用户在浏览器打开该 URL，通过 ZITADEL Login V2 输入管理员账号密码。
3. BFF 回调页直接下发浏览器会话 Cookie，同时保留一次性登录结果；MCP 通过 `X-Login-Result-Peek: 1` 轮询 `/api/v1/auth/login/status` 获取同一会话并写入 `mcp-session.json`（0600）。
4. `honlader_auth_state` 可查看当前 subject 与权限；`honlader_logout` 销毁会话并删除状态文件。

会话失效时任意工具都会提示重新调用 `honlader_login`。

## 工具

- **认证**：`honlader_login`、`honlader_auth_state`、`honlader_logout`
- **运维**：`stack_status`、`stack_logs`、`stack_restart`（需 `confirm`）、`stack_stop`（需 `confirm`）
- **Console 管理（52 个）**：`console_<operationId>`，覆盖用户、组织与成员、项目与角色、OIDC 应用与密钥轮换、实例登录/密码策略、Actions V2 目标与执行流、审计日志、概览。所有工具均可传 `orgId`（映射为 `X-Console-Org`），高风险工具需 `confirm: true`。

## 开发

```bash
bash scripts/gen.sh          # 从 BFF OpenAPI 重新生成 internal/tools/spec.json
go test ./... && go vet ./...
go run ./scripts/smoke list  # 列举全部工具
go run ./scripts/smoke honlader_login
```

## 依赖

Go 1.27+、官方 MCP Go SDK（`github.com/modelcontextprotocol/go-sdk`）、运行中的 HonLader Console BFF 与 ZITADEL。
