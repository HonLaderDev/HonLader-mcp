# HonLader-mcp

让 AI agent 以本人账号通过 MCP 完整读写管理 HonLader Console 与目标运行栈（Go，支持 stdio 与 Streamable HTTP）。

- **本人授权**：本地 stdio 使用 RFC 8628 设备授权；远程 HTTP 使用 OAuth 授权码 + PKCE。用户首次在浏览器登录并确认用户委托后，AI 才能调用工具。
- **不绕过权限模型**：所有调用经 `HonLader-console-bff` 的 MCP 专用入口，按本人 Console 权限、逐项策略与审批决策执行并写入审计；MCP 进程不持有管理员 PAT。
- **高风险操作需本人审批（不阻塞）**：默认 `ask` 的操作立即返回 `HTTP 200` 与 `status: approval_required`、`requestId`、`consoleUrl` 和引导信息；MCP 客户端不轮询。用户打开 `consoleUrl` 批准后，AI 用完全相同的参数并把 `requestId` 作为 `approvalId` 重新发起，才会执行一次；未带 `approvalId`、参数变化或审批过期时都需要重新批准。
- **工具由 OpenAPI 生成**：54 个 Console 读写工具由 `HonLader-console-bff/openapi/openapi.bundle.yaml` 生成，另有 3 个登录工具与 4 个受控运维工具；包含 `console_listEvents`（按 `from`/`to`、事件类型等查询实例全量事件与原始 payload）与 `console_getUserAvatar`（返回限时下载链接，不返回 Base64）。
- **大结果自动转下载链接**：任意 GET 工具响应超过 16 KiB 时，BFF 自动将完整结果存为本人专属的 10 分钟临时下载，只给 AI 返回 `status: download_ready`、`downloadUrl`、`downloadToken`、`expiresAt`、`bytes`、`rowCount` 与 3 条预览，避免大量用户/事件耗尽上下文；超过 32 MiB 返回 `DOWNLOAD_TOO_LARGE` 提示缩小范围。AI 也可显式传入 `download: "always"`（总是转存后用脚本解析）或 `download: "never"`（仅内联，上限 256 KiB）；`console_listUsers` 另支持 `fields` 按需投影（如 `id,creationDate,displayName,email`），无需逐条 `getUser`。

## 本地接入（stdio）

```bash
go build -o bin/honlader-mcp ./cmd/server
```

在 Claude Code / CodeBuddy 的 MCP 配置中加入：

```json
{
  "mcpServers": {
    "honlader": {
      "command": "<honlader-mcp 可执行文件路径>",
      "env": {
        "HONLADER_BFF_URL": "http://localhost:8080"
      }
    }
  }
}
```

首次让 AI 调用 `honlader_login`：它会返回验证网址与用户码，在浏览器打开并完成 HonLader 登录及用户委托。凭据优先保存在操作系统凭据库，不可用时退化为内存态并给出提示。`honlader_auth_state` 查看账号与连接状态（不返回凭据），`honlader_logout` 退出并清除凭据。

可选环境变量：

| 变量 | 说明 |
| --- | --- |
| `HONLADER_BFF_URL` | 目标 Console BFF 地址，缺省 `http://localhost:8080` |
| `HONLADER_RUNTIME_DIR` | 运行数据目录；用于推导 BFF 地址 |
| `HONLADER_MCP_STATE` | 兼容旧字段；新模型不在磁盘保存明文会话 |

## 远程接入（Streamable HTTP）

由部署方提供公开地址（如 `https://<你的域名>/mcp`，本机开发可用 `http://localhost:8080/mcp`），在 AI 客户端填入该 URL。客户端按 RFC 9728 发现受保护资源元数据并完成 OAuth 授权；远程 MCP 校验资源令牌后换取受用户委托约束的 BFF 令牌，不维护进程级全局用户。

```bash
HONLADER_MCP_MODE=http \
HONLADER_MCP_LISTEN=127.0.0.1:9092 \
HONLADER_MCP_PUBLIC_URL=https://<你的域名>/mcp \
HONLADER_BFF_URL=http://localhost:8080 \
HONLADER_ISSUER=http://localhost:8080 \
./bin/honlader-mcp
```

`HONLADER_MCP_PUBLIC_URL` 必须以 `/mcp` 结尾；公网部署必须使用 HTTPS，本机回环地址可用 HTTP。HonLader-server 可通过 `roles.mcp` 与 `mcp.public_url` 托管该进程。

授权服务器支持 RFC 7591 动态客户端注册（`/oauth/mcp/register`），仅接受带显式端口的 loopback 回调（`http://localhost:<port>`、`http://127.0.0.1:<port>`、`http://[::1]:<port>`）且强制 PKCE S256，因此 CodeBuddy、Claude Code 等本地 MCP 宿主无需预注册 `CONSOLE_MCP_OAUTH_CLIENTS` 即可完成浏览器授权；非 loopback 宿主仍通过 `CONSOLE_MCP_OAUTH_CLIENTS` 精确白名单接入。

## 工具

- **认证**：`honlader_login`、`honlader_auth_state`、`honlader_logout`
- **受控运维**：`stack_status`、`stack_logs`、`stack_restart`、`stack_stop`（全部经目标实例受控组件执行）
- **Console 管理（54 个）**：`console_<operationId>`，覆盖用户、组织与成员、项目与角色、OIDC 应用、实例策略、Actions V2、审计日志、实例原始事件、用户头像与概览。

### Ask 策略的续传契约

所有工具 schema 都包含可选 `approvalId`。首次调用 `Ask` 工具时返回 `HTTP 200`：

```json
{
  "status": "approval_required",
  "requestId": "<唯一批准 ID>",
  "consoleUrl": "http://localhost:8080/ui/console/mcp/approvals/<唯一批准 ID>",
  "expiresAt": "...",
  "opId": "listEvents",
  "message": "此操作需要本人批准。请告知用户打开 consoleUrl 完成授权；批准后用返回的 requestId 作为 approvalId 重新发起同一请求。未带 approvalId 或参数变更时需要重新批准。"
}
```

AI 应把 `consoleUrl` 与 `requestId` 告知用户；用户批准后，以完全相同的参数加上 `approvalId: "<requestId>"` 重发。BFF 会校验请求摘要、连接、用户、操作与有效期，通过后原子性消费该批准并执行一次；重放或参数不一致都不会执行。

### 大结果与按需字段

每个工具都支持可选 `download`：`auto`（默认，>16 KiB 转存）、`always`（总是转存）、`never`（仅内联，上限 256 KiB）。当返回 `status: download_ready` 时，AI 可用返回的 `downloadToken` 下载完整数据后本地解析，避免把大结果塞进上下文：

```bash
curl -H "Authorization: Bearer <downloadToken>" "<downloadUrl>" -o /tmp/honlader-result.json
```

人类用户可直接在本人 Console 会话中打开 `downloadUrl`。`downloadToken` 10 分钟有效，仅存哈希，领取写审计。`console_listUsers` 的 `fields` 参数让 AI 自行决定返回哪些字段（`id` 始终返回，留空返回全部），支持 `creationDate`、`displayName`、`firstName`、`lastName`、`email`、`state`、`type`、`username`。`console_listEvents` 的 `from`/`to` 为 ISO-8601 时间区间，`from` 对应上游 `creation_date`，指定 `to` 时按升序扫描 `[from, to)`（上限 4000 条）。

## 开发与依赖

```bash
bash scripts/gen.sh          # 从 BFF OpenAPI 重新生成 internal/tools/spec.json
go test ./... && go vet ./...
go run ./scripts/smoke list  # 列举全部工具
```

Go 1.27+、官方 MCP Go SDK（`github.com/modelcontextprotocol/go-sdk`）、运行中的 HonLader Console BFF 与 HonLader。
