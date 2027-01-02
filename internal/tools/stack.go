package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"

	"github.com/HonLaderDev/HonLader-mcp/internal/session"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// RegisterStack: 注册四项受控运维工具，全部经 BFF 指向目标实例
//
// RegisterStack: register the four controlled ops tools, all routed through BFF to the target instance
func RegisterStack(s *mcp.Server, sess *session.Session) {
	register := func(name, desc string, schema map[string]any) {
		mcp.AddTool[map[string]any, any](s, &mcp.Tool{
			Name:        name,
			Description: desc,
			InputSchema: schema,
		}, func(ctx context.Context, _ *mcp.CallToolRequest, args map[string]any) (*mcp.CallToolResult, any, error) {
			payload := map[string]any{"action": name}
			if name == "stack_logs" {
				if v, ok := args["service"]; ok {
					payload["service"] = v
				}
				if v, ok := args["lines"]; ok {
					payload["lines"] = v
				}
			}
			approvalID, _ := args["approvalId"].(string)
			resp, err := sess.DoTool(ctx, "POST", "/api/v1/mcp/ops", url.Values{}, mustJSON(payload), "", approvalID, name, "")
			if err != nil {
				return text("request failed: " + err.Error()), nil, nil
			}
			out := string(resp.Body)
			if out == "" {
				out = fmt.Sprintf("HTTP %d", resp.Status)
			}
			return text(fmt.Sprintf("HTTP %d\n%s", resp.Status, out)), nil, nil
		})
	}
	register("stack_status", "Show target HonLader stack health and readiness.", objectSchema(nil, nil))
	register("stack_logs", "Read redacted logs of a registered service on the target instance (lines capped at 500).",
		objectSchema(map[string]any{
			"service": map[string]any{"type": "string", "enum": []string{"postgres", "redis", "zitadel", "login", "console-bff", "mcp", "proxy", "web"}, "description": "service name"},
			"lines":   map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "number of tail lines"},
		}, nil))
	register("stack_restart", "Restart all local services of the target HonLader instance and wait for readiness.", objectSchema(nil, nil))
	register("stack_stop", "Stop all local services of the target HonLader instance; connections may be interrupted.", objectSchema(nil, nil))
}

func objectSchema(props, required map[string]any) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	props["approvalId"] = map[string]any{
		"type":        "string",
		"description": "Pass the requestId from a previous approval_required response after the user has approved it at consoleUrl.",
	}
	out := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
