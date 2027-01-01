// Package tools registers generated Console API tools on the MCP server.
//
// 包 tools 把 Console BFF 的 OpenAPI 操作注册为 MCP 工具，统一处理登录态、CSRF、组织范围与高风险确认。
package tools

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/HonLaderDev/HonLader-mcp/internal/session"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

//go:embed spec.json
var spec []byte

// Op is one entry from the generated spec.
//
// Op 对应 spec.json 中的一条操作。
type Op struct {
	ID       string         `json:"id"`
	Method   string         `json:"method"`
	Path     string         `json:"path"`
	Summary  string         `json:"summary"`
	Tag      string         `json:"tag"`
	Params   []Param        `json:"params"`
	Body     map[string]any `json:"body"`
	HighRisk bool           `json:"highRisk"`
}

// Param is a path or query parameter.
//
// Param 表示路径或查询参数。
type Param struct {
	Name     string         `json:"name"`
	In       string         `json:"in"`
	Required bool           `json:"required"`
	Schema   map[string]any `json:"schema"`
	Desc     string         `json:"description"`
}

func loadOps() ([]Op, error) {
	var ops []Op
	if err := json.Unmarshal(spec, &ops); err != nil {
		return nil, err
	}
	return ops, nil
}

// Register adds all generated Console tools plus dedicated login/logout tools.
//
// Register 注册全部生成的 Console 工具以及专用登录/登出工具。
func Register(s *mcp.Server, sess *session.Session) error {
	ops, err := loadOps()
	if err != nil {
		return err
	}
	for _, op := range ops {
		o := op
		schema := buildSchema(o)
		mcp.AddTool[map[string]any, any](s, &mcp.Tool{
			Name:        "console_" + o.ID,
			Description: fmt.Sprintf("[%s] %s (%s %s)", o.Tag, o.Summary, o.Method, o.Path),
			InputSchema: schema,
		}, func(ctx context.Context, _ *mcp.CallToolRequest, args map[string]any) (*mcp.CallToolResult, any, error) {
			return call(ctx, sess, o, args)
		})
	}
	return nil
}

func buildSchema(o Op) map[string]any {
	props := map[string]any{}
	required := []string{}
	add := func(name string, s map[string]any, desc string, req bool) {
		if len(s) == 0 {
			s = map[string]any{"type": "string"}
		}
		if desc != "" {
			s = clone(s)
			s["description"] = desc
		}
		props[name] = s
		if req {
			required = append(required, name)
		}
	}
	for _, p := range o.Params {
		if p.In == "path" || p.In == "query" {
			add(p.Name, p.Schema, p.Desc, p.Required)
		}
	}
	if bodyProps, ok := o.Body["properties"].(map[string]any); ok {
		bodyReq := map[string]bool{}
		if arr, ok := o.Body["required"].([]any); ok {
			for _, v := range arr {
				if name, ok := v.(string); ok {
					bodyReq[name] = true
				}
			}
		}
		for name, raw := range bodyProps {
			s, _ := raw.(map[string]any)
			add(name, s, "", bodyReq[name])
		}
	}
	props["orgId"] = map[string]any{
		"type":        "string",
		"description": "Optional numeric ZITADEL organization ID sent as X-Console-Org; required for org-scoped grants.",
	}
	if o.HighRisk {
		props["confirm"] = map[string]any{
			"type":        "boolean",
			"description": "Must be true to execute this high-risk write operation; false returns a preview only.",
		}
	}
	out := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

func clone(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func call(ctx context.Context, sess *session.Session, o Op, args map[string]any) (*mcp.CallToolResult, any, error) {
	if err := sess.Ensure(ctx); err != nil {
		return text(err.Error()), nil, nil
	}
	path := o.Path
	if !strings.HasPrefix(path, "/api/v1") {
		path = "/api/v1" + path
	}
	query := url.Values{}
	body := map[string]any{}

	for _, p := range o.Params {
		v, ok := args[p.Name]
		if !ok || v == nil {
			continue
		}
		if p.In == "path" {
			path = strings.ReplaceAll(path, "{"+p.Name+"}", url.PathEscape(fmt.Sprint(v)))
		} else if p.In == "query" {
			query.Set(p.Name, fmt.Sprint(v))
		}
	}
	if bodyProps, ok := o.Body["properties"].(map[string]any); ok {
		for name := range bodyProps {
			if v, ok := args[name]; ok && v != nil {
				body[name] = v
			}
		}
	}
	orgID, _ := args["orgId"].(string)

	if o.HighRisk {
		confirmed, _ := args["confirm"].(bool)
		if !confirmed {
			preview, _ := json.MarshalIndent(map[string]any{
				"tool":    "console_" + o.ID,
				"method":  o.Method,
				"path":    path,
				"query":   query,
				"orgId":   orgID,
				"body":    body,
				"message": "High-risk write: review the request and call again with confirm=true to execute.",
			}, "", "  ")
			return text(string(preview)), nil, nil
		}
	}

	var payload []byte
	if o.Body != nil {
		payload, _ = json.Marshal(body)
	}
	resp, err := sess.Do(ctx, o.Method, path, query, payload, orgID)
	if err != nil {
		return text("request failed: " + err.Error()), nil, nil
	}
	out := strings.TrimSpace(string(resp.Body))
	if out == "" {
		out = fmt.Sprintf("HTTP %d", resp.Status)
	}
	return text(fmt.Sprintf("HTTP %d\n%s", resp.Status, out)), nil, nil
}

func text(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}
