// HonLader-mcp gives AI agents full read/write access to HonLader Console and stack operations.
//
// HonLader-mcp 让 AI agent 完整读写管理 HonLader Console 与本地运行栈；首次通过浏览器登录授权。
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/HonLaderDev/HonLader-mcp/internal/session"
	"github.com/HonLaderDev/HonLader-mcp/internal/stack"
	"github.com/HonLaderDev/HonLader-mcp/internal/tools"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	bff := os.Getenv("HONLADER_BFF_URL")
	runtimeDir := os.Getenv("HONLADER_RUNTIME_DIR")
	if bff == "" {
		bff = deriveBFF(runtimeDir)
	}
	state := os.Getenv("HONLADER_MCP_STATE")
	if state == "" && runtimeDir != "" {
		state = filepath.Join(runtimeDir, "data", "run", "mcp-session.json")
	}
	sess, err := session.New(bff, state)
	if err != nil {
		log.Fatal(err)
	}
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "HonLader-mcp",
		Version: "0.1.0",
	}, nil)

	registerAuth(srv, sess)

	if err := tools.Register(srv, sess); err != nil {
		log.Fatal(err)
	}
	runner, err := stack.New()
	if err == nil {
		stack.Register(srv, runner)
	} else {
		log.Printf("stack tools disabled: %v", err)
	}
	if err := srv.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}

func registerAuth(s *mcp.Server, sess *session.Session) {
	mcp.AddTool[map[string]any, any](s, &mcp.Tool{
		Name:        "honlader_login",
		Description: "Start browser login. Returns an authorize URL the user must open in a browser; MCP polls and reuses the session automatically.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		if ok, _, _ := sess.Info(); ok {
			return text("Already logged in. Call honlader_auth_state to inspect permissions."), nil, nil
		}
		u, err := sess.StartLogin(ctx)
		if err != nil {
			return text("login start failed: " + err.Error()), nil, nil
		}
		msg := "请在浏览器打开以下链接并完成登录（登录完成后 MCP 会自动接管会话，无需其他操作）：\n" +
			u + "\n\nOpen this URL in a browser and sign in with your ZITADEL administrator account. " +
			"MCP polls the login status and will be ready automatically."
		return text(msg), nil, nil
	})

	mcp.AddTool[map[string]any, any](s, &mcp.Tool{
		Name:        "honlader_auth_state",
		Description: "Check whether MCP is logged in and which Console permissions are granted.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		ok, sub, perms := sess.Info()
		if !ok {
			return text("not logged in; call honlader_login"), nil, nil
		}
		return text(fmt.Sprintf("logged in as subject=%s\npermissions: %s", sub, strings.Join(perms, ", "))), nil, nil
	})

	mcp.AddTool[map[string]any, any](s, &mcp.Tool{
		Name:        "honlader_logout",
		Description: "Destroy the MCP Console session and forget the saved login.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		if err := sess.Logout(ctx); err != nil {
			return text("logout failed: " + err.Error()), nil, nil
		}
		return text("logged out"), nil, nil
	})
}

// deriveBFF reads network.domain and external_port from the runtime config.yaml.
//
// deriveBFF 从运行目录的 config.yaml 读取主域名与对外端口，推导 BFF 地址。
func deriveBFF(runtimeDir string) string {
	if runtimeDir == "" {
		return "http://localhost:8080"
	}
	data, err := os.ReadFile(filepath.Join(runtimeDir, "config.yaml"))
	if err != nil {
		return "http://localhost:8080"
	}
	domain, port := "", ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.SplitN(line, "#", 2)[0]
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(strings.Trim(v, `"'`))
		switch k {
		case "domain":
			domain = v
		case "external_port":
			port = v
		}
	}
	if domain == "" {
		domain = "localhost"
	}
	if port == "" {
		port = "8080"
	}
	if _, err := strconv.Atoi(port); err != nil {
		port = "8080"
	}
	return "http://" + domain + ":" + port
}

func text(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}
