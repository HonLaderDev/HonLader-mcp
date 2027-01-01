// Package stack exposes HonLader-server runtime operations as MCP tools.
//
// 包 stack 把 HonLader-server 的状态、日志、原地重启与停止暴露为 MCP 工具。
package stack

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var services = map[string]bool{
	"postgres": true, "redis": true, "zitadel": true, "login": true, "console-bff": true,
}

var dataDirRe = regexp.MustCompile(`数据目录:\s*(\S+)`)

// Runner invokes honlader_server.py with auto-discovered launcher/data dir.
//
// Runner 负责自动探测启动器与数据目录并调用 honlader_server.py。
type Runner struct {
	Launcher   string
	RuntimeDir string
}

// New discovers the launcher and optional runtime directory.
//
// New 探测启动器路径与可选数据目录。
func New() (*Runner, error) {
	r := &Runner{
		Launcher:   os.Getenv("HONLADER_LAUNCHER"),
		RuntimeDir: os.Getenv("HONLADER_RUNTIME_DIR"),
	}
	if r.Launcher == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		candidates := []string{
			filepath.Join(filepath.Dir(exe), "..", "..", "HonLader-server", "honlader_server.py"),
			filepath.Join(filepath.Dir(exe), "..", "HonLader-server", "honlader_server.py"),
			filepath.Join(filepath.Dir(exe), "HonLader-server", "honlader_server.py"),
			filepath.Join(".", "HonLader-server", "honlader_server.py"),
			filepath.Join(".", "..", "HonLader-server", "honlader_server.py"),
		}
		for _, c := range candidates {
			if abs, err := filepath.Abs(c); err == nil && isFile(abs) {
				r.Launcher = abs
				break
			}
		}
	}
	if r.Launcher == "" {
		return nil, fmt.Errorf("honlader_server.py not found; set HONLADER_LAUNCHER")
	}
	return r, nil
}

// Register adds stack_* tools to the MCP server.
//
// Register 注册 stack_* 运维工具。
func Register(s *mcp.Server, r *Runner) {
	mcp.AddTool[map[string]any, any](s, &mcp.Tool{
		Name:        "stack_status",
		Description: "Show HonLader stack health: local roles, PostgreSQL, Redis, ZITADEL, Login V2, Console BFF and OIDC discovery.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		out, err := r.run(ctx, "--status")
		if err != nil {
			return text(err.Error()), nil, nil
		}
		r.rememberDir(out)
		return text(out), nil, nil
	})

	mcp.AddTool[map[string]any, any](s, &mcp.Tool{
		Name:        "stack_logs",
		Description: "Read the tail of one HonLader service log (postgres, redis, zitadel, login, console-bff).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"service": map[string]any{"type": "string", "enum": []string{"postgres", "redis", "zitadel", "login", "console-bff"}},
				"lines":   map[string]any{"type": "integer", "description": "number of tail lines (default 200, max 2000)"},
			},
			"required": []string{"service"},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args map[string]any) (*mcp.CallToolResult, any, error) {
		svc, _ := args["service"].(string)
		if !services[svc] {
			return text("invalid service name"), nil, nil
		}
		dir, err := r.runtimeDir(ctx)
		if err != nil {
			return text(err.Error()), nil, nil
		}
		lines := 200
		if v, ok := args["lines"].(float64); ok && int(v) > 0 {
			lines = int(v)
		}
		if lines > 2000 {
			lines = 2000
		}
		data, err := os.ReadFile(filepath.Join(dir, "data", "logs", svc+".log"))
		if err != nil {
			return text("read log failed: " + err.Error()), nil, nil
		}
		all := strings.Split(string(data), "\n")
		if len(all) > lines {
			all = all[len(all)-lines:]
		}
		return text(strings.Join(all, "\n")), nil, nil
	})

	mcp.AddTool[map[string]any, any](s, &mcp.Tool{
		Name:        "stack_restart",
		Description: "Restart the whole HonLader stack in place (honlader_server.py --restart); waits until ready.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"confirm": map[string]any{"type": "boolean", "description": "must be true to execute"},
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args map[string]any) (*mcp.CallToolResult, any, error) {
		if ok, _ := args["confirm"].(bool); !ok {
			return text("Destructive operation: call stack_restart again with confirm=true to restart all services."), nil, nil
		}
		out, err := r.run(ctx, "--restart")
		if err != nil {
			return text(err.Error()), nil, nil
		}
		return text(out), nil, nil
	})

	mcp.AddTool[map[string]any, any](s, &mcp.Tool{
		Name:        "stack_stop",
		Description: "Stop the running HonLader stack (honlader_server.py --stop).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"confirm": map[string]any{"type": "boolean", "description": "must be true to execute"},
			},
		},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, args map[string]any) (*mcp.CallToolResult, any, error) {
		if ok, _ := args["confirm"].(bool); !ok {
			return text("Destructive operation: call stack_stop again with confirm=true to stop all services."), nil, nil
		}
		out, err := r.run(ctx, "--stop")
		if err != nil {
			return text(err.Error()), nil, nil
		}
		return text(out), nil, nil
	})
}

func (r *Runner) run(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "python3", append([]string{r.Launcher}, args...)...)
	cmd.Env = append(os.Environ(), "PYTHONUNBUFFERED=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%w\n%s", err, out)
	}
	return string(out), nil
}

func (r *Runner) rememberDir(out string) {
	if r.RuntimeDir == "" {
		if m := dataDirRe.FindStringSubmatch(out); len(m) == 2 {
			r.RuntimeDir = m[1]
		}
	}
}

func (r *Runner) runtimeDir(ctx context.Context) (string, error) {
	if r.RuntimeDir != "" {
		return r.RuntimeDir, nil
	}
	out, err := r.run(ctx, "--status")
	if err != nil {
		return "", fmt.Errorf("detect runtime dir: %w", err)
	}
	r.rememberDir(out)
	if r.RuntimeDir == "" {
		return "", fmt.Errorf("runtime dir not found in status output; set HONLADER_RUNTIME_DIR")
	}
	return r.RuntimeDir, nil
}

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func text(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}
