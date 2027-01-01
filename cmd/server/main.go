// HonLader-mcp gives AI agents full read/write access to HonLader Console and
// target stack operations after RFC 8628 device authorization or remote OAuth.
//
// HonLader-mcp 在设备授权或远程 OAuth 后，让 AI agent 完整读写管理 HonLader Console 与目标实例运维。
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/HonLaderDev/HonLader-mcp/internal/remoteauth"
	"github.com/HonLaderDev/HonLader-mcp/internal/session"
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
	mode := os.Getenv("HONLADER_MCP_MODE")
	if mode == "" {
		mode = "stdio"
	}
	switch mode {
	case "stdio":
		runStdio(sess)
	case "http":
		runRemoteHTTP(sess)
	default:
		log.Fatalf("unknown HONLADER_MCP_MODE: %s", mode)
	}
}

func runStdio(sess *session.Session) {
	srv := newServer(sess)
	if err := srv.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}

func runRemoteHTTP(sess *session.Session) {
	publicURL := strings.TrimRight(os.Getenv("HONLADER_MCP_PUBLIC_URL"), "/")
	if publicURL == "" || !strings.HasPrefix(publicURL, "https://") {
		log.Fatal("HONLADER_MCP_MODE=http requires an https HONLADER_MCP_PUBLIC_URL")
	}
	allowed := map[string]bool{}
	for _, o := range strings.Split(os.Getenv("HONLADER_MCP_ALLOWED_ORIGINS"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			allowed[o] = true
		}
	}
	v := remoteauth.NewVerifier(sess.BaseURL, publicURL, os.Getenv("HONLADER_ISSUER"))
	handler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		token, _ := r.Context().Value(tokenKey{}).(string)
		return newServer(sess.WithToken(token))
	}, &mcp.StreamableHTTPOptions{Stateless: true})

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"resource":                 publicURL,
			"authorization_servers":    []string{sess.BaseURL},
			"scopes_supported":         []string{"honlader.mcp"},
			"bearer_methods_supported": []string{"header"},
		})
	})
	mux.Handle("/mcp", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" && !allowed[origin] {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		header := r.Header.Get("Authorization")
		if len(header) < 7 || header[:7] != "Bearer " {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+protectedResourceMetadataURL(publicURL)+`"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		_, bffToken, err := v.Authenticate(r.Context(), header[7:])
		if err != nil {
			http.Error(w, "invalid access token", http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tokenKey{}, bffToken)))
	}))
	addr := os.Getenv("HONLADER_MCP_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8090"
	}
	log.Printf("HonLader-mcp remote Streamable HTTP listening on %s (resource %s)", addr, publicURL)
	server := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

// protectedResourceMetadataURL: RFC 9728 path insertion for a resource URL ending in /mcp
// protectedResourceMetadataURL: RFC 9728 路径插入规则，资源路径前插入 .well-known
func protectedResourceMetadataURL(resource string) string {
	u, err := url.Parse(resource)
	if err != nil {
		return resource + "/.well-known/oauth-protected-resource/mcp"
	}
	return u.Scheme + "://" + u.Host + "/.well-known/oauth-protected-resource" + strings.TrimSuffix(u.Path, "/")
}

type tokenKey struct{}

func newServer(sess *session.Session) *mcp.Server {
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "HonLader-mcp",
		Version: "0.2.0",
	}, nil)
	registerAuth(srv, sess)
	if err := tools.Register(srv, sess); err != nil {
		log.Fatal(err)
	}
	tools.RegisterStack(srv, sess)
	return srv
}

func registerAuth(s *mcp.Server, sess *session.Session) {
	mcp.AddTool[map[string]any, any](s, &mcp.Tool{
		Name:        "honlader_login",
		Description: "Start RFC 8628 device authorization. Returns the official verification URL and user code; complete sign-in in your browser, then open the returned delegation URL if prompted.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		st := sess.State()
		if st.Ready {
			return text("Already authorized. Call honlader_auth_state to inspect the connection."), nil, nil
		}
		info, err := sess.StartLogin(ctx)
		if err != nil {
			return text("login start failed: " + err.Error()), nil, nil
		}
		msg := fmt.Sprintf("目标实例: %s\n请在浏览器打开: %s\n用户码: %s（有效期 %d 秒）\n\n"+
			"Open the URL and enter the user code to approve this AI client with your HonLader account. "+
			"MCP polls automatically; call honlader_auth_state for next steps.",
			info.Issuer, info.VerificationURIComplete, info.UserCode, info.ExpiresIn)
		if info.MemoryOnly {
			msg += "\n\n注意：操作系统凭据库不可用，本次授权仅驻内存，进程重启后需重新授权。"
		}
		return text(msg), nil, nil
	})

	mcp.AddTool[map[string]any, any](s, &mcp.Tool{
		Name:        "honlader_auth_state",
		Description: "Check connection authorization state and whether the user must complete browser delegation.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		_ = sess.Ensure(ctx)
		st := sess.State()
		raw, _ := json.MarshalIndent(st, "", "  ")
		return text(string(raw)), nil, nil
	})

	mcp.AddTool[map[string]any, any](s, &mcp.Tool{
		Name:        "honlader_logout",
		Description: "Revoke only this MCP connection without ending web sessions.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ map[string]any) (*mcp.CallToolResult, any, error) {
		if err := sess.Logout(ctx); err != nil {
			return text("logout failed: " + err.Error()), nil, nil
		}
		return text("connection revoked"), nil, nil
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
