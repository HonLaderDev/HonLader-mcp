// Package session implements RFC 8628 device authorization, per-connection
// credential storage and BFF-bound request handling for HonLader-mcp.
//
// 包 session 实现 RFC 8628 设备授权、按连接隔离的凭据存储与面向 BFF 的请求处理。
package session

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/zalando/go-keyring"
)

// Result: 一次 HTTP 调用的响应
//
// Result: response of one HTTP call
type Result struct {
	// Status: HTTP 状态码
	//
	// Status: HTTP status code
	Status int
	// Body: 响应体
	//
	// Body: response body
	Body []byte
}

// LoginInfo: 展示给用户的设备授权信息
//
// LoginInfo: device authorization details shown to the user
type LoginInfo struct {
	// Issuer: 目标实例
	//
	// Issuer: target instance issuer
	Issuer string `json:"issuer"`
	// VerificationURI: 官方验证地址
	//
	// VerificationURI: official verification URL
	VerificationURI string `json:"verificationUri"`
	// VerificationURIComplete: 含用户码的验证地址
	//
	// VerificationURIComplete: verification URL with user code embedded
	VerificationURIComplete string `json:"verificationUriComplete"`
	// UserCode: 用户码
	//
	// UserCode: short user code
	UserCode string `json:"userCode"`
	// ExpiresIn: 设备码有效期秒数
	//
	// ExpiresIn: device code lifetime in seconds
	ExpiresIn int `json:"expiresIn"`
	// Interval: 轮询间隔秒数
	//
	// Interval: polling interval in seconds
	Interval int `json:"interval"`
	// MemoryOnly: 凭据库是否不可用
	//
	// MemoryOnly: whether OS credential store is unavailable
	MemoryOnly bool `json:"memoryOnly"`
}

// State: 当前连接的非敏感状态
//
// State: non-sensitive state of the current connection
type State struct {
	// Authenticated: 已完成设备授权与连接登记
	//
	// Authenticated: device authorization and connection registration completed
	Authenticated bool `json:"authenticated"`
	// Ready: 已完成本人委托，可以调用管理工具
	//
	// Ready: user delegation completed and management calls available
	Ready bool `json:"ready"`
	// NeedsUserAction: 需要本人打开委托链接
	//
	// NeedsUserAction: user must open the delegation link
	NeedsUserAction bool `json:"needsUserAction"`
	// DelegationURL: 本人一次性授权链接
	//
	// DelegationURL: one-time delegation URL for the user
	DelegationURL string `json:"delegationUrl,omitempty"`
	// ConnectionID: 连接 ID
	//
	// ConnectionID: connection ID
	ConnectionID string `json:"connectionId,omitempty"`
	// Subject: 已授权用户 sub
	//
	// Subject: authorized user subject
	Subject string `json:"subject,omitempty"`
	// LoginName: 登录名，仅展示
	//
	// LoginName: display-only login name
	LoginName string `json:"loginName,omitempty"`
	// Issuer: 目标身份签发方
	//
	// Issuer: target identity issuer
	Issuer string `json:"issuer,omitempty"`
	// MemoryOnly: 凭据仅驻内存
	//
	// MemoryOnly: credentials are memory-only
	MemoryOnly bool `json:"memoryOnly"`
	// Error: 最近一次登录错误
	//
	// Error: latest login error
	Error string `json:"error,omitempty"`
}

// Discovery: 实例公开发现响应
//
// Discovery: public instance discovery response
type Discovery struct {
	// Issuer: 可信签发方
	//
	// Issuer: trusted issuer
	Issuer string `json:"issuer"`
	// DeviceAuthorizationEndpoint: RFC 8628 端点
	//
	// DeviceAuthorizationEndpoint: RFC 8628 endpoint
	DeviceAuthorizationEndpoint string `json:"deviceAuthorizationEndpoint"`
	// TokenEndpoint: ZITADEL 令牌端点
	//
	// TokenEndpoint: ZITADEL token endpoint
	TokenEndpoint string `json:"tokenEndpoint"`
	// LocalClientID: Native 公开客户端 ID
	//
	// LocalClientID: public Native client ID
	LocalClientID string `json:"localClientId"`
	// Scope: 设备授权范围
	//
	// Scope: device authorization scope
	Scope string `json:"scope"`
}

// Session: 一条本地 MCP 连接；远程 HTTP 模式使用请求级令牌覆盖
//
// Session: one local MCP connection; remote HTTP mode supplies a per-request token
type Session struct {
	// BaseURL: 目标 BFF 地址
	//
	// BaseURL: target BFF base URL
	BaseURL string
	// StatePath: 兼容旧启动参数，新模型不使用明文会话文件
	//
	// StatePath: kept for CLI compatibility; the new model never stores plaintext sessions
	StatePath string
	// httpClient: 受限 HTTP 客户端
	//
	// httpClient: bounded HTTP client
	httpClient *http.Client

	mu            sync.Mutex
	disc          Discovery
	interval      int
	expiresAt     time.Time
	deviceToken   string
	connID        string
	delegationURL string
	subject       string
	loginName     string
	bffToken      string
	bffExp        time.Time
	loginErr      error
	keyOK         bool
	keyUser       string
	cancelPoll    context.CancelFunc
}

const keyringService = "honlader-mcp"

// New: 构造会话并探测操作系统凭据库
//
// New: construct a session and probe the OS credential store
func New(baseURL, statePath string) (*Session, error) {
	s := &Session{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		StatePath:  statePath,
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
	probe := "honlader-mcp:keyring-probe"
	var value string
	if keyringCall(func() error { return keyring.Set(keyringService, probe, "1") }, 300*time.Millisecond) == nil {
		if keyringCall(func() error {
			var err error
			value, err = keyring.Get(keyringService, probe)
			return err
		}, 300*time.Millisecond) == nil && value == "1" {
			s.keyOK = true
			_ = keyringCall(func() error { return keyring.Delete(keyringService, probe) }, 300*time.Millisecond)
		}
	}
	return s, nil
}

// keyringCall: 为操作系统凭据库调用设置超时，避免无会话总线时 dbus autolaunch 阻塞
//
// keyringCall: bound OS credential store calls so dbus autolaunch cannot block startup
func keyringCall(fn func() error, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		return errors.New("credential store timeout")
	}
}

// StartLogin: 发起 RFC 8628 设备授权，返回用户需在浏览器打开的链接与用户码
//
// StartLogin: start RFC 8628 device authorization and return the URL and user code
func (s *Session) StartLogin(ctx context.Context) (*LoginInfo, error) {
	disc, err := s.discover(ctx)
	if err != nil {
		return nil, err
	}
	form := url.Values{"client_id": {disc.LocalClientID}, "scope": {disc.Scope}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.DeviceAuthorizationEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("device authorization failed: %s", strings.TrimSpace(string(raw)))
	}
	var dev struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int    `json:"expires_in"`
		Interval                int    `json:"interval"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&dev); err != nil || dev.DeviceCode == "" {
		return nil, errors.New("invalid device authorization response")
	}
	if dev.Interval < 1 {
		dev.Interval = 5
	}
	s.mu.Lock()
	if s.cancelPoll != nil {
		s.cancelPoll()
	}
	pollCtx, cancel := context.WithCancel(context.Background())
	s.cancelPoll = cancel
	s.disc = disc
	s.interval = dev.Interval
	s.expiresAt = time.Now().Add(time.Duration(dev.ExpiresIn) * time.Second)
	s.loginErr = nil
	s.bffToken = ""
	s.bffExp = time.Time{}
	s.mu.Unlock()
	go s.pollDevice(pollCtx, dev.DeviceCode, dev.Interval, s.expiresAt)
	return &LoginInfo{
		Issuer:                  disc.Issuer,
		VerificationURI:         dev.VerificationURI,
		VerificationURIComplete: dev.VerificationURIComplete,
		UserCode:                dev.UserCode,
		ExpiresIn:               dev.ExpiresIn,
		Interval:                dev.Interval,
		MemoryOnly:              !s.keyOK,
	}, nil
}

func (s *Session) pollDevice(ctx context.Context, deviceCode string, interval int, deadline time.Time) {
	for {
		if ctx.Err() != nil || time.Now().After(deadline) {
			s.mu.Lock()
			if s.loginErr == nil && !s.authenticatedLocked() {
				s.loginErr = errors.New("device code expired; call honlader_login again")
			}
			s.mu.Unlock()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(interval) * time.Second):
		}
		s.mu.Lock()
		disc := s.disc
		s.mu.Unlock()
		form := url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code": {deviceCode},
			"client_id":   {disc.LocalClientID},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.TokenEndpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := s.httpClient.Do(req)
		if err != nil {
			continue
		}
		var tr struct {
			AccessToken string `json:"access_token"`
			Error       string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tr)
		_ = resp.Body.Close()
		switch tr.Error {
		case "":
			if tr.AccessToken == "" {
				continue
			}
			if err := s.registerConnection(ctx, tr.AccessToken); err != nil {
				s.mu.Lock()
				s.loginErr = err
				s.mu.Unlock()
				return
			}
			s.mu.Lock()
			s.deviceToken = tr.AccessToken
			s.mu.Unlock()
			_ = s.saveCredential()
			return
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 5
			continue
		default:
			s.mu.Lock()
			s.loginErr = fmt.Errorf("device authorization %s", tr.Error)
			s.mu.Unlock()
			return
		}
	}
}

func (s *Session) registerConnection(ctx context.Context, deviceToken string) error {
	resp, err := s.DoWithToken(ctx, http.MethodPost, "/api/v1/mcp/connections", nil, mustJSON(map[string]any{"label": "Local AI Client"}), "", deviceToken)
	if err != nil {
		return err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return fmt.Errorf("connection registration failed (HTTP %d): %s", resp.Status, string(resp.Body))
	}
	var out struct {
		ConnectionID  string `json:"connectionId"`
		DelegationURL string `json:"delegationUrl"`
		Subject       string `json:"subject"`
		LoginName     string `json:"loginName"`
	}
	if err := json.Unmarshal(resp.Body, &out); err != nil || out.ConnectionID == "" {
		return errors.New("invalid connection registration response")
	}
	s.mu.Lock()
	s.connID = out.ConnectionID
	s.delegationURL = out.DelegationURL
	s.subject = out.Subject
	s.loginName = out.LoginName
	s.keyUser = keyUser(s.BaseURL, s.disc.LocalClientID, out.Subject, out.ConnectionID)
	s.mu.Unlock()
	if s.keyOK {
		if err := keyringCall(func() error { return keyring.Set(keyringService, s.keyUser, deviceToken) }, 2*time.Second); err != nil {
			s.mu.Lock()
			s.keyOK = false
			s.mu.Unlock()
		}
	}
	return nil
}

// State: 返回当前连接状态，不返回任何凭据
//
// State: return non-sensitive connection state, never credentials
func (s *Session) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := State{
		Authenticated:   s.authenticatedLocked(),
		Ready:           s.bffToken != "" && time.Now().Before(s.bffExp),
		NeedsUserAction: s.authenticatedLocked() && s.delegationURL != "",
		DelegationURL:   s.delegationURL,
		ConnectionID:    s.connID,
		Subject:         s.subject,
		LoginName:       s.loginName,
		Issuer:          s.disc.Issuer,
		MemoryOnly:      !s.keyOK,
	}
	if s.loginErr != nil {
		st.Error = s.loginErr.Error()
	}
	return st
}

func (s *Session) authenticatedLocked() bool {
	return s.connID != "" && s.deviceToken != ""
}

// Ensure: 确保已取得 BFF 受限令牌；未委托时返回本人授权链接
//
// Ensure: ensure a BFF-bound token, returning the delegation URL when needed
func (s *Session) Ensure(ctx context.Context) error {
	s.mu.Lock()
	if s.bffToken != "" && time.Now().Before(s.bffExp) {
		s.mu.Unlock()
		return nil
	}
	if !s.authenticatedLocked() {
		err := s.loginErr
		if err == nil {
			err = errors.New("not logged in; call honlader_login")
		}
		s.mu.Unlock()
		return err
	}
	deviceToken, connID := s.deviceToken, s.connID
	s.mu.Unlock()
	payload := mustJSON(map[string]any{"connectionId": connID})
	resp, err := s.DoWithToken(ctx, http.MethodPost, "/api/v1/mcp/local/token", nil, payload, "", deviceToken)
	if err != nil {
		return err
	}
	if resp.Status != http.StatusOK {
		var out struct {
			Code          string `json:"code"`
			Message       string `json:"message"`
			DelegationURL string `json:"delegationUrl"`
		}
		_ = json.Unmarshal(resp.Body, &out)
		if out.DelegationURL != "" {
			s.mu.Lock()
			s.delegationURL = out.DelegationURL
			s.mu.Unlock()
		}
		return fmt.Errorf("authorization not ready (%s): open %s in your browser to complete delegation", out.Code, out.DelegationURL)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(resp.Body, &out); err != nil || out.AccessToken == "" {
		return errors.New("invalid local token response")
	}
	s.mu.Lock()
	s.bffToken = out.AccessToken
	s.bffExp = time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)
	s.delegationURL = ""
	s.mu.Unlock()
	return nil
}

// Logout: 撤销本连接并清理本地凭据
//
// Logout: revoke this connection and clear local credentials
func (s *Session) Logout(ctx context.Context) error {
	s.mu.Lock()
	token, keyUser := s.bffToken, s.keyUser
	if s.cancelPoll != nil {
		s.cancelPoll()
	}
	s.mu.Unlock()
	if token != "" {
		_, _ = s.DoWithToken(ctx, http.MethodPost, "/api/v1/mcp/logout", nil, nil, "", token)
	}
	if keyUser != "" && s.keyOK {
		_ = keyringCall(func() error { return keyring.Delete(keyringService, keyUser) }, 2*time.Second)
	}
	s.mu.Lock()
	s.deviceToken, s.bffToken, s.connID, s.delegationURL, s.subject, s.loginName = "", "", "", "", "", ""
	s.bffExp = time.Time{}
	s.loginErr = nil
	s.mu.Unlock()
	return nil
}

// WithToken: 构造仅含本次请求受限令牌的会话副本，绝不写入进程级状态
//
// WithToken: build a request-scoped session clone carrying only the exchanged token
func (s *Session) WithToken(token string) *Session {
	clone := &Session{
		BaseURL:    s.BaseURL,
		StatePath:  s.StatePath,
		httpClient: s.httpClient,
		bffToken:   token,
		bffExp:     time.Now().Add(5 * time.Minute),
	}
	return clone
}

// Do: 使用当前连接的 BFF 令牌执行管理或运维调用，并在本人审批后自动继续
//
// Do: call BFF with the current connection's token, auto-continuing after approval
func (s *Session) Do(ctx context.Context, method, path string, query url.Values, body []byte, orgID string) (Result, error) {
	if err := s.Ensure(ctx); err != nil {
		return Result{}, err
	}
	s.mu.Lock()
	token := s.bffToken
	s.mu.Unlock()
	return s.DoWithToken(ctx, method, path, query, body, orgID, token)
}

// DoTool: 执行 MCP 工具调用，携带可选审批 ID 与规范化请求摘要。
// 命中 Ask 策略时 BFF 直接返回 200 approval_required，客户端立即把链接和 requestId 交给 AI，不再轮询。
//
// DoTool: call an MCP tool with an optional approval ID and canonical request digest.
// Under Ask policy the BFF returns HTTP 200 approval_required immediately; never poll.
func (s *Session) DoTool(ctx context.Context, method, path string, query url.Values, body []byte, orgID, approvalID, opID, download string) (Result, error) {
	if err := s.Ensure(ctx); err != nil {
		return Result{}, err
	}
	s.mu.Lock()
	token := s.bffToken
	s.mu.Unlock()
	u := s.BaseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return Result{}, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if orgID != "" {
		req.Header.Set("X-Console-Org", orgID)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if approvalID != "" {
		req.Header.Set("X-HonLader-Approval-Id", approvalID)
		sum := sha256.Sum256([]byte(strings.Join([]string{method, path, query.Encode(), string(body), orgID, opID}, "\n")))
		req.Header.Set("X-HonLader-Request-Digest", hex.EncodeToString(sum[:]))
	}
	if download != "" {
		req.Header.Set("X-HonLader-Download", download)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return Result{}, err
	}
	return Result{Status: resp.StatusCode, Body: raw}, nil
}

// DoWithToken: 使用指定令牌执行请求，命中审批待办直接返回结果，不做轮询
//
// DoWithToken: perform a request with an explicit token, returning approval responses directly
func (s *Session) DoWithToken(ctx context.Context, method, path string, query url.Values, body []byte, orgID, token string) (Result, error) {
	u := s.BaseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return Result{}, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if orgID != "" {
		req.Header.Set("X-Console-Org", orgID)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return Result{}, err
	}
	return Result{Status: resp.StatusCode, Body: raw}, nil
}

func (s *Session) discover(ctx context.Context) (Discovery, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.BaseURL+"/api/v1/mcp/discovery", nil)
	if err != nil {
		return Discovery{}, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return Discovery{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Discovery{}, fmt.Errorf("discovery HTTP %d", resp.StatusCode)
	}
	var d Discovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&d); err != nil || d.DeviceAuthorizationEndpoint == "" || d.LocalClientID == "" {
		return Discovery{}, errors.New("invalid discovery document")
	}
	return d, nil
}

func (s *Session) saveCredential() error {
	if !s.keyOK {
		return errors.New("OS credential store unavailable")
	}
	s.mu.Lock()
	keyUser, deviceToken := s.keyUser, s.deviceToken
	s.mu.Unlock()
	if keyUser == "" || deviceToken == "" {
		return nil
	}
	return keyringCall(func() error { return keyring.Set(keyringService, keyUser, deviceToken) }, 2*time.Second)
}

func keyUser(baseURL, clientID, sub, connID string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{baseURL, clientID, sub, connID}, "|")))
	return hex.EncodeToString(sum[:16])
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
