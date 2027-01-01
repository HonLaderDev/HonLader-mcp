// Package session manages the MCP's browser-delegated Console login.
//
// 包 session 管理 MCP 的浏览器委托登录态：给用户授权 URL，后台轮询 BFF 登录结果并复用会话 Cookie 与 CSRF。
package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookie = "hl_console_session"
	csrfCookie    = "hl_console_csrf"
	csrfHeader    = "X-CSRF-Token"
	orgHeader     = "X-Console-Org"
)

// ErrNotLoggedIn indicates that the user has not completed browser login yet.
//
// ErrNotLoggedIn 表示用户尚未完成浏览器登录。
var ErrNotLoggedIn = errors.New("not logged in: call honlader_login and open the returned URL in a browser")

// Saved is the minimal on-disk session state (chmod 0600).
//
// Saved 是落盘的最小会话状态（0600）。
type Saved struct {
	SessionToken string   `json:"session_token"`
	CSRFCookie   string   `json:"csrf_cookie"`
	CSRFHeader   string   `json:"csrf_header"`
	Subject      string   `json:"subject"`
	Permissions  []string `json:"permissions"`
	Cookies      []Cookie `json:"cookies,omitempty"`
}

// Cookie stores one cookie for restoring the jar.
//
// Cookie 保存一个用于恢复 CookieJar 的条目。
type Cookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Result is one API response.
//
// Result 表示一次 API 响应。
type Result struct {
	Status int
	Body   []byte
}

// Session holds the HTTP client, cookie jar and login state.
//
// Session 持有 HTTP 客户端、CookieJar 与登录状态。
type Session struct {
	BaseURL string
	State   string

	mu        sync.Mutex
	client    *http.Client
	jar       *http.CookieJar
	csrf      string
	subject   string
	perms     []string
	auth      bool
	loginID   string
	loginErr  error
	loginDone chan struct{}
}

// New creates a session and restores a previously saved one if available.
//
// New 创建会话，并尝试恢复此前保存的登录态。
func New(baseURL, statePath string) (*Session, error) {
	var jar http.CookieJar
	var err error
	jar, err = cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	s := &Session{
		BaseURL: strings.TrimRight(baseURL, "/"),
		State:   statePath,
		jar:     &jar,
		client:  &http.Client{Jar: jar, Timeout: 30 * time.Second},
	}
	if statePath != "" {
		_ = s.restore()
	}
	return s, nil
}

func (s *Session) restore() error {
	raw, err := os.ReadFile(s.State)
	if err != nil {
		return err
	}
	var sv Saved
	if err := json.Unmarshal(raw, &sv); err != nil {
		return err
	}
	if sv.SessionToken == "" {
		return errors.New("empty session token")
	}
	u, err := url.Parse(s.BaseURL)
	if err != nil {
		return err
	}
	cookies := sv.Cookies
	if len(cookies) == 0 {
		cookies = []Cookie{
			{Name: sessionCookie, Value: sv.SessionToken},
			{Name: csrfCookie, Value: sv.CSRFCookie},
		}
	}
	list := make([]*http.Cookie, 0, len(cookies))
	for _, c := range cookies {
		list = append(list, &http.Cookie{Name: c.Name, Value: c.Value, Path: "/"})
	}
	(*s.jar).SetCookies(u, list)
	state, err := s.authState(context.Background())
	if err != nil || !state.Authenticated {
		(*s.jar).SetCookies(u, nil)
		return errors.New("saved session expired")
	}
	s.mu.Lock()
	if state.CSRF != nil {
		s.csrf = *state.CSRF
	} else {
		// /auth/state only echoes csrfToken when the request also carries the
		// X-CSRF-Token header; a restored session uses the stored CSRF cookie.
		for _, c := range (*s.jar).Cookies(u) {
			if c.Name == csrfCookie {
				s.csrf = c.Value
			}
		}
	}
	s.subject = state.Subject
	s.perms = state.Permissions
	s.auth = true
	s.mu.Unlock()
	return nil
}

func (s *Session) save() {
	if s.State == "" {
		return
	}
	u, err := url.Parse(s.BaseURL)
	if err != nil {
		return
	}
	sv := Saved{
		Subject:     s.subject,
		Permissions: s.perms,
		CSRFHeader:  s.csrf,
	}
	for _, c := range (*s.jar).Cookies(u) {
		sv.Cookies = append(sv.Cookies, Cookie{Name: c.Name, Value: c.Value})
		if c.Name == sessionCookie {
			sv.SessionToken = c.Value
		}
		if c.Name == csrfCookie {
			sv.CSRFCookie = c.Value
		}
	}
	if sv.SessionToken == "" {
		return
	}
	data, err := json.MarshalIndent(sv, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.State), 0o700)
	_ = os.WriteFile(s.State, data, 0o600)
}

// State is the BFF /auth/state response.
//
// State 对应 BFF /auth/state 响应。
type State struct {
	Authenticated bool     `json:"authenticated"`
	Subject       string   `json:"subject"`
	CSRF          *string  `json:"csrfToken"`
	Permissions   []string `json:"permissions"`
}

func (s *Session) authState(ctx context.Context) (State, error) {
	resp, err := s.Do(ctx, http.MethodGet, "/api/v1/auth/state", nil, nil, "")
	if err != nil {
		return State{}, err
	}
	var st State
	if err := json.Unmarshal(resp.Body, &st); err != nil {
		return State{}, err
	}
	return st, nil
}

// StartLogin starts a BFF login transaction, starts polling in the background,
// and returns the URL the user must open in a browser.
//
// StartLogin 发起 BFF 登录事务，后台轮询结果，并返回需要用户在浏览器打开的 URL。
func (s *Session) StartLogin(ctx context.Context) (string, error) {
	s.mu.Lock()
	if s.auth {
		s.mu.Unlock()
		return "", errors.New("already logged in")
	}
	if s.loginDone != nil {
		select {
		case <-s.loginDone:
		default:
			s.mu.Unlock()
			return "", errors.New("login already in progress; wait for it to finish")
		}
	}
	s.mu.Unlock()

	resp, err := s.Do(ctx, http.MethodPost, "/api/v1/auth/login/start", nil, []byte("{}"), "")
	if err != nil {
		return "", err
	}
	var start struct {
		LoginID       string `json:"loginId"`
		AuthorizeURL  string `json:"authorizeUrl"`
		LoginIDS      string `json:"login_id"`
		AuthorizeURLS string `json:"authorize_url"`
	}
	if err := json.Unmarshal(resp.Body, &start); err != nil {
		return "", fmt.Errorf("invalid login/start response: %s", string(resp.Body))
	}
	if start.LoginID == "" {
		start.LoginID = start.LoginIDS
	}
	if start.AuthorizeURL == "" {
		start.AuthorizeURL = start.AuthorizeURLS
	}
	if start.LoginID == "" || start.AuthorizeURL == "" {
		return "", fmt.Errorf("invalid login/start response: %s", string(resp.Body))
	}
	done := make(chan struct{})
	s.mu.Lock()
	s.loginID = start.LoginID
	s.loginErr = nil
	s.loginDone = done
	s.mu.Unlock()

	go s.poll(start.LoginID, done)
	return start.AuthorizeURL, nil
}

func (s *Session) poll(loginID string, done chan struct{}) {
	defer close(done)
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		q := url.Values{"login_id": {loginID}}
		hdr := http.Header{"X-Login-Result-Peek": {"1"}}
		resp, err := s.do(context.Background(), http.MethodGet, "/api/v1/auth/login/status", q, nil, "", hdr)
		if err == nil && resp.Status == http.StatusOK {
			var ok struct {
				Status    string  `json:"status"`
				Subject   *string `json:"subject"`
				CSRFToken *string `json:"csrfToken"`
			}
			_ = json.Unmarshal(resp.Body, &ok)
			st, err := s.authState(context.Background())
			if err != nil || !st.Authenticated {
				s.mu.Lock()
				s.loginErr = errors.New("session not active after login status OK")
				s.mu.Unlock()
				return
			}
			s.mu.Lock()
			s.auth = true
			s.subject = st.Subject
			s.perms = st.Permissions
			if st.CSRF != nil {
				s.csrf = *st.CSRF
			} else if ok.CSRFToken != nil {
				s.csrf = *ok.CSRFToken
			}
			s.mu.Unlock()
			s.save()
			return
		}
		if os.Getenv("HONLADER_MCP_DEBUG") != "" {
			fmt.Fprintf(os.Stderr, "poll status=%d body=%s err=%v\n", resp.Status, string(resp.Body), err)
		}
		if err == nil && resp.Status == http.StatusGone {
			s.mu.Lock()
			s.loginErr = errors.New("login transaction expired; call honlader_login again")
			s.mu.Unlock()
			return
		}
		time.Sleep(1 * time.Second)
	}
	s.mu.Lock()
	s.loginErr = errors.New("login timed out; call honlader_login again")
	s.mu.Unlock()
}

// Ensure waits for a pending browser login and returns ErrNotLoggedIn otherwise.
//
// Ensure 等待进行中的浏览器登录完成；否则返回 ErrNotLoggedIn。
func (s *Session) Ensure(ctx context.Context) error {
	s.mu.Lock()
	if s.auth {
		s.mu.Unlock()
		return nil
	}
	done := s.loginDone
	s.mu.Unlock()
	if done == nil {
		return ErrNotLoggedIn
	}
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.auth {
		return nil
	}
	if s.loginErr != nil {
		return s.loginErr
	}
	return ErrNotLoggedIn
}

// Info returns current authentication state.
//
// Info 返回当前登录态信息。
func (s *Session) Info() (bool, string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auth, s.subject, append([]string{}, s.perms...)
}

// Do sends one request to BFF with session cookies and CSRF header on writes.
//
// Do 向 BFF 发送一次请求，写操作自动附带 CSRF 头与组织范围头。
func (s *Session) Do(ctx context.Context, method, path string, query url.Values, body []byte, orgID string) (Result, error) {
	return s.do(ctx, method, path, query, body, orgID, nil)
}

func (s *Session) do(ctx context.Context, method, path string, query url.Values, body []byte, orgID string, extra http.Header) (Result, error) {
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
	if method != http.MethodGet && method != http.MethodHead {
		s.mu.Lock()
		csrf := s.csrf
		s.mu.Unlock()
		if csrf != "" {
			req.Header.Set(csrfHeader, csrf)
		}
	}
	if orgID != "" {
		req.Header.Set(orgHeader, orgID)
	}
	for k, vals := range extra {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if os.Getenv("HONLADER_MCP_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "REQ %s %s host=%s cookies=%v org=%s csrf=%s\n",
			method, u, req.Host, req.Cookies(), orgID, req.Header.Get(csrfHeader))
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return Result{}, err
	}
	return Result{Status: resp.StatusCode, Body: out}, nil
}

// Logout destroys the MCP session and removes the saved state.
//
// Logout 销毁 MCP 会话并清除落盘状态。
func (s *Session) Logout(ctx context.Context) error {
	if err := s.Ensure(ctx); err == nil {
		_, _ = s.Do(ctx, http.MethodPost, "/api/v1/auth/logout", nil, []byte("{}"), "")
	}
	s.mu.Lock()
	s.auth = false
	s.subject = ""
	s.perms = nil
	s.csrf = ""
	s.loginID = ""
	s.loginDone = nil
	s.mu.Unlock()
	if s.State != "" {
		_ = os.Remove(s.State)
	}
	return nil
}
