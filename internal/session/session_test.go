package session

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDeviceAuthorizationDelegationAndApproval(t *testing.T) {
	var polls atomic.Int32
	var delegated atomic.Bool
	var decided atomic.Bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/mcp/discovery":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": srv.URL, "deviceAuthorizationEndpoint": srv.URL + "/device",
				"tokenEndpoint": srv.URL + "/token", "localClientId": "client-1",
				"scope": "openid profile offline_access",
			})
		case r.URL.Path == "/device":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code": "dc", "user_code": "ABCD-EFGH",
				"verification_uri":          srv.URL + "/verify",
				"verification_uri_complete": srv.URL + "/verify?user_code=ABCD-EFGH",
				"expires_in":                300, "interval": 1,
			})
		case r.URL.Path == "/token":
			if polls.Add(1) == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "authorization_pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "device-token"})
		case r.URL.Path == "/api/v1/mcp/connections":
			if r.Header.Get("Authorization") != "Bearer device-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"connectionId": "conn-1", "delegationRequired": true,
				"delegationUrl": srv.URL + "/delegate", "subject": "sub-1",
			})
		case r.URL.Path == "/api/v1/mcp/local/token":
			if !delegated.Load() {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{"code": "DELEGATION_REQUIRED", "delegationUrl": srv.URL + "/delegate"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "bff-token", "expires_in": 900})
		case r.URL.Path == "/api/v1/users" && r.Method == http.MethodPost:
			if r.Header.Get("Authorization") != "Bearer bff-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "approval_required", "requestId": "req-1", "consoleUrl": srv.URL + "/approvals/req-1",
			})
		case r.URL.Path == "/api/v1/mcp/approvals/req-1":
			if !decided.Load() {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "resultStatus": 201, "resultBody": `{"id":"u1"}`})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	s, err := New(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Ensure(context.Background()); err == nil || !strings.Contains(err.Error(), "honlader_login") {
		t.Fatalf("Ensure before login = %v", err)
	}
	info, err := s.StartLogin(context.Background())
	if err != nil || info.UserCode != "ABCD-EFGH" {
		t.Fatalf("StartLogin = %+v, %v", info, err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if s.State().Authenticated {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !s.State().Authenticated || !s.State().NeedsUserAction {
		t.Fatalf("unexpected state after device auth: %+v", s.State())
	}
	if err := s.Ensure(context.Background()); err == nil || !strings.Contains(err.Error(), "DELEGATION_REQUIRED") {
		t.Fatalf("Ensure before delegation = %v", err)
	}
	delegated.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go func() {
		time.Sleep(3 * time.Second)
		decided.Store(true)
	}()
	res, err := s.Do(ctx, http.MethodPost, "/api/v1/users", nil, []byte(`{}`), "")
	if err != nil || res.Status != 201 || string(res.Body) != `{"id":"u1"}` {
		t.Fatalf("Do = %+v, %v", res, err)
	}
	if err := s.Logout(ctx); err != nil || s.State().Authenticated {
		t.Fatalf("Logout = %v, state=%+v", err, s.State())
	}
}

func TestWithTokenIsRequestScoped(t *testing.T) {
	s, err := New("http://localhost:8080", "")
	if err != nil {
		t.Fatal(err)
	}
	scoped := s.WithToken("bff-token")
	if scoped.bffToken != "bff-token" || s.bffToken != "" {
		t.Fatal("WithToken leaked into parent session")
	}
}
