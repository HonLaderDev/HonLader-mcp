package session

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestBrowserLoginAndCSRF(t *testing.T) {
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/login/start":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"login_id":      "0123456789abcdef",
				"authorize_url": "http://idp/authorize",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/auth/login/status":
			if polls.Add(1) == 1 {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "sess-1", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: "tok-1", Path: "/"})
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "OK", "subject": "42", "csrfToken": "tok-1"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/auth/state":
			if c, err := r.Cookie(sessionCookie); err != nil || c.Value != "sess-1" {
				t.Errorf("missing session cookie: %v", err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"authenticated": true, "subject": "42", "csrfToken": "tok-1",
				"permissions": []string{"console.admin"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/users":
			if got := r.Header.Get(csrfHeader); got != "tok-1" {
				t.Errorf("CSRF header = %q, want tok-1", got)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"u1"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	state := filepath.Join(t.TempDir(), "session.json")
	s, err := New(srv.URL, state)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Ensure(context.Background()); err != ErrNotLoggedIn {
		t.Fatalf("Ensure before login = %v, want ErrNotLoggedIn", err)
	}
	u, err := s.StartLogin(context.Background())
	if err != nil || u != "http://idp/authorize" {
		t.Fatalf("StartLogin = %q, %v", u, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.Ensure(ctx); err != nil {
		t.Fatalf("Ensure after login: %v", err)
	}
	ok, sub, perms := s.Info()
	if !ok || sub != "42" || len(perms) != 1 {
		t.Fatalf("Info = %v %q %v", ok, sub, perms)
	}
	res, err := s.Do(ctx, http.MethodPost, "/api/v1/users", nil, []byte(`{}`), "")
	if err != nil || res.Status != http.StatusCreated {
		t.Fatalf("Do = %+v, %v", res, err)
	}

	// Restore in a new instance from the saved state file.
	s2, err := New(srv.URL, state)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.Ensure(ctx); err != nil {
		t.Fatalf("restored session invalid: %v", err)
	}
	if err := s2.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := s2.Info(); ok {
		t.Fatal("still logged in after logout")
	}
}
