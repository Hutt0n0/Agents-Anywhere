package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/anywhere-labs/agents-anywhere/orches-cli/internal/config"
)

// The loopback LocalRouter hands out `aa.v3.LocalAdmin` only to a caller presenting a token whose principal is
// `local_admin`; the CLI is such a caller. These tests pin the client half of that boundary: without an admin token
// no client is constructed at all (the CLI never falls back to an unauthenticated call), and when it does call it
// always sends the token, scoped to the LocalAdmin service path.

func TestNewLocalAdminHTTPRequiresURLAndToken(t *testing.T) {
	cases := []struct {
		name string
		disc *config.LocalAdminDiscovery
	}{
		{"nil discovery", nil},
		{"no http url", &config.LocalAdminDiscovery{AdminToken: "adm_tok"}},
		{"no admin token", &config.LocalAdminDiscovery{HTTPURL: "http://127.0.0.1:18901"}},
		{"blank token", &config.LocalAdminDiscovery{HTTPURL: "http://127.0.0.1:18901", AdminToken: "   "}},
		{"blank url", &config.LocalAdminDiscovery{HTTPURL: "  ", AdminToken: "adm_tok"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if client := NewLocalAdminHTTP(tc.disc, nil); client != nil {
				t.Fatalf("expected nil client (fail closed), got %+v", client)
			}
		})
	}

	client := NewLocalAdminHTTP(&config.LocalAdminDiscovery{
		HTTPURL:    "http://127.0.0.1:18901/",
		AdminToken: "adm_tok",
	}, nil)
	if client == nil {
		t.Fatal("expected a client for a complete discovery record")
	}
	if client.BaseURL != "http://127.0.0.1:18901" {
		t.Fatalf("base url should be trimmed of the trailing slash, got %q", client.BaseURL)
	}
	if client.AdminToken != "adm_tok" {
		t.Fatalf("token should be trimmed and retained, got %q", client.AdminToken)
	}
}

func TestLocalAdminCallsSendBearerTokenToTheLocalAdminServicePath(t *testing.T) {
	var seenPath, seenAuth, seenMethod, seenContentType string
	var seenBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenAuth = r.Header.Get("Authorization")
		seenMethod = r.Method
		seenContentType = r.Header.Get("Content-Type")
		seenBody = map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&seenBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"pid":1,"device_id":"dev_1","logged_in":true,"online":true,"mode":"managed","allow_mcp":true}`))
	}))
	defer server.Close()

	client := NewLocalAdminHTTP(&config.LocalAdminDiscovery{
		HTTPURL:    server.URL,
		AdminToken: "adm_secret_token",
	}, server.Client())
	if client == nil {
		t.Fatal("expected a client")
	}

	status, err := client.Status(context.Background())
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !status.LoggedIn || status.DeviceID != "dev_1" {
		t.Fatalf("unexpected status %+v", status)
	}
	if seenMethod != http.MethodPost {
		t.Fatalf("expected POST, got %s", seenMethod)
	}
	if seenPath != "/v1/call/aa.v3.LocalAdmin/status" {
		t.Fatalf("unexpected path %q", seenPath)
	}
	if seenAuth != "Bearer adm_secret_token" {
		t.Fatalf("expected the admin token in the Authorization header, got %q", seenAuth)
	}
	if seenContentType != "application/json" {
		t.Fatalf("unexpected content type %q", seenContentType)
	}
	if seenBody == nil {
		t.Fatal("expected a JSON body")
	}
}

func TestLocalAdminAccessTokenCallSendsMinValidity(t *testing.T) {
	var body map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.Header.Get("Authorization") != "Bearer adm_t" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"unauthenticated"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"aamcp_x","server_url":"https://aa.example.test","user_id":"u1","access_level":"full"}`))
	}))
	defer server.Close()

	client := NewLocalAdminHTTP(&config.LocalAdminDiscovery{HTTPURL: server.URL, AdminToken: "adm_t"}, server.Client())
	token, err := client.GetAccessToken(context.Background(), 60)
	if err != nil {
		t.Fatalf("get access token: %v", err)
	}
	if token.AccessToken != "aamcp_x" {
		t.Fatalf("unexpected token %+v", token)
	}
	if got, ok := body["min_validity_seconds"].(float64); !ok || int(got) != 60 {
		t.Fatalf("expected min_validity_seconds=60 in the payload, got %#v", body)
	}
}

// A missing/incorrect token is answered with 401 (or 403 for the wrong principal); both must classify as an auth
// failure with a re-login hint rather than a generic error, otherwise the CLI would hide a credential problem.
func TestLocalAdminAuthFailuresMapToExitAuth(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"401 unauthenticated", http.StatusUnauthorized, `{"error":{"code":"unauthenticated","message":"Unauthorized: valid Bearer token required"}}`},
		{"403 wrong principal", http.StatusForbidden, `{"error":{"code":"permission_denied","message":"aa.v3.LocalAdmin requires local admin credentials","details":{"reason":"local_admin_required"}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			client := NewLocalAdminHTTP(&config.LocalAdminDiscovery{HTTPURL: server.URL, AdminToken: "adm_wrong"}, server.Client())
			_, err := client.Status(context.Background())
			if err == nil {
				t.Fatal("expected an error for a rejected admin call")
			}
			var clientErr *ClientError
			if !errors.As(err, &clientErr) {
				t.Fatalf("expected a ClientError, got %T: %v", err, err)
			}
			if clientErr.ExitCode != ExitAuth {
				t.Fatalf("expected ExitAuth (%d), got %d (%+v)", ExitAuth, clientErr.ExitCode, clientErr)
			}
			if clientErr.Hint == "" {
				t.Fatalf("expected a re-login hint, got %+v", clientErr)
			}
		})
	}
}

// Nothing local is trusted beyond the router: a non-JSON or empty success body must surface as an error instead of
// being treated as "no status" and letting the caller proceed.
func TestLocalAdminRejectsMalformedSuccessBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`<html>proxy error</html>`))
	}))
	defer server.Close()

	client := NewLocalAdminHTTP(&config.LocalAdminDiscovery{HTTPURL: server.URL, AdminToken: "adm_t"}, server.Client())
	if _, err := client.Status(context.Background()); err == nil {
		t.Fatal("expected an invalid-JSON error")
	}
}

func TestLocalAdminLoginStartMapsServerURLRequired(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"invalid_argument","message":"server_url required","details":{"reason":"server_url_required"}}}`))
	}))
	defer server.Close()

	client := NewLocalAdminHTTP(&config.LocalAdminDiscovery{HTTPURL: server.URL, AdminToken: "adm_t"}, server.Client())
	_, err := client.LoginStart(context.Background(), "", "")
	var clientErr *ClientError
	if !errors.As(err, &clientErr) {
		t.Fatalf("expected a ClientError, got %T: %v", err, err)
	}
	if clientErr.Code != "server_url_required" || clientErr.ExitCode != ExitUsage {
		t.Fatalf("unexpected classification %+v", clientErr)
	}
	if clientErr.Hint == "" || !contains(clientErr.Hint, "--server") {
		t.Fatalf("expected the --server hint, got %q", clientErr.Hint)
	}
}

func contains(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
