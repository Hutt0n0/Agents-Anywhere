package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/anywhere-labs/agents-anywhere/orches-cli/internal/config"
)

// LocalAdminUser mirrors connector-v3 LocalAdmin user metadata.
type LocalAdminUser struct {
	ID    string `json:"id"`
	Email string `json:"email,omitempty"`
	Name  string `json:"name,omitempty"`
}

// LocalAdminStatus mirrors `aa.v3.LocalAdmin/status`.
type LocalAdminStatus struct {
	PID              int             `json:"pid"`
	ConnectorVersion string          `json:"connector_version"`
	DataDir          string          `json:"data_dir"`
	DeviceID         string          `json:"device_id"`
	DeviceName       string          `json:"device_name"`
	LoggedIn         bool            `json:"logged_in"`
	Online           bool            `json:"online"`
	Mode             string          `json:"mode"`
	AllowMcp         bool            `json:"allow_mcp"`
	AllowLocalMcp    *bool           `json:"allow_local_mcp,omitempty"`
	AllowCloudMcp    *bool           `json:"allow_cloud_mcp,omitempty"`
	McpURL           string          `json:"mcp_url"`
	ServerURL        string          `json:"server_url"`
	AccessLevel      string          `json:"access_level"`
	User             *LocalAdminUser `json:"user"`
}

// LocalMcpAllowed returns whether loopback Local MCP is enabled, falling back
// to legacy `allow_mcp` when talking to older Connectors.
func (s *LocalAdminStatus) LocalMcpAllowed() bool {
	if s == nil {
		return false
	}
	if s.AllowLocalMcp != nil {
		return *s.AllowLocalMcp
	}
	return s.AllowMcp
}

// LocalAdminAuthStatus mirrors `aa.v3.LocalAdmin/auth_status`.
type LocalAdminAuthStatus struct {
	LoggedIn    bool            `json:"logged_in"`
	ProfileID   string          `json:"profile_id"`
	ServerURL   string          `json:"server_url"`
	AccessLevel string          `json:"access_level"`
	User        *LocalAdminUser `json:"user"`
}

// LocalAdminAccessToken mirrors `aa.v3.LocalAdmin/get_access_token`.
type LocalAdminAccessToken struct {
	AccessToken string `json:"access_token"`
	ServerURL   string `json:"server_url"`
	UserID      string `json:"user_id"`
	AccessLevel string `json:"access_level"`
}

// LocalAdminLoginStart mirrors `aa.v3.LocalAdmin/login_start`.
type LocalAdminLoginStart struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresAt               string `json:"expires_at"`
	IntervalSeconds         int    `json:"interval_seconds"`
	ServerURL               string `json:"server_url"`
	AccessLevel             string `json:"access_level"`
}

// LocalAdminLoginPoll mirrors `aa.v3.LocalAdmin/login_poll`.
type LocalAdminLoginPoll struct {
	State       string          `json:"state"`
	Message     string          `json:"message,omitempty"`
	AccessLevel string          `json:"access_level,omitempty"`
	ServerURL   string          `json:"server_url,omitempty"`
	User        *LocalAdminUser `json:"user,omitempty"`
}

// LocalAdminLogoutResult mirrors `aa.v3.LocalAdmin/logout`.
type LocalAdminLogoutResult struct {
	LoggedOut bool `json:"logged_out"`
	Unbound   bool `json:"unbound"`
}

// LocalAdminHTTP talks to a running Connector's LocalRouter over loopback HTTP (`/v1/call/aa.v3.LocalAdmin/*`).
// This avoids opening WebSockets and typically responds in ~2ms.
type LocalAdminHTTP struct {
	BaseURL    string
	AdminToken string
	HTTPClient *http.Client
}

func NewLocalAdminHTTP(disc *config.LocalAdminDiscovery, httpClient *http.Client) *LocalAdminHTTP {
	if disc == nil || strings.TrimSpace(disc.HTTPURL) == "" || strings.TrimSpace(disc.AdminToken) == "" {
		return nil
	}
	client := httpClient
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	return &LocalAdminHTTP{
		BaseURL:    strings.TrimRight(strings.TrimSpace(disc.HTTPURL), "/"),
		AdminToken: strings.TrimSpace(disc.AdminToken),
		HTTPClient: client,
	}
}

func (c *LocalAdminHTTP) call(ctx context.Context, method string, payload any, out any) error {
	if payload == nil {
		payload = map[string]any{}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.BaseURL+"/v1/call/aa.v3.LocalAdmin/"+method,
		bytes.NewReader(body),
	)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.AdminToken)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return localAdminError(method, resp.StatusCode, raw)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("LocalAdmin/%s invalid JSON: %w", method, err)
		}
	}
	return nil
}

func (c *LocalAdminHTTP) Status(ctx context.Context) (*LocalAdminStatus, error) {
	var out LocalAdminStatus
	if err := c.call(ctx, "status", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *LocalAdminHTTP) AuthStatus(ctx context.Context) (*LocalAdminAuthStatus, error) {
	var out LocalAdminAuthStatus
	if err := c.call(ctx, "auth_status", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *LocalAdminHTTP) GetAccessToken(ctx context.Context, minValiditySeconds int) (*LocalAdminAccessToken, error) {
	var out LocalAdminAccessToken
	if err := c.call(ctx, "get_access_token", map[string]any{"min_validity_seconds": minValiditySeconds}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *LocalAdminHTTP) LoginStart(ctx context.Context, serverURL string, accessLevel string) (*LocalAdminLoginStart, error) {
	args := map[string]any{}
	if strings.TrimSpace(serverURL) != "" {
		args["server_url"] = strings.TrimSpace(serverURL)
	}
	if strings.TrimSpace(accessLevel) != "" {
		args["access_level"] = strings.TrimSpace(accessLevel)
	}
	var out LocalAdminLoginStart
	if err := c.call(ctx, "login_start", args, &out); err != nil {
		if serverURLRequired(err) {
			return nil, &ClientError{
				Code:     "server_url_required",
				Message:  "No server is configured for sign-in: no Connector profile and no built-in default server.",
				ExitCode: ExitUsage,
				Hint:     "Pass an explicit server URL: 'orches login --server https://<your-domain>', or configure the server in the Connector first.",
			}
		}
		return nil, err
	}
	return &out, nil
}

// serverURLRequired reports whether a LocalAdmin/login_start failure is the
// Connector telling us that no server URL is configured. There is deliberately
// no baked-in official server, so the CLI must point the user at --server.
func serverURLRequired(err error) bool {
	if err == nil {
		return false
	}
	var clientErr *ClientError
	if errors.As(err, &clientErr) && clientErr.Code == "server_url_required" {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "server_url_required") || strings.Contains(msg, "server_url is required")
}

// localAdminError turns a non-2xx LocalAdmin response into a readable ClientError.
//
// The RPC layer answers with an AAP envelope,
// `{"error":{"code":"...","message":"...","details":{"reason":"..."}}}`, so reading a top-level
// `message` yielded nothing and the CLI printed the raw (and truncated) JSON body instead. Parse
// the envelope and map the well-known reasons to a stable exit code plus a `Next:` hint, the same
// way the Node CLI classifies the equivalent failures.
func localAdminError(method string, status int, raw []byte) error {
	var envelope struct {
		Error struct {
			Code    string         `json:"code"`
			Message string         `json:"message"`
			Details map[string]any `json:"details"`
		} `json:"error"`
		// Some endpoints answer with a flat shape; keep supporting it.
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &envelope)

	code := strings.TrimSpace(envelope.Error.Code)
	if code == "" {
		code = strings.TrimSpace(envelope.Code)
	}
	message := strings.TrimSpace(envelope.Error.Message)
	if message == "" {
		message = strings.TrimSpace(envelope.Message)
	}
	reason := ""
	if v, ok := envelope.Error.Details["reason"].(string); ok {
		reason = strings.TrimSpace(v)
	}

	switch {
	case reason == "server_url_required" || strings.Contains(strings.ToLower(message), "server url required"):
		return &ClientError{
			Code:     "server_url_required",
			Message:  "No server is configured for sign-in.",
			ExitCode: ExitUsage,
			Hint:     "Pass an explicit server URL: 'orches login --server https://<your-domain>'.",
		}
	case reason == "invalid_server_url":
		return &ClientError{
			Code:     "invalid_server_url",
			Message:  "That server address is not a valid http(s) URL.",
			ExitCode: ExitUsage,
			Hint:     "Check --server, for example '--server https://agents.example.com'.",
		}
	case reason == "server_unreachable" || code == "unavailable":
		return &ClientError{
			Code:     "server_unreachable",
			Message:  "Could not reach the server.",
			ExitCode: ExitError,
			Hint:     "Check the --server address, that the host is running, and your network or proxy settings.",
		}
	case status == 401 || status == 403 || strings.HasPrefix(code, "auth"):
		return &ClientError{
			Code:     codeOrDefault(code, "unauthorized"),
			Message:  messageOrDefault(message, "The server rejected this request."),
			ExitCode: ExitAuth,
			Hint:     "Run 'orches login' again, or check your access level.",
		}
	case code == "invalid_argument":
		return &ClientError{
			Code:     reasonOrElse(reason, "invalid_argument"),
			Message:  messageOrDefault(message, fmt.Sprintf("LocalAdmin/%s rejected the request.", method)),
			ExitCode: ExitUsage,
		}
	}
	return &ClientError{
		Code:     codeOrDefault(code, "error"),
		Message:  messageOrDefault(message, fmt.Sprintf("LocalAdmin/%s failed (HTTP %d).", method, status)),
		ExitCode: ExitError,
	}
}

func codeOrDefault(code, fallback string) string {
	if code == "" {
		return fallback
	}
	return code
}

func messageOrDefault(message, fallback string) string {
	if message == "" {
		return fallback
	}
	return message
}

func reasonOrElse(reason, fallback string) string {
	if reason == "" {
		return fallback
	}
	return reason
}

func (c *LocalAdminHTTP) LoginPoll(ctx context.Context) (*LocalAdminLoginPoll, error) {
	var out LocalAdminLoginPoll
	if err := c.call(ctx, "login_poll", map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *LocalAdminHTTP) Logout(ctx context.Context, unbind bool) (*LocalAdminLogoutResult, error) {
	var out LocalAdminLogoutResult
	if err := c.call(ctx, "logout", map[string]any{"unbind": unbind}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
