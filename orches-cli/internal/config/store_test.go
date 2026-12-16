package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The LocalAdmin admin token is the only credential in front of `aa.v3.LocalAdmin` on the loopback Router, so what
// this package does with the discovery file is part of the local-management auth boundary: it must refuse to hand
// out a client when the token is absent (fail closed), and everything it writes must stay owner-only.

func writeJSON(t *testing.T, dir, name string, payload any, perm os.FileMode) string {
	t.Helper()
	full := filepath.Join(dir, name)
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	if err := os.WriteFile(full, raw, perm); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	if err := os.Chmod(full, perm); err != nil {
		t.Fatalf("chmod %s: %v", name, err)
	}
	return full
}

func TestReadLocalAdminDiscoveryRequiresToken(t *testing.T) {
	dir := t.TempDir()

	// Missing file → no discovery, so the caller cannot mint a client.
	if got := ReadLocalAdminDiscovery(dir); got != nil {
		t.Fatalf("expected nil for a missing discovery file, got %+v", got)
	}

	valid := map[string]any{
		"v":           1,
		"pid":         4242,
		"http_url":    "http://127.0.0.1:18901",
		"admin_token": "adm_0f9c",
		"data_dir":    dir,
	}
	writeJSON(t, dir, LocalAdminFile, valid, 0o600)
	if got := ReadLocalAdminDiscovery(dir); got == nil || got.AdminToken != "adm_0f9c" {
		t.Fatalf("expected the discovery file to be accepted, got %+v", got)
	}

	// A discovery file without a token must be treated as "no LocalAdmin available" rather than "no auth needed".
	for _, adminToken := range []any{"", "   ", nil} {
		payload := map[string]any{"v": 1, "http_url": "http://127.0.0.1:18901"}
		if adminToken != nil {
			payload["admin_token"] = adminToken
		}
		writeJSON(t, dir, LocalAdminFile, payload, 0o600)
		if got := ReadLocalAdminDiscovery(dir); got != nil {
			t.Fatalf("expected nil for admin_token=%#v, got %+v", adminToken, got)
		}
	}

	// An unknown schema version is not silently upgraded.
	writeJSON(t, dir, LocalAdminFile, map[string]any{"v": 2, "admin_token": "adm_x"}, 0o600)
	if got := ReadLocalAdminDiscovery(dir); got != nil {
		t.Fatalf("expected nil for v=2, got %+v", got)
	}

	// Malformed JSON must not panic the CLI.
	if err := os.WriteFile(filepath.Join(dir, LocalAdminFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := ReadLocalAdminDiscovery(dir); got != nil {
		t.Fatalf("expected nil for malformed JSON, got %+v", got)
	}
}

func TestReadLocalAdminDiscoveryDoesNotVerifyFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes are not enforced on Windows")
	}
	dir := t.TempDir()
	path := writeJSON(t, dir, LocalAdminFile, map[string]any{
		"v":           1,
		"admin_token": "adm_world_readable",
		"http_url":    "http://127.0.0.1:18901",
	}, 0o644)
	// Documents the current design: the CLI trusts the mode the Connector wrote (0600) and does not refuse a
	// group/world-readable file. A reader who can read the file can drive `aa.v3.LocalAdmin`.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("test setup expected 0644, got %o", info.Mode().Perm())
	}
	if got := ReadLocalAdminDiscovery(dir); got == nil {
		t.Fatal("expected a readable-but-permissive discovery file to still be used")
	}
}

func TestDiscoveryAndCredentialFilesAreWrittenOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes are not enforced on Windows")
	}
	// A directory this package creates itself (t.TempDir() already exists, and MkdirAll leaves an existing mode
	// alone), so the assertion below is about WriteAtomicFile's MkdirAll(0o700) rather than the test harness.
	dir := filepath.Join(t.TempDir(), "connector-v3")

	if _, err := WriteOrchesConfig(dir, nil); err != nil {
		t.Fatalf("WriteOrchesConfig: %v", err)
	}
	device := "dev_1"
	if _, err := WriteOrchesConfig(dir, &device); err != nil {
		t.Fatalf("WriteOrchesConfig(defaultDevice): %v", err)
	}
	if err := WriteCachedMcpAuth(dir, CachedMcpAuth{
		ServerURL:   "https://aa.example.test",
		UserID:      "usr_1",
		McpURL:      "https://aa.example.test/mcp",
		ClientID:    "client_1",
		AccessToken: "aamcp_secret",
		ExpiresAtMs: 1,
	}); err != nil {
		t.Fatalf("WriteCachedMcpAuth: %v", err)
	}

	for _, name := range []string{OrchesConfigFile, OrchesMcpAuthFile} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s written with mode %o, want 0600", name, perm)
		}
	}
	if info, err := os.Stat(dir); err != nil {
		t.Fatalf("stat dir: %v", err)
	} else if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Fatalf("data dir mode %o is accessible to group/other", perm)
	}
}

func TestWriteAtomicFileLeavesNoTempFileBehind(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "orches-config.json")
	if err := WriteAtomicFile(target, []byte("{\"v\":1}\n"), 0o600); err != nil {
		t.Fatalf("WriteAtomicFile: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != filepath.Base(target) {
			t.Fatalf("unexpected leftover file %q", entry.Name())
		}
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "{\"v\":1}\n" {
		t.Fatalf("unexpected content %q", raw)
	}
}

func TestResolveDataDirHonoursOverrideAndEnv(t *testing.T) {
	home := t.TempDir()
	env := func(key string) string {
		if key == "AA_CONNECTOR_DATA_DIR" {
			return "/tmp/aa-override"
		}
		return ""
	}
	if got := ResolveDataDir("", env, home); got != "/tmp/aa-override" {
		t.Fatalf("env override not honoured: %q", got)
	}
	if got := ResolveDataDir("/tmp/flag-dir", env, home); got != "/tmp/flag-dir" {
		t.Fatalf("flag override not honoured: %q", got)
	}
	if got := ResolveDataDir("", func(string) string { return "" }, home); got != filepath.Join(home, ".agents-anywhere", "connector-v3") {
		t.Fatalf("default data dir wrong: %q", got)
	}
}
