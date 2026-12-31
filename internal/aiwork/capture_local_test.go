package aiwork

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeFixture creates a fake home directory with the CN state triad.
func writeFixture(t *testing.T, mutateConfig func(cfg map[string]any), envOverride map[string]string) string {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, ".agentix")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"aiwork": map[string]any{
			"external_auth": map[string]any{
				"base_url":        "https://aiwork.dtagi.cn",
				"web_url":         "https://aiwork.dtagi.cn",
				"client_id":       "${AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_CLIENT_ID}",
				"access_token":    "${AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_ACCESS_TOKEN}",
				"refresh_token":   "${AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_REFRESH_TOKEN}",
				"accept_language": "zh-CN",
				"expires_in":      7200,
				"expires_at":      "${AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_EXPIRES_AT}",
			},
			"router_auth": map[string]any{
				"mode":             "external",
				"service_base_url": "https://aiwork-api.dtagi.cn",
				"exchange_url":     "https://aiwork.dtagi.cn/api/v1/router/apikey/exchange",
			},
			"router_usage": map[string]any{"models": []any{"automodel", "glm-5.2", "deepseek-flash"}},
			"active_login": map[string]any{"owner_distribution": "external", "auth_environment": "external", "login_revision": "rev-1"},
			"any-other":    "kept",
		},
		"models": map[string]any{
			"aiwork-router": map[string]any{"api_key": "${AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY}", "base_url": "https://aiwork-api.dtagi.cn/v1"},
		},
		"diagnostics": map[string]any{
			"identity": map[string]any{
				"user_id":   "uid-cn-1",
				"nick_name": "牛牛",
				"email":     "uniu@example.com",
				"login_provenance": map[string]any{
					"provider":       "dtcoder_gateway",
					"credential_ref": "AGENTIX_IDENTITY_PROOF_DTCODER_GATEWAY_abc123",
				},
			},
		},
	}
	if mutateConfig != nil {
		mutateConfig(cfg)
	}
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_CLIENT_ID":     "cid-cn",
		"AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_ACCESS_TOKEN":  "at-cn",
		"AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_REFRESH_TOKEN": "rt-cn",
		"AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_EXPIRES_AT":   "1798614489",
		"AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY":       "rk-cn",
		"AGENTIX_IDENTITY_PROOF_DTCODER_GATEWAY_abc123":     "proof-secret-1",
		"UNRELATED_USER_VAR":                                "keep-me",
	}
	for k, v := range envOverride {
		if v == "" {
			delete(env, k)
			continue
		}
		env[k] = v
	}
	var lines []string
	for k, v := range env {
		lines = append(lines, k+"="+v)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	authJSON := `{"entries":[{"version":1,"provider":"dtcoder_gateway","user_id":"uid-cn-1"}]}`
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte(authJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestCaptureLocalCNResolvesEverything(t *testing.T) {
	home := writeFixture(t, nil, nil)
	before, _ := os.ReadFile(filepath.Join(home, ".agentix", "config.json"))
	captured, err := CaptureLocal(SiteCN, CaptureOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("capture failed: %v", err)
	}
	cred := captured.Credential
	if cred.Site != SiteCN || cred.ProductDistribution != "external" || cred.UID != "uid-cn-1" {
		t.Fatalf("unexpected identity: %+v", cred)
	}
	if cred.DisplayName != "牛牛" || cred.Email != "uniu@example.com" {
		t.Fatalf("unexpected profile: %+v", cred)
	}
	if cred.Auth.ClientID != "cid-cn" || cred.Auth.AccessToken != "at-cn" || cred.Auth.RefreshToken != "rt-cn" || cred.Auth.RouterAPIKey != "rk-cn" {
		t.Fatalf("tokens were not resolved from .env: %+v", cred.Auth)
	}
	wantExpiry := FormatExpiresAt(time.Unix(1798614489, 0).UTC())
	if cred.Auth.ExpiresAt != wantExpiry {
		t.Fatalf("expires_at: want %s got %s", wantExpiry, cred.Auth.ExpiresAt)
	}
	if cred.RouterBaseURL != "https://aiwork-api.dtagi.cn/v1" {
		t.Fatalf("unexpected router base: %s", cred.RouterBaseURL)
	}
	if cred.ExchangeURL != "https://aiwork.dtagi.cn/api/v1/router/apikey/exchange" {
		t.Fatalf("unexpected exchange url: %s", cred.ExchangeURL)
	}
	if cred.DesktopBundle == nil || cred.DesktopBundle.IdentityProofSecret != "proof-secret-1" {
		t.Fatalf("desktop bundle must carry the identity proof secret: %+v", cred.DesktopBundle)
	}
	if cred.DesktopShared == nil || !*cred.DesktopShared {
		t.Fatalf("a desktop capture must store a shared session (desktop_shared=true), got %+v", cred.DesktopShared)
	}
	if len(cred.DesktopBundle.AuthJSON) == 0 || !strings.Contains(string(cred.DesktopBundle.AuthJSON), "uid-cn-1") {
		t.Fatal("desktop bundle must carry auth.json")
	}
	if cred.DesktopBundle.ActiveLogin["login_revision"] != "rev-1" {
		t.Fatal("desktop bundle must carry active_login")
	}
	if len(cred.ModelSnapshot) != 3 || cred.ModelSnapshot[0] != "automodel" {
		t.Fatalf("model snapshot not captured: %v", cred.ModelSnapshot)
	}
	if len(captured.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", captured.Warnings)
	}
	if err := cred.Validate(); err != nil {
		t.Fatalf("captured credential must validate: %v", err)
	}
	// Capture must be strictly read-only.
	after, _ := os.ReadFile(filepath.Join(home, ".agentix", "config.json"))
	if string(before) != string(after) {
		t.Fatal("capture-local modified the AiWork state directory")
	}
}

func TestCaptureLocalErrors(t *testing.T) {
	t.Run("missing state dir", func(t *testing.T) {
		_, err := CaptureLocal(SiteOverseas, CaptureOptions{HomeDir: t.TempDir()})
		if e := asError(err); e == nil || e.Code != "state_dir_missing" {
			t.Fatalf("expected state_dir_missing, got %v", err)
		}
	})
	t.Run("missing router key env", func(t *testing.T) {
		home := writeFixture(t, nil, map[string]string{"AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY": ""})
		_, err := CaptureLocal(SiteCN, CaptureOptions{HomeDir: home})
		if e := asError(err); e == nil || e.Code != "missing_env" || !strings.Contains(e.Message, "AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY") {
			t.Fatalf("expected missing_env naming the variable, got %v", err)
		}
	})
	t.Run("missing identity", func(t *testing.T) {
		home := writeFixture(t, func(cfg map[string]any) {
			diag := cfg["diagnostics"].(map[string]any)
			diag["identity"] = map[string]any{"nick_name": "x"}
		}, nil)
		// auth.json is the fallback identity source, so it must be empty too.
		if err := os.WriteFile(filepath.Join(home, ".agentix", "auth.json"), []byte(`{"entries":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := CaptureLocal(SiteCN, CaptureOptions{HomeDir: home})
		if e := asError(err); e == nil || e.Code != "identity_missing" {
			t.Fatalf("expected identity_missing, got %v", err)
		}
	})
	t.Run("site mismatch", func(t *testing.T) {
		home := writeFixture(t, func(cfg map[string]any) {
			ext := cfg["aiwork"].(map[string]any)["external_auth"].(map[string]any)
			ext["base_url"] = "https://aiwork.dtagi.ai"
			ext["web_url"] = "https://aiwork.dtagi.ai"
		}, nil)
		_, err := CaptureLocal(SiteCN, CaptureOptions{HomeDir: home})
		if e := asError(err); e == nil || e.Code != "site_mismatch" {
			t.Fatalf("expected site_mismatch, got %v", err)
		}
	})
}
