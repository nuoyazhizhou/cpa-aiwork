package aiwork

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// dsAccount describes one fake desktop login used to build state directories.
type dsAccount struct {
	UID           string
	Nick          string
	Email         string
	ClientID      string
	AccessToken   string
	RefreshToken  string
	RouterAPIKey  string
	ProofSecret   string
	LoginRevision string
	ExpiresAt     int64
}

func dsAcctA() dsAccount {
	return dsAccount{
		UID: "df0c7040-0346-11f2-8751-d738109cec04", Nick: "Niu A", Email: "a@example.com",
		ClientID: "cid-a", AccessToken: "at-a", RefreshToken: "rt-a", RouterAPIKey: "rk-a",
		ProofSecret: "proof-secret-a", LoginRevision: "rev-a", ExpiresAt: 1798600000,
	}
}

func dsAcctB() dsAccount {
	return dsAccount{
		UID: "aa11bb22-0346-11f2-8751-000000000002", Nick: "Niu B", Email: "b@example.com",
		ClientID: "cid-b", AccessToken: "at-b", RefreshToken: "rt-b", RouterAPIKey: "rk-b",
		ProofSecret: "proof-secret-b", LoginRevision: "rev-b", ExpiresAt: 1798614489,
	}
}

func dsProofVar(uid string) string {
	sum := sha256.Sum256([]byte("proof|" + uid))
	return "AGENTIX_IDENTITY_PROOF_DTCODER_GATEWAY_" + hex.EncodeToString(sum[:])[:32]
}

// dsWriteState writes a realistic desktop state triad (config.json + .env +
// auth.json + .config-reload-generation.json) for one account.
func dsWriteState(t *testing.T, home string, site Site, acct dsAccount) string {
	t.Helper()
	dir := filepath.Join(home, site.StateDirName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	proofVar := dsProofVar(acct.UID)
	cfg := map[string]any{
		"config_protocol_version": "1.1",
		"gateway":                 map[string]any{"auth": map[string]any{"mode": "token", "level": "full", "token": "${AGENTIX_AUTH_TOKEN}"}},
		"tools":                   map[string]any{"web_search": map[string]any{"engines": []any{"bing"}}},
		"models": map[string]any{
			"loomy": map[string]any{"api_key": "${AGENTIX_CONFIG_MODELS_LOOMY_API_KEY}", "base_url": "https://loomy.invalid/v1"},
			"aiwork-router": map[string]any{
				"base_url": site.RouterBaseURL,
				"api":      "openai-completions",
				"api_key":  "${AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY}",
				"built_in": true,
			},
		},
		"aiwork": map[string]any{
			"external_auth": map[string]any{
				"base_url":                   site.AuthBaseURL,
				"web_url":                    site.WebURL,
				"base_url_bootstrap_managed": true,
				"web_url_bootstrap_managed":  true,
				"client_id":                  "${AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_CLIENT_ID}",
				"access_token":               "${AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_ACCESS_TOKEN}",
				"refresh_token":              "${AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_REFRESH_TOKEN}",
				"accept_language":            site.AcceptLanguage,
				"expires_in":                 7200,
				"expires_at":                 int64(acct.ExpiresAt),
			},
			"router_auth": map[string]any{
				"mode":             "external",
				"provider_ids":     []any{"aiwork-router"},
				"exchange_url":     site.AuthBaseURL + "/api/v1/router/apikey/exchange",
				"login_env":        "prod",
				"service_base_url": strings.TrimSuffix(site.RouterBaseURL, "/v1"),
			},
			"router_usage": map[string]any{"models": []any{"automodel", "glm-5.3"}},
			"active_login": map[string]any{
				"owner_distribution": site.OwnerScope,
				"auth_environment":   site.OwnerScope,
				"login_revision":     acct.LoginRevision,
				"login_env":          "prod",
			},
		},
		"diagnostics": map[string]any{
			"identity": map[string]any{
				"account_isolation_configured": true,
				"user_id":                      acct.UID,
				"nick_name":                    acct.Nick,
				"email":                        acct.Email,
				"login_provenance": map[string]any{
					"provider":               "dtcoder_gateway",
					"user_id":                acct.UID,
					"written_at":             "2026-12-29T14:39:19.7141258+00:00",
					"credential_ref":         map[string]any{"source": "env", "id": proofVar, "kind": "login_proof_secret"},
					"credential_fingerprint": strings.Repeat("ab", 32),
				},
			},
		},
	}
	rawCfg, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), append(rawCfg, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	env := strings.Join([]string{
		"# Agentix environment variables",
		"# user comments preserved",
		"",
		"LLM_BASE_URL=https://api.example.invalid/v1",
		"LLM_API_KEY=user-llm-key",
		"MCP_SERVER_API_KEY=keep-mcp-token",
		"AGENTIX_CONFIG_MODELS_LOOMY_API_KEY=keep-loomy-key",
		"AGENTIX_AUTH_TOKEN=gw-token-123",
		"export AGENTIX_PLUGIN_DIR=/opt/agentix/plugins",
		"",
		"AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_CLIENT_ID=" + acct.ClientID,
		"AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_ACCESS_TOKEN=" + acct.AccessToken,
		"AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_REFRESH_TOKEN=" + acct.RefreshToken,
		"AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_ACCESS_TOKEN=" + acct.AccessToken,
		"AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_REFRESH_TOKEN=" + acct.RefreshToken,
		"AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY=" + acct.RouterAPIKey,
		proofVar + "=" + acct.ProofSecret,
		"AGENTIX_USER_ID=${AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_CLIENT_ID}",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	authDoc := map[string]any{"entries": []map[string]any{{
		"version":         "v1.26504.0-08f1adb",
		"display_version": "v1.26504.0",
		"distribution":    site.Distribution,
		"channel":         "prod",
		"auth_env":        site.OwnerScope,
		"provider":        "aiwork-router",
		"user_id":         acct.UID,
		"expires_at":      acct.ExpiresAt,
		"base_url":        strings.TrimSuffix(site.RouterBaseURL, "/v1"),
	}}}
	rawAuth, _ := json.MarshalIndent(authDoc, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), append(rawAuth, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	gen := `{"generation": 1700000000000}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, ".config-reload-generation.json"), []byte(gen), 0o600); err != nil {
		t.Fatal(err)
	}
	return proofVar
}

func dsItoa(v int64) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

// dsCapturedCredential builds an account in an isolated source state directory
// and returns the locally captured credential.
func dsCapturedCredential(t *testing.T, site Site, acct dsAccount) Credential {
	t.Helper()
	sourceHome := t.TempDir()
	dsWriteState(t, sourceHome, site, acct)
	captured, err := CaptureLocal(site.ID, CaptureOptions{HomeDir: sourceHome})
	if err != nil {
		t.Fatalf("capture failed: %v", err)
	}
	bundle := captured.Credential.DesktopBundle
	if bundle == nil || bundle.IdentityProofSecret != acct.ProofSecret {
		t.Fatalf("capture must resolve the map-shaped credential_ref proof secret: %+v", bundle)
	}
	if len(captured.Warnings) != 0 {
		t.Fatalf("unexpected capture warnings: %v", captured.Warnings)
	}
	return captured.Credential
}

type fakeSwitchOps struct {
	mu         sync.Mutex
	stopCalls  []Site
	startCalls []Site
	stopErr    error
	startErr   error
	stopped    []string
}

func (f *fakeSwitchOps) Stop(site Site, appDataDir string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls = append(f.stopCalls, site)
	if f.stopErr != nil {
		return nil, f.stopErr
	}
	f.stopped = append(f.stopped, site.DesktopExe)
	return []string{site.DesktopExe}, nil
}

func (f *fakeSwitchOps) Start(site Site, appDataDir string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startCalls = append(f.startCalls, site)
	if f.startErr != nil {
		return "", f.startErr
	}
	return site.DesktopExe, nil
}

func (f *fakeSwitchOps) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.stopCalls), len(f.startCalls)
}

func dsNewService(t *testing.T, ops desktopProcessOps) (*Service, string) {
	t.Helper()
	svc := New()
	t.Cleanup(svc.Close)
	dataDir := t.TempDir()
	if err := svc.SetConfigPath(filepath.Join(dataDir, "config.json")); err != nil {
		t.Fatalf("SetConfigPath: %v", err)
	}
	if ops != nil {
		svc.switchProcesses = ops
	}
	return svc, dataDir
}

func dsCallSwitch(t *testing.T, svc *Service, host *fakeHost, body any) (ManagementResult, *Error) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return callManagement(t, svc, host, http.MethodPost, ManagementBasePath+"/switch-desktop", raw)
}

func dsRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func dsReadJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(dsRead(t, path), &doc); err != nil {
		t.Fatalf("%s is not valid JSON: %v", path, err)
	}
	return doc
}

func dsSub(t *testing.T, m map[string]any, key string) map[string]any {
	t.Helper()
	v, ok := m[key].(map[string]any)
	if !ok {
		t.Fatalf("field %q is not an object: %#v", key, m[key])
	}
	return v
}

// dsCheckError asserts either a direct plugin error or the HTTP error envelope
// produced by HandleManagement (which converts plugin errors to ManagementResult).
func dsCheckError(t *testing.T, res ManagementResult, apiErr *Error, wantStatus int, wantCode string) string {
	t.Helper()
	if apiErr != nil {
		if apiErr.HTTPStatus != wantStatus || apiErr.Code != wantCode {
			t.Fatalf("expected %s/%d, got %s/%d (%s)", wantCode, wantStatus, apiErr.Code, apiErr.HTTPStatus, apiErr.Message)
		}
		return apiErr.Message
	}
	if res.StatusCode != wantStatus {
		t.Fatalf("expected HTTP %d, got %d: %s", wantStatus, res.StatusCode, res.Body)
	}
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(res.Body, &body); err != nil {
		t.Fatalf("error body is not JSON: %v (%s)", err, res.Body)
	}
	if body.Error.Code != wantCode {
		t.Fatalf("expected error code %s, got %s: %s", wantCode, body.Error.Code, res.Body)
	}
	return body.Error.Message
}

func dsStateDir(home string, site Site) string {
	return filepath.Join(home, site.StateDirName)
}

func dsJournalEntries(t *testing.T, svc *Service) []string {
	t.Helper()
	entries, err := os.ReadDir(svc.switchJournalDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// ---- Main happy path -------------------------------------------------------

func TestSwitchDesktopCNPreservesEnvAndRoundTrips(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	defer fixedNow(now)()

	site, _ := SelectSite(SiteCN)
	acctA := dsAcctA()
	acctB := dsAcctB()
	destHome := t.TempDir()
	proofVarA := dsWriteState(t, destHome, site, acctA)
	proofVarB := dsProofVar(acctB.UID)

	cred := dsCapturedCredential(t, site, acctB)
	// Simulate a CPA-side token refresh that has not reached the desktop yet.
	cred.Auth.AccessToken = "at-b-refreshed"
	cred.Auth.RefreshToken = "rt-b-refreshed"
	cred.Auth.RouterAPIKey = "rk-b-refreshed"
	cred.Auth.ExpiresAt = FormatExpiresAt(time.Unix(1798614489, 0))

	host := newFakeHost()
	host.addAuth("idx-b", "b.json", cred)
	ops := &fakeSwitchOps{}
	svc, dataDir := dsNewService(t, ops)

	stateDir := dsStateDir(destHome, site)
	beforeEnvRaw := dsRead(t, filepath.Join(stateDir, ".env"))
	beforeCfg := dsReadJSON(t, filepath.Join(stateDir, "config.json"))

	res, apiErr := dsCallSwitch(t, svc, host, map[string]any{
		"auth_id":      cred.ID(),
		"home_dir":     destHome,
		"app_data_dir": filepath.Join(destHome, "AppData", "Roaming"),
		"restart":      true,
	})
	if apiErr != nil {
		t.Fatalf("switch failed: %v", apiErr)
	}
	var resp desktopSwitchResponse
	decodeManagementJSON(t, res, &resp)
	if !resp.Switched || resp.DryRun || resp.AuthID != cred.ID() || resp.Site != SiteCN || resp.StateDir != stateDir {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if !resp.DesktopStarted || resp.DesktopExe != site.DesktopExe || len(resp.StoppedProcesses) != 1 {
		t.Fatalf("desktop process handling: %+v", resp)
	}
	if resp.ReloadGeneration != now.UnixMilli() || resp.LastSwitchedAt != now.Format(time.RFC3339) {
		t.Fatalf("generation/timestamp mismatch: %+v", resp)
	}
	if stops, starts := ops.counts(); stops != 1 || starts != 1 {
		t.Fatalf("expected one stop and one start, got stop=%d start=%d", stops, starts)
	}
	if ops.stopCalls[0].ID != SiteCN || ops.startCalls[0].ID != SiteCN {
		t.Fatalf("wrong site passed to process ops: %+v %+v", ops.stopCalls, ops.startCalls)
	}

	// config.json: refs stay refs, identity/active_login come from the target.
	cfg := dsReadJSON(t, filepath.Join(stateDir, "config.json"))
	aiwork := dsSub(t, cfg, "aiwork")
	ext := dsSub(t, aiwork, "external_auth")
	if ext["access_token"] != "${AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_ACCESS_TOKEN}" ||
		ext["refresh_token"] != "${AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_REFRESH_TOKEN}" ||
		ext["client_id"] != "${AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_CLIENT_ID}" {
		t.Fatalf("token env references must be preserved: %+v", ext)
	}
	// The expiry is stamped as a JSON number 鈥?the real desktop's form (no
	// EXPIRES_AT key exists in .env).
	if n, ok := ext["expires_at"].(float64); !ok || int64(n) != acctB.ExpiresAt {
		t.Fatalf("numeric expires_at wrong: %#v", ext["expires_at"])
	}
	if ext["base_url"] != site.AuthBaseURL || ext["web_url"] != site.WebURL || ext["accept_language"] != site.AcceptLanguage {
		t.Fatalf("site fields not updated: %+v", ext)
	}
	active := dsSub(t, aiwork, "active_login")
	if active["login_revision"] != acctB.LoginRevision || active["owner_distribution"] != site.OwnerScope {
		t.Fatalf("active_login not switched: %+v", active)
	}
	diag := dsSub(t, cfg, "diagnostics")
	identity := dsSub(t, diag, "identity")
	if identity["user_id"] != acctB.UID {
		t.Fatalf("identity not switched: %+v", identity)
	}
	prov := dsSub(t, identity, "login_provenance")
	ref := dsSub(t, prov, "credential_ref")
	if ref["id"] != proofVarB {
		t.Fatalf("credential_ref not switched: %+v", ref)
	}
	models := dsSub(t, cfg, "models")
	routerModel := dsSub(t, models, "aiwork-router")
	if routerModel["api_key"] != "${AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY}" || routerModel["base_url"] != site.RouterBaseURL {
		t.Fatalf("aiwork-router model not updated: %+v", routerModel)
	}
	// Unrelated user configuration survives untouched.
	for _, key := range []string{"gateway", "tools", "models"} {
		if key == "models" {
			if !reflect.DeepEqual(beforeCfg["models"].(map[string]any)["loomy"], models["loomy"]) {
				t.Fatalf("unrelated model config changed: %#v", models["loomy"])
			}
			continue
		}
		if !reflect.DeepEqual(beforeCfg[key], cfg[key]) {
			t.Fatalf("unrelated config %q changed: before=%#v after=%#v", key, beforeCfg[key], cfg[key])
		}
	}
	if !reflect.DeepEqual(beforeCfg["aiwork"].(map[string]any)["router_usage"], aiwork["router_usage"]) {
		t.Fatal("aiwork.router_usage must be preserved")
	}

	// .env: targeted upsert, unrelated lines and comments byte-identical.
	envRaw := dsRead(t, filepath.Join(stateDir, ".env"))
	env := parseDotEnv(envRaw)
	wantEnv := map[string]string{
		"AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_ACCESS_TOKEN":  "at-b-refreshed",
		"AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_REFRESH_TOKEN": "rt-b-refreshed",
		"AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_CLIENT_ID":      acctB.ClientID,
		"AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY":        "rk-b-refreshed",
		proofVarB: acctB.ProofSecret,
		// Legacy alias keys already present in .env are kept in sync.
		"AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_ACCESS_TOKEN":  "at-b-refreshed",
		"AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_REFRESH_TOKEN": "rt-b-refreshed",
	}
	for key, want := range wantEnv {
		if env[key] != want {
			t.Fatalf(".env %s: want %q got %q", key, want, env[key])
		}
	}
	if env[proofVarA] != acctA.ProofSecret {
		t.Fatal("previously stored identity proof key should not be destroyed")
	}
	// Every unrelated original .env line is still present verbatim.
	afterLines := map[string]bool{}
	for _, line := range strings.Split(string(envRaw), "\n") {
		afterLines[line] = true
	}
	upsertKeys := map[string]bool{}
	for key := range wantEnv {
		upsertKeys[key] = true
	}
	for _, line := range strings.Split(string(beforeEnvRaw), "\n") {
		trimmed := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		probe := strings.TrimPrefix(trimmed, "export ")
		key, _, _ := strings.Cut(probe, "=")
		if upsertKeys[strings.TrimSpace(key)] {
			continue
		}
		if !afterLines[line] {
			t.Fatalf("unrelated .env line was modified: %q", line)
		}
	}
	if !strings.Contains(string(envRaw), "# user comments preserved") ||
		!strings.Contains(string(envRaw), "export AGENTIX_PLUGIN_DIR=/opt/agentix/plugins") {
		t.Fatalf("comments/export lines must survive: %s", envRaw)
	}

	// auth.json copied from the bundle, generation incremented, journal gone.
	authRaw := dsRead(t, filepath.Join(stateDir, "auth.json"))
	if !bytes.Contains(authRaw, []byte(acctB.UID)) || bytes.Contains(authRaw, []byte(acctA.UID)) {
		t.Fatalf("auth.json was not replaced with the target account: %s", authRaw)
	}
	genRaw := dsRead(t, filepath.Join(stateDir, ".config-reload-generation.json"))
	if !strings.Contains(string(genRaw), dsItoa(now.UnixMilli())) {
		t.Fatalf("generation was not advanced: %s", genRaw)
	}
	if entries := dsJournalEntries(t, svc); len(entries) != 0 {
		t.Fatalf("journal must be removed after commit, found %v", entries)
	}
	stateRaw := dsRead(t, filepath.Join(dataDir, "desktop-switch.json"))
	var st desktopSwitchState
	if err := json.Unmarshal(stateRaw, &st); err != nil {
		t.Fatalf("switch state is not valid JSON: %v", err)
	}
	if st.LastSwitchedAt != now.Format(time.RFC3339) || st.AuthID != cred.ID() || st.Site != SiteCN {
		t.Fatalf("unexpected saved switch state: %+v", st)
	}

	// Round-trip: recapturing the destination state directory yields account B
	// with the refreshed credential values.
	recaptured, err := CaptureLocal(SiteCN, CaptureOptions{HomeDir: destHome})
	if err != nil {
		t.Fatalf("recapture after switch failed: %v", err)
	}
	got := recaptured.Credential
	if got.UID != acctB.UID || got.Auth.AccessToken != "at-b-refreshed" || got.Auth.RefreshToken != "rt-b-refreshed" ||
		got.Auth.RouterAPIKey != "rk-b-refreshed" || got.Auth.ClientID != acctB.ClientID {
		t.Fatalf("recaptured credential mismatch: %+v", got.Auth)
	}
	if got.DesktopBundle == nil || got.DesktopBundle.IdentityProofSecret != acctB.ProofSecret ||
		got.DesktopBundle.ActiveLogin["login_revision"] != acctB.LoginRevision {
		t.Fatalf("recaptured desktop bundle mismatch: %+v", got.DesktopBundle)
	}
	if got.Auth.ExpiresAt != FormatExpiresAt(time.Unix(1798614489, 0)) {
		t.Fatalf("recaptured expiry mismatch: %s", got.Auth.ExpiresAt)
	}
	if bytes.Equal(authRaw, dsRead(t, filepath.Join(destHome, site.StateDirName, "auth.json"))) != true {
		t.Fatal("auth.json changed between checks")
	}
}

func TestSwitchDesktopOverseasWritesGlobalStateDir(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	defer fixedNow(now)()

	site, _ := SelectSite(SiteOverseas)
	acctA := dsAcctA()
	acctB := dsAcctB()
	destHome := t.TempDir()
	dsWriteState(t, destHome, site, acctA)
	cred := dsCapturedCredential(t, site, acctB)
	host := newFakeHost()
	host.addAuth("idx-b", "b.json", cred)
	ops := &fakeSwitchOps{}
	svc, _ := dsNewService(t, ops)

	res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome, "restart": false})
	if apiErr != nil {
		t.Fatalf("overseas switch failed: %v", apiErr)
	}
	var resp desktopSwitchResponse
	decodeManagementJSON(t, res, &resp)
	if !resp.Switched || resp.Site != SiteOverseas || resp.StateDir != filepath.Join(destHome, ".agentix-global") {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if resp.DesktopStarted || resp.DesktopExe != "" {
		t.Fatalf("restart=false must not start the desktop: %+v", resp)
	}
	if _, starts := ops.counts(); starts != 0 {
		t.Fatal("restart=false must not call Start")
	}
	cfg := dsReadJSON(t, filepath.Join(destHome, ".agentix-global", "config.json"))
	aiwork := dsSub(t, cfg, "aiwork")
	ext := dsSub(t, aiwork, "external_auth")
	if ext["base_url"] != "https://aiwork.dtagi.ai" || ext["accept_language"] != "en-US" {
		t.Fatalf("overseas site fields wrong: %+v", ext)
	}
	if dsSub(t, aiwork, "active_login")["owner_distribution"] != "global" {
		t.Fatalf("overseas active_login wrong: %+v", dsSub(t, aiwork, "active_login"))
	}
	routerAuth := dsSub(t, aiwork, "router_auth")
	if routerAuth["service_base_url"] != "https://aiwork-api.dtagi.ai" {
		t.Fatalf("overseas service_base_url wrong: %+v", routerAuth)
	}
	authDoc := dsReadJSON(t, filepath.Join(destHome, ".agentix-global", "auth.json"))
	entries, _ := authDoc["entries"].([]any)
	if len(entries) != 1 {
		t.Fatalf("overseas auth.json entries wrong: %v", authDoc)
	}
	entry, _ := entries[0].(map[string]any)
	if entry["distribution"] != "global" || entry["user_id"] != acctB.UID {
		t.Fatalf("overseas auth.json wrong: %v", entry)
	}
	if ops.stopCalls[0].DesktopExe != `C:\Program Files\AiWorkOverseas\AiWorkDesktop.exe` {
		t.Fatalf("ops must target the overseas executable: %s", ops.stopCalls[0].DesktopExe)
	}
}

// ---- Inline style + dry run ------------------------------------------------

func TestSwitchDesktopInlineTokenStyleAndDryRun(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	defer fixedNow(now)()

	site, _ := SelectSite(SiteCN)
	acctB := dsAcctB()
	destHome := t.TempDir()
	stateDir := dsStateDir(destHome, site)
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Legacy desktop config with inline tokens and no .env file at all.
	inlineCfg := `{
  "gateway": {"auth": {"token": "${AGENTIX_AUTH_TOKEN}"}},
  "aiwork": {
    "external_auth": {
      "base_url": "https://aiwork.dtagi.cn",
      "web_url": "https://aiwork.dtagi.cn",
      "client_id": "cid-old-inline",
      "access_token": "at-old-inline",
      "refresh_token": "rt-old-inline",
      "expires_at": 1700000000,
      "accept_language": "zh-CN"
    },
    "active_login": {"owner_distribution": "external", "login_revision": "rev-old"},
    "router_auth": {"mode": "external"}
  },
  "models": {"aiwork-router": {"base_url": "https://aiwork-api.dtagi.cn/v1", "api_key": "rk-old-inline"}},
  "diagnostics": {"identity": {"user_id": "uid-old-inline"}}
}`
	if err := os.WriteFile(filepath.Join(stateDir, "config.json"), []byte(inlineCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	cred := dsCapturedCredential(t, site, acctB)
	host := newFakeHost()
	host.addAuth("idx-b", "b.json", cred)
	ops := &fakeSwitchOps{}
	svc, _ := dsNewService(t, ops)

	// Dry run must not touch files or processes.
	beforeCfg := dsRead(t, filepath.Join(stateDir, "config.json"))
	res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome, "dry_run": true})
	if apiErr != nil {
		t.Fatalf("dry run failed: %v", apiErr)
	}
	var dry desktopSwitchResponse
	decodeManagementJSON(t, res, &dry)
	if dry.Switched || !dry.DryRun || dry.StateDir != stateDir || dry.DesktopExe != site.DesktopExe {
		t.Fatalf("unexpected dry run response: %+v", dry)
	}
	if len(dry.Files) != 4 || !dry.Files[0].Changed || dry.Files[0].SHA256Before == "" || dry.Files[0].SHA256After == "" {
		t.Fatalf("dry run must report planned file changes: %+v", dry.Files)
	}
	if len(dry.EnvKeys) == 0 {
		t.Fatal("dry run must report planned .env keys")
	}
	if stops, starts := ops.counts(); stops != 0 || starts != 0 {
		t.Fatal("dry run must not touch processes")
	}
	if !bytes.Equal(beforeCfg, dsRead(t, filepath.Join(stateDir, "config.json"))) {
		t.Fatal("dry run modified state files")
	}
	if _, err := os.Stat(filepath.Join(stateDir, ".config-reload-generation.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("dry run created the reload generation file")
	}
	if entries := dsJournalEntries(t, svc); len(entries) != 0 {
		t.Fatalf("dry run must not write a journal: %v", entries)
	}

	// Real run keeps inline style and creates .env for the proof secret only.
	res, apiErr = dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome, "restart": false})
	if apiErr != nil {
		t.Fatalf("inline switch failed: %v", apiErr)
	}
	var resp desktopSwitchResponse
	decodeManagementJSON(t, res, &resp)
	if !resp.Switched {
		t.Fatalf("expected switched: %+v", resp)
	}
	cfg := dsReadJSON(t, filepath.Join(stateDir, "config.json"))
	ext := dsSub(t, dsSub(t, cfg, "aiwork"), "external_auth")
	if ext["access_token"] != acctB.AccessToken || ext["refresh_token"] != acctB.RefreshToken || ext["client_id"] != acctB.ClientID {
		t.Fatalf("inline token style must stay inline: %+v", ext)
	}
	if n, ok := ext["expires_at"].(float64); !ok || int64(n) != acctB.ExpiresAt {
		t.Fatalf("inline expires_at wrong: %#v", ext["expires_at"])
	}
	routerModel := dsSub(t, dsSub(t, cfg, "models"), "aiwork-router")
	if routerModel["api_key"] != acctB.RouterAPIKey || routerModel["api"] != "openai-completions" {
		t.Fatalf("inline router key wrong: %+v", routerModel)
	}
	envRaw := string(dsRead(t, filepath.Join(stateDir, ".env")))
	env := parseDotEnv([]byte(envRaw))
	if env[dsProofVar(acctB.UID)] != acctB.ProofSecret {
		t.Fatalf("proof secret must be written to .env: %s", envRaw)
	}
	for _, forbidden := range []string{"AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_ACCESS_TOKEN", "AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY"} {
		if _, ok := env[forbidden]; ok {
			t.Fatalf("inline-style config must not gain env key %s: %s", forbidden, envRaw)
		}
	}
	// generation file did not exist before and must be created.
	gen := dsRead(t, filepath.Join(stateDir, ".config-reload-generation.json"))
	if !strings.Contains(string(gen), dsItoa(now.UnixMilli())) {
		t.Fatalf("generation file not created: %s", gen)
	}
}

// ---- Rollback --------------------------------------------------------------

func TestSwitchDesktopRollsBackOnEveryWriteFailure(t *testing.T) {
	for _, failName := range []string{"config.json", ".env", "auth.json", ".config-reload-generation.json"} {
		t.Run(failName, func(t *testing.T) {
			now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
			defer fixedNow(now)()
			site, _ := SelectSite(SiteCN)
			destHome := t.TempDir()
			dsWriteState(t, destHome, site, dsAcctA())
			cred := dsCapturedCredential(t, site, dsAcctB())
			host := newFakeHost()
			host.addAuth("idx-b", "b.json", cred)
			ops := &fakeSwitchOps{}
			svc, _ := dsNewService(t, ops)

			stateDir := dsStateDir(destHome, site)
			before := map[string][]byte{}
			beforeSHA := map[string]string{}
			beforeMode := map[string]os.FileMode{}
			for _, name := range desktopSwitchFileNames {
				raw := dsRead(t, filepath.Join(stateDir, name))
				before[name] = raw
				beforeSHA[name] = sha256Hex(raw)
				info, err := os.Stat(filepath.Join(stateDir, name))
				if err != nil {
					t.Fatal(err)
				}
				beforeMode[name] = info.Mode().Perm()
			}
			svc.switchWriteFile = func(path string, data []byte, perm os.FileMode) error {
				if filepath.Base(path) == failName {
					return errors.New("simulated disk failure")
				}
				return atomicWriteFile(path, data, perm)
			}

			res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome, "restart": true})
			msg := dsCheckError(t, res, apiErr, http.StatusInternalServerError, "desktop_switch_failed")
			mustContain(t, msg, failName)
			mustContain(t, msg, "restored")

			for _, name := range desktopSwitchFileNames {
				got := dsRead(t, filepath.Join(stateDir, name))
				if sha256Hex(got) != beforeSHA[name] || !bytes.Equal(got, before[name]) {
					t.Fatalf("%s was not rolled back to its original SHA-256", name)
				}
				info, err := os.Stat(filepath.Join(stateDir, name))
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != beforeMode[name] {
					t.Fatalf("%s permission changed: before %o after %o", name, beforeMode[name], info.Mode().Perm())
				}
			}
			if entries := dsJournalEntries(t, svc); len(entries) != 0 {
				t.Fatalf("journal must be removed after successful rollback: %v", entries)
			}
			if stops, starts := ops.counts(); stops != 1 || starts != 0 {
				t.Fatalf("desktop must not be started on a failed switch: stop=%d start=%d", stops, starts)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(svc.ConfigPath()), "desktop-switch.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed switch must not record last_switched_at")
			}
		})
	}
}

func TestSwitchDesktopRollbackRemovesFilesCreatedBySwitch(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	destHome := t.TempDir()
	stateDir := dsStateDir(destHome, site)
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Minimal destination: only config.json exists.
	cfgRaw := `{"aiwork":{"external_auth":{"base_url":"https://aiwork.dtagi.cn"}}}`
	if err := os.WriteFile(filepath.Join(stateDir, "config.json"), []byte(cfgRaw), 0o644); err != nil {
		t.Fatal(err)
	}
	cred := dsCapturedCredential(t, site, dsAcctB())
	host := newFakeHost()
	host.addAuth("idx-b", "b.json", cred)
	ops := &fakeSwitchOps{}
	svc, _ := dsNewService(t, ops)
	svc.switchWriteFile = func(path string, data []byte, perm os.FileMode) error {
		if filepath.Base(path) == "auth.json" {
			return errors.New("simulated disk failure")
		}
		return atomicWriteFile(path, data, perm)
	}
	res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome, "restart": false})
	dsCheckError(t, res, apiErr, http.StatusInternalServerError, "desktop_switch_failed")
	// .env and .config-reload-generation.json did not exist before and must be removed;
	// config.json must be back to its original bytes.
	if got := string(dsRead(t, filepath.Join(stateDir, "config.json"))); got != cfgRaw {
		t.Fatalf("config.json not restored: %s", got)
	}
	for _, name := range []string{".env", "auth.json", ".config-reload-generation.json"} {
		if _, err := os.Stat(filepath.Join(stateDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s should have been removed by rollback", name)
		}
	}
	if entries := dsJournalEntries(t, svc); len(entries) != 0 {
		t.Fatalf("journal must be removed: %v", entries)
	}
}

// ---- Journal recovery ------------------------------------------------------

func dsJournalSnapshot(t *testing.T, stateDir string) []switchFileSnapshot {
	t.Helper()
	snaps := make([]switchFileSnapshot, 0, len(desktopSwitchFileNames))
	for _, name := range desktopSwitchFileNames {
		read, err := readStateFile(stateDir, name)
		if err != nil {
			t.Fatal(err)
		}
		snaps = append(snaps, read.snapshot())
	}
	return snaps
}

func dsWriteJournal(t *testing.T, svc *Service, site Site, stateDir, status string) string {
	t.Helper()
	journal := switchJournal{
		Schema:    SwitchJournalSchema,
		Status:    status,
		Scope:     site.ID + "|" + filepath.Clean(stateDir),
		AuthID:    "aiwork-deadbeef",
		Site:      site.ID,
		StateDir:  stateDir,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
		Files:     dsJournalSnapshot(t, stateDir),
	}
	raw, err := json.MarshalIndent(journal, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := svc.switchJournalPath(site, stateDir)
	if err := atomicWriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRecoverPendingSwitchJournalRollsBack(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	destHome := t.TempDir()
	dsWriteState(t, destHome, site, dsAcctA())
	stateDir := dsStateDir(destHome, site)
	before := map[string][]byte{}
	beforeSHA := map[string]string{}
	for _, name := range desktopSwitchFileNames {
		raw := dsRead(t, filepath.Join(stateDir, name))
		before[name] = raw
		beforeSHA[name] = sha256Hex(raw)
	}
	svc, _ := dsNewService(t, &fakeSwitchOps{})
	journalPath := dsWriteJournal(t, svc, site, stateDir, switchJournalPending)

	// Simulate a crash halfway through applying: config.json + .env rewritten,
	// auth.json deleted, generation corrupted.
	if err := os.WriteFile(filepath.Join(stateDir, "config.json"), []byte(`{"half":"switched"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, ".env"), []byte("MCP_SERVER_API_KEY=wrong\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "auth.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, ".config-reload-generation.json"), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}

	recovery, err := svc.RecoverPendingSwitches()
	if err != nil {
		t.Fatalf("recovery failed: %v", err)
	}
	if recovery.Scanned != 1 || recovery.RolledBack != 1 || recovery.Cleaned != 0 {
		t.Fatalf("unexpected recovery result: %+v", recovery)
	}
	for _, name := range desktopSwitchFileNames {
		raw := dsRead(t, filepath.Join(stateDir, name))
		if sha256Hex(raw) != beforeSHA[name] || !bytes.Equal(raw, before[name]) {
			t.Fatalf("%s not restored to its pre-switch SHA-256", name)
		}
	}
	if _, err := os.Stat(journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pending journal must be removed after rollback")
	}
}

func TestRecoverCommittedSwitchJournalOnlyCleansUp(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	destHome := t.TempDir()
	dsWriteState(t, destHome, site, dsAcctA())
	stateDir := dsStateDir(destHome, site)
	svc, _ := dsNewService(t, &fakeSwitchOps{})
	journalPath := dsWriteJournal(t, svc, site, stateDir, switchJournalCommitted)
	// A committed switch leaves the new files in place.
	if err := os.WriteFile(filepath.Join(stateDir, "config.json"), []byte(`{"committed":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	recovery, err := svc.RecoverPendingSwitches()
	if err != nil {
		t.Fatalf("recovery failed: %v", err)
	}
	if recovery.Scanned != 1 || recovery.Cleaned != 1 || recovery.RolledBack != 0 {
		t.Fatalf("unexpected recovery result: %+v", recovery)
	}
	if got := string(dsRead(t, filepath.Join(stateDir, "config.json"))); got != `{"committed":true}` {
		t.Fatalf("committed journal must not roll back files: %s", got)
	}
	if _, err := os.Stat(journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("committed journal must be removed")
	}
}

func TestRecoverCorruptSwitchJournalReportsError(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	destHome := t.TempDir()
	dsWriteState(t, destHome, site, dsAcctA())
	stateDir := dsStateDir(destHome, site)
	svc, _ := dsNewService(t, &fakeSwitchOps{})
	path := svc.switchJournalPath(site, stateDir)
	if err := atomicWriteFile(path, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := svc.RecoverPendingSwitches()
	detail := asError(err)
	if detail == nil || detail.Code != "switch_journal_recovery_failed" {
		t.Fatalf("expected switch_journal_recovery_failed, got %v", err)
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Fatal("corrupt journal must be kept for inspection")
	}
	view := svc.desktopSwitchStatusView()
	if got, _ := view["recovery_error"].(string); got == "" {
		t.Fatalf("status view must expose the recovery error: %+v", view)
	}
}

func TestReconfigureRunsSwitchRecoveryOnStartup(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	destHome := t.TempDir()
	dsWriteState(t, destHome, site, dsAcctA())
	stateDir := dsStateDir(destHome, site)
	before := map[string][]byte{}
	for _, name := range desktopSwitchFileNames {
		before[name] = dsRead(t, filepath.Join(stateDir, name))
	}
	svc := New()
	defer svc.Close()
	dataDir := t.TempDir()
	if err := svc.SetConfigPath(filepath.Join(dataDir, "config.json")); err != nil {
		t.Fatal(err)
	}
	dsWriteJournal(t, svc, site, stateDir, switchJournalPending)
	if err := os.WriteFile(filepath.Join(stateDir, "config.json"), []byte(`{"crashed":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, ".env")); err != nil {
		t.Fatal(err)
	}
	if err := svc.Reconfigure([]byte("auto_checkin_enabled: true\n")); err != nil {
		t.Fatalf("reconfigure failed: %v", err)
	}
	for _, name := range desktopSwitchFileNames {
		if got := dsRead(t, filepath.Join(stateDir, name)); !bytes.Equal(got, before[name]) {
			t.Fatalf("%s was not restored during plugin startup", name)
		}
	}
	view := svc.desktopSwitchStatusView()
	if _, exists := view["recovery_error"]; exists {
		t.Fatalf("successful recovery must not report an error: %+v", view)
	}
}

func TestSwitchDesktopRecoversPendingJournalBeforePlanning(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	destHome := t.TempDir()
	dsWriteState(t, destHome, site, dsAcctA())
	stateDir := dsStateDir(destHome, site)
	before := map[string][]byte{}
	for _, name := range desktopSwitchFileNames {
		before[name] = dsRead(t, filepath.Join(stateDir, name))
	}
	cred := dsCapturedCredential(t, site, dsAcctB())
	host := newFakeHost()
	host.addAuth("idx-b", "b.json", cred)
	svc, _ := dsNewService(t, &fakeSwitchOps{})
	dsWriteJournal(t, svc, site, stateDir, switchJournalPending)
	if err := os.WriteFile(filepath.Join(stateDir, "config.json"), []byte(`{"crashed":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// A dry run still triggers recovery first; the restored state must be the
	// pre-crash snapshot, not the half-written file.
	res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome, "dry_run": true})
	if apiErr != nil {
		t.Fatalf("dry run with pending journal failed: %v", apiErr)
	}
	var dry desktopSwitchResponse
	decodeManagementJSON(t, res, &dry)
	if !dry.DryRun {
		t.Fatalf("unexpected response: %+v", dry)
	}
	for _, name := range desktopSwitchFileNames {
		if got := dsRead(t, filepath.Join(stateDir, name)); !bytes.Equal(got, before[name]) {
			t.Fatalf("%s was not restored before planning", name)
		}
	}
	if entries := dsJournalEntries(t, svc); len(entries) != 0 {
		t.Fatalf("journal must be removed after recovery: %v", entries)
	}
}

// ---- Validation and error paths -------------------------------------------

func TestSwitchDesktopSiteAndBundleConsistency(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	defer fixedNow(now)()

	t.Run("active_login other site", func(t *testing.T) {
		destHome := t.TempDir()
		dsWriteState(t, destHome, site, dsAcctA())
		cred := dsCapturedCredential(t, site, dsAcctB())
		cred.DesktopBundle.ActiveLogin["owner_distribution"] = "global"
		host := newFakeHost()
		host.addAuth("idx-b", "b.json", cred)
		svc, _ := dsNewService(t, &fakeSwitchOps{})
		res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome})
		dsCheckError(t, res, apiErr, http.StatusConflict, "site_mismatch")
	})
	t.Run("dest state dir belongs to other site", func(t *testing.T) {
		destHome := t.TempDir()
		dsWriteState(t, destHome, site, dsAcctA())
		cfgPath := filepath.Join(destHome, ".agentix", "config.json")
		cfg := dsReadJSON(t, cfgPath)
		ext := dsSub(t, dsSub(t, cfg, "aiwork"), "external_auth")
		ext["base_url"] = "https://aiwork.dtagi.ai"
		raw, _ := json.MarshalIndent(cfg, "", "  ")
		if err := os.WriteFile(cfgPath, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		cred := dsCapturedCredential(t, site, dsAcctB())
		host := newFakeHost()
		host.addAuth("idx-b", "b.json", cred)
		ops := &fakeSwitchOps{}
		svc, _ := dsNewService(t, ops)
		res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome})
		dsCheckError(t, res, apiErr, http.StatusConflict, "site_mismatch")
		if stops, _ := ops.counts(); stops != 0 {
			t.Fatal("site mismatch must abort before stopping the desktop")
		}
	})
	t.Run("auth.json distribution other site", func(t *testing.T) {
		destHome := t.TempDir()
		dsWriteState(t, destHome, site, dsAcctA())
		cred := dsCapturedCredential(t, site, dsAcctB())
		cred.DesktopBundle.AuthJSON = []byte(`{"entries":[{"distribution":"global","user_id":"` + cred.UID + `"}]}`)
		host := newFakeHost()
		host.addAuth("idx-b", "b.json", cred)
		svc, _ := dsNewService(t, &fakeSwitchOps{})
		res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome})
		dsCheckError(t, res, apiErr, http.StatusConflict, "site_mismatch")
	})
	t.Run("identity uid mismatch", func(t *testing.T) {
		destHome := t.TempDir()
		dsWriteState(t, destHome, site, dsAcctA())
		cred := dsCapturedCredential(t, site, dsAcctB())
		cred.DesktopBundle.Identity["user_id"] = "someone-else"
		host := newFakeHost()
		host.addAuth("idx-b", "b.json", cred)
		svc, _ := dsNewService(t, &fakeSwitchOps{})
		res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome})
		dsCheckError(t, res, apiErr, http.StatusConflict, "desktop_bundle_mismatch")
	})
}

func TestSwitchDesktopRejectsIncompleteBundle(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	defer fixedNow(now)()

	cases := []struct {
		name   string
		mutate func(cred *Credential)
		code   string
	}{
		// Note: a nil bundle no longer fails 閳?switchDesktop synthesizes the
		// login state (TestSwitchDesktopSynthesizesBundleForDeviceCodeLogin).
		// active_login / login_provenance / identity_proof_secret are optional
		// since v0.3.7: the current desktop build leaves them empty.
		{"missing auth json", func(c *Credential) { c.DesktopBundle.AuthJSON = nil }, "desktop_bundle_incomplete"},
		{"auth json without entries", func(c *Credential) { c.DesktopBundle.AuthJSON = []byte(`{"entries":[]}`) }, "desktop_bundle_incomplete"},
		{"missing access token", func(c *Credential) { c.Auth.AccessToken = "" }, "desktop_bundle_incomplete"},
		{"missing refresh token", func(c *Credential) { c.Auth.RefreshToken = "" }, "desktop_bundle_incomplete"},
		{"missing router key", func(c *Credential) { c.Auth.RouterAPIKey = "" }, "desktop_bundle_incomplete"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			destHome := t.TempDir()
			dsWriteState(t, destHome, site, dsAcctA())
			cred := dsCapturedCredential(t, site, dsAcctB())
			tc.mutate(&cred)
			host := newFakeHost()
			host.addAuth("idx-b", "b.json", cred)
			ops := &fakeSwitchOps{}
			svc, _ := dsNewService(t, ops)
			res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome})
			dsCheckError(t, res, apiErr, http.StatusConflict, tc.code)
			if stops, starts := ops.counts(); stops != 0 || starts != 0 {
				t.Fatal("incomplete bundle must be rejected before process control")
			}
		})
	}
}

// TestSwitchDesktopSynthesizesBundleForDeviceCodeLogin: a credential created
// through device-code login has no desktop_bundle (nothing was ever captured
// from a desktop login); the switch must synthesize the desktop login state
// from the credential itself instead of refusing.
func TestSwitchDesktopSynthesizesBundleForDeviceCodeLogin(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	defer fixedNow(now)()

	site, _ := SelectSite(SiteCN)
	acctA := dsAcctA()
	acctB := dsAcctB()
	destHome := t.TempDir()
	proofVarA := dsWriteState(t, destHome, site, acctA)

	cred := dsCapturedCredential(t, site, acctB)
	cred.DesktopBundle = nil // device-code login: nothing ever captured
	cred.Auth.AccessToken = "at-synthetic"
	cred.Auth.RefreshToken = "rt-synthetic"
	cred.Auth.RouterAPIKey = "rk-synthetic"
	cred.Auth.ExpiresAt = FormatExpiresAt(time.Unix(1798614489, 0))
	cred.DesktopShared = boolPtr(false) // panel login: the plugin owned the session

	host := newFakeHost()
	host.addAuth("idx-b", "b.json", cred)
	ops := &fakeSwitchOps{}
	svc, _ := dsNewService(t, ops)

	res, apiErr := dsCallSwitch(t, svc, host, map[string]any{
		"auth_id":      cred.ID(),
		"home_dir":     destHome,
		"app_data_dir": filepath.Join(destHome, "AppData", "Roaming"),
		"restart":      true,
	})
	if apiErr != nil {
		t.Fatalf("synthetic switch failed: %v", apiErr)
	}
	var resp desktopSwitchResponse
	decodeManagementJSON(t, res, &resp)
	if !resp.Switched || resp.DryRun || resp.BundleSource != "synthetic" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	// Switching writes the plugin's pair onto the desktop: the provenance must
	// flip to shared and be persisted so later refreshes converge both sides.
	if len(host.saved) != 1 {
		t.Fatalf("a panel-session switch must persist the shared provenance, saves: %v", host.saved)
	}
	savedRec, okSaved := host.auths["saved:"+host.saved[0]]
	if !okSaved {
		t.Fatalf("saved credential not found: %v", host.saved)
	}
	savedCred, handledSaved, errSaved := credentialFromJSON(savedRec.JSON)
	if errSaved != nil || !handledSaved {
		t.Fatalf("saved credential is invalid: %v", errSaved)
	}
	if savedCred.DesktopShared == nil || !*savedCred.DesktopShared {
		t.Fatalf("the switched credential must be desktop-shared afterwards: %+v", savedCred.DesktopShared)
	}
	if stops, starts := ops.counts(); stops != 1 || starts != 1 {
		t.Fatalf("expected one stop and one start, got stop=%d start=%d", stops, starts)
	}
	if len(resp.Warnings) == 0 {
		t.Fatal("synthetic switch must surface its warnings")
	}

	stateDir := dsStateDir(destHome, site)
	// auth.json: synthesized entry for the target account, template fields
	// cloned from the previous login.
	authRaw := dsRead(t, filepath.Join(stateDir, "auth.json"))
	if bytes.Contains(authRaw, []byte(acctA.UID)) {
		t.Fatalf("auth.json must not reference the previous account: %s", authRaw)
	}
	var authDoc struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(authRaw, &authDoc); err != nil || len(authDoc.Entries) != 1 {
		t.Fatalf("synthesized auth.json is not a single-entry document: %v", err)
	}
	entry := authDoc.Entries[0]
	if entry["user_id"] != cred.UID || entry["distribution"] != site.Distribution ||
		entry["auth_env"] != site.OwnerScope || entry["provider"] != "aiwork-router" ||
		entry["channel"] != "prod" || entry["base_url"] != strings.TrimSuffix(site.RouterBaseURL, "/v1") {
		t.Fatalf("synthesized entry fields wrong: %+v", entry)
	}
	if intField(entry, "expires_at") != time.Unix(1798614489, 0).Unix() {
		t.Fatalf("synthesized entry expiry wrong: %v", entry["expires_at"])
	}
	if entry["version"] != "v1.26504.0-08f1adb" {
		t.Fatalf("entry template fields must be cloned from the existing auth.json: %+v", entry)
	}

	// config.json: active_login absent, identity synthesized from the
	// credential while unrelated diagnostics keys survive.
	cfg := dsReadJSON(t, filepath.Join(stateDir, "config.json"))
	aiwork := dsSub(t, cfg, "aiwork")
	if _, present := aiwork["active_login"]; present {
		t.Fatalf("synthetic switch must not write active_login: %+v", aiwork["active_login"])
	}
	identity := dsSub(t, dsSub(t, cfg, "diagnostics"), "identity")
	if identity["user_id"] != cred.UID {
		t.Fatalf("identity not switched: %+v", identity)
	}
	if v, ok := identity["login_provenance"].(map[string]any); !ok || len(v) != 0 {
		t.Fatalf("synthetic login_provenance must be empty: %#v", identity["login_provenance"])
	}
	if identity["account_isolation_configured"] != true {
		t.Fatalf("unrelated diagnostics keys must survive: %#v", identity)
	}
	if identity["nick_name"] != acctB.Nick || identity["email"] != acctB.Email {
		t.Fatalf("identity must carry the credential display fields: %#v", identity)
	}

	// .env: credential tokens written under the fixed names, previous proof
	// keys untouched.
	env := parseDotEnv(dsRead(t, filepath.Join(stateDir, ".env")))
	for key, want := range map[string]string{
		"AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_CLIENT_ID":      acctB.ClientID,
		"AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_ACCESS_TOKEN":  "at-synthetic",
		"AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_REFRESH_TOKEN": "rt-synthetic",
		"AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY":        "rk-synthetic",
	} {
		if env[key] != want {
			t.Fatalf(".env %s: want %q got %q", key, want, env[key])
		}
	}
	if env["AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_EXPIRES_AT"] != "" || env["AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_EXPIRES_AT"] != "" {
		t.Fatal("the desktop .env carries no EXPIRES_AT key; expiry lives in config.json")
	}
	if n, ok := dsSub(t, aiwork, "external_auth")["expires_at"].(float64); !ok || int64(n) != 1798614489 {
		t.Fatalf("config.json expires_at: want 1798614489 got %#v", n)
	}
	if env[proofVarA] != acctA.ProofSecret {
		t.Fatal("previously stored identity proof key should not be destroyed")
	}
	if entries := dsJournalEntries(t, svc); len(entries) != 0 {
		t.Fatalf("journal must be removed after commit, found %v", entries)
	}

	// Round trip: recapture yields the target account with a minimal bundle.
	recaptured, err := CaptureLocal(site.ID, CaptureOptions{HomeDir: destHome})
	if err != nil {
		t.Fatalf("recapture after synthetic switch failed: %v", err)
	}
	got := recaptured.Credential
	if got.UID != cred.UID || got.Auth.AccessToken != "at-synthetic" {
		t.Fatalf("recaptured credential mismatch: %+v", got.Auth)
	}
	if got.DesktopBundle == nil || len(got.DesktopBundle.AuthJSON) == 0 || got.DesktopBundle.IdentityProofSecret != "" {
		t.Fatalf("recaptured bundle should carry only the synthesized auth.json: %+v", got.DesktopBundle)
	}
}

// TestSynthesizeDesktopBundleWithoutTemplate covers the cold-start case: no
// prior auth.json exists, so the entry uses default registration fields and
// reports a warning.
func TestSynthesizeDesktopBundleWithoutTemplate(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	site, _ := SelectSite(SiteCN)
	cred := dsCapturedCredential(t, site, dsAcctB())

	bundle, warnings, err := synthesizeDesktopBundle(t.TempDir(), site, cred, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) == 0 {
		t.Fatal("missing template must be reported as a warning")
	}
	var doc struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(bundle.AuthJSON, &doc); err != nil || len(doc.Entries) != 1 {
		t.Fatalf("bundle auth_json is not a single-entry document: %v", err)
	}
	entry := doc.Entries[0]
	if entry["version"] != nil {
		t.Fatalf("no template stamp expected without a template auth.json: %+v", entry)
	}
	if entry["user_id"] != cred.UID || entry["distribution"] != site.Distribution {
		t.Fatalf("entry identity fields wrong: %+v", entry)
	}
	if intField(entry, "expires_at") != cred.ExpiresAt().Unix() {
		t.Fatalf("entry expiry wrong: %v", entry["expires_at"])
	}
}

// TestStopScriptCoversInstallRoots: the stop script must kill helper
// processes (tray/crashpad/updater/CLI gateway) living under the site's
// install roots, not only the two exact executables, and must stay
// site-scoped so the other site's desktop is never touched.
func TestStopScriptCoversInstallRoots(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	appData := `C:\Users\u\AppData\Roaming`
	script := stopScript(site, appData)

	if !strings.Contains(script, `C:\Program Files\AiWorkCN\AiWorkDesktop.exe`) {
		t.Fatalf("script must target the exact desktop exe:\n%s", script)
	}
	if !strings.Contains(script, `C:\Program Files\AiWorkCN`) {
		t.Fatalf("script must sweep the desktop install dir:\n%s", script)
	}
	progDir := strings.ToLower(filepath.Dir(filepath.Join(appData, filepath.FromSlash(site.CLIExe))))
	if !strings.Contains(script, progDir) {
		t.Fatalf("script must sweep the state-dir program dir %s:\n%s", progDir, script)
	}
	// The sweep must not match the other site's install roots.
	other, _ := SelectSite(SiteOverseas)
	otherProg := strings.ToLower(filepath.Dir(filepath.Join(appData, filepath.FromSlash(other.CLIExe))))
	if strings.Contains(strings.ToLower(script), strings.ToLower(other.DesktopExe)) ||
		strings.Contains(strings.ToLower(script), otherProg) {
		t.Fatalf("script must stay scoped to the CN site:\n%s", script)
	}
	if !strings.Contains(script, "Test-Match") || !strings.Contains(script, "Start-Sleep -Milliseconds 1500") {
		t.Fatalf("script must include the match helper and the single-instance grace:\n%s", script)
	}
}

// TestDesktopSwitchPlanCreatesCompleteRouterAuth: the worker daemon validates
// aiwork.router_auth strictly and exits with code 2 ("missing field `mode`")
// on an incomplete section, so a plan that creates the section from scratch
// must carry the full shape the desktop writes on its own logins.
func TestDesktopSwitchPlanCreatesCompleteRouterAuth(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	defer fixedNow(now)()

	site, _ := SelectSite(SiteOverseas)
	cred := dsCapturedCredential(t, site, dsAcctB())
	cred.DesktopBundle = nil // synthetic login state
	stateDir := t.TempDir()
	mustWrite := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(stateDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("config.json", "{\"config_protocol_version\":\"1.1\"}\n")
	mustWrite(".env", "")
	mustWrite("auth.json", "{\"entries\":[]}\n")
	mustWrite(".config-reload-generation.json", "{\"generation\":1}\n")

	bundle, _, err := synthesizeDesktopBundle(stateDir, site, cred, now)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := buildDesktopSwitchPlan(stateDir, site, cred, bundle, now)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(plan.Files[0].After, &cfg); err != nil {
		t.Fatal(err)
	}
	aiwork, ok := cfg["aiwork"].(map[string]any)
	if !ok {
		t.Fatalf("aiwork section not created: %#v", cfg["aiwork"])
	}
	ra, ok := aiwork["router_auth"].(map[string]any)
	if !ok {
		t.Fatalf("router_auth section not created: %#v", aiwork["router_auth"])
	}
	if ra["mode"] != "external" || ra["login_env"] != "prod" {
		t.Fatalf("router_auth required fields missing: %#v", ra)
	}
	ids, ok := ra["provider_ids"].([]any)
	if !ok || len(ids) != 1 || ids[0] != "aiwork-router" {
		t.Fatalf("router_auth.provider_ids wrong: %#v", ra["provider_ids"])
	}
	if ra["service_base_url"] != strings.TrimSuffix(site.RouterBaseURL, "/v1") ||
		ra["exchange_url"] != site.AuthBaseURL+"/api/v1/router/apikey/exchange" {
		t.Fatalf("router_auth endpoints wrong: %#v", ra)
	}
}

func TestSwitchDesktopRequestValidation(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	cred := dsCapturedCredential(t, site, dsAcctB())
	host := newFakeHost()
	host.addAuth("idx-b", "b.json", cred)
	svc, _ := dsNewService(t, &fakeSwitchOps{})

	t.Run("empty object", func(t *testing.T) {
		raw, _ := json.Marshal(map[string]any{})
		res, apiErr := callManagement(t, svc, host, http.MethodPost, ManagementBasePath+"/switch-desktop", raw)
		dsCheckError(t, res, apiErr, http.StatusBadRequest, "invalid_request")
	})
	t.Run("invalid json", func(t *testing.T) {
		res, apiErr := callManagement(t, svc, host, http.MethodPost, ManagementBasePath+"/switch-desktop", []byte("{bad"))
		dsCheckError(t, res, apiErr, http.StatusBadRequest, "invalid_request")
	})
	t.Run("unknown auth id", func(t *testing.T) {
		res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": "aiwork-0000000000000000", "home_dir": t.TempDir()})
		dsCheckError(t, res, apiErr, http.StatusNotFound, "auth_not_found")
	})
	t.Run("missing state dir", func(t *testing.T) {
		res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": t.TempDir()})
		dsCheckError(t, res, apiErr, http.StatusNotFound, "state_dir_missing")
	})
	t.Run("process stop failure aborts before journal", func(t *testing.T) {
		destHome := t.TempDir()
		dsWriteState(t, destHome, site, dsAcctA())
		stateDir := dsStateDir(destHome, site)
		before := dsRead(t, filepath.Join(stateDir, "config.json"))
		ops := &fakeSwitchOps{stopErr: errors.New("taskkill denied")}
		svc2, _ := dsNewService(t, ops)
		res, apiErr := dsCallSwitch(t, svc2, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome})
		dsCheckError(t, res, apiErr, http.StatusBadGateway, "desktop_stop_failed")
		if !bytes.Equal(before, dsRead(t, filepath.Join(stateDir, "config.json"))) {
			t.Fatal("stop failure must not touch state files")
		}
		if entries := dsJournalEntries(t, svc2); len(entries) != 0 {
			t.Fatalf("stop failure must not write a journal: %v", entries)
		}
		if _, starts := ops.counts(); starts != 0 {
			t.Fatal("stop failure must not start the desktop")
		}
	})
	t.Run("journal write failure aborts before applying", func(t *testing.T) {
		destHome := t.TempDir()
		dsWriteState(t, destHome, site, dsAcctA())
		stateDir := dsStateDir(destHome, site)
		before := dsRead(t, filepath.Join(stateDir, "config.json"))
		ops := &fakeSwitchOps{}
		svc2, _ := dsNewService(t, ops)
		svc2.switchWriteFile = func(path string, data []byte, perm os.FileMode) error {
			t.Fatal("state files must not be written when the journal fails")
			return nil
		}
		// Make the journal directory unwritable by placing a file where the
		// directory should be.
		if err := os.MkdirAll(filepath.Dir(svc2.switchJournalDir()), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(svc2.switchJournalDir(), []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		res, apiErr := dsCallSwitch(t, svc2, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome, "restart": false})
		dsCheckError(t, res, apiErr, http.StatusInternalServerError, "journal_write_failed")
		if !bytes.Equal(before, dsRead(t, filepath.Join(stateDir, "config.json"))) {
			t.Fatal("journal failure must not touch state files")
		}
		// Desktop is restarted best-effort so it is not left stopped.
		if _, starts := ops.counts(); starts != 1 {
			t.Fatalf("journal failure should restart the desktop best-effort, starts=%d", starts)
		}
	})
}

func TestSwitchDesktopStartFailuresBecomeWarnings(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	cred := dsCapturedCredential(t, site, dsAcctB())
	host := newFakeHost()
	host.addAuth("idx-b", "b.json", cred)

	t.Run("desktop exe missing", func(t *testing.T) {
		destHome := t.TempDir()
		dsWriteState(t, destHome, site, dsAcctA())
		ops := &fakeSwitchOps{startErr: errDesktopExeMissing}
		svc, _ := dsNewService(t, ops)
		res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome})
		if apiErr != nil {
			t.Fatalf("switch failed: %v", apiErr)
		}
		var resp desktopSwitchResponse
		decodeManagementJSON(t, res, &resp)
		if !resp.Switched || resp.DesktopStarted {
			t.Fatalf("unexpected response: %+v", resp)
		}
		if len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], "desktop executable not found") {
			t.Fatalf("expected missing-exe warning, got %v", resp.Warnings)
		}
	})
	t.Run("desktop start error", func(t *testing.T) {
		destHome := t.TempDir()
		dsWriteState(t, destHome, site, dsAcctA())
		ops := &fakeSwitchOps{startErr: errors.New("access denied")}
		svc, _ := dsNewService(t, ops)
		res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome})
		if apiErr != nil {
			t.Fatalf("switch failed: %v", apiErr)
		}
		var resp desktopSwitchResponse
		decodeManagementJSON(t, res, &resp)
		if !resp.Switched || resp.DesktopStarted {
			t.Fatalf("unexpected response: %+v", resp)
		}
		if len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], "desktop restart failed") {
			t.Fatalf("expected restart warning, got %v", resp.Warnings)
		}
	})
}

// ---- Concurrency and management route -------------------------------------

type blockingSwitchOps struct {
	mu         sync.Mutex
	active     int
	maxActive  int
	entered    chan struct{}
	release    chan struct{}
	startCount int
}

func (b *blockingSwitchOps) Stop(site Site, appDataDir string) ([]string, error) {
	b.mu.Lock()
	b.active++
	if b.active > b.maxActive {
		b.maxActive = b.active
	}
	b.mu.Unlock()
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-b.release
	b.mu.Lock()
	b.active--
	b.mu.Unlock()
	return []string{site.DesktopExe}, nil
}

func (b *blockingSwitchOps) Start(site Site, appDataDir string) (string, error) {
	b.mu.Lock()
	b.startCount++
	b.mu.Unlock()
	return site.DesktopExe, nil
}

func TestSwitchDesktopSerializesConcurrentRequests(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	destHome := t.TempDir()
	dsWriteState(t, destHome, site, dsAcctA())
	cred := dsCapturedCredential(t, site, dsAcctB())
	host := newFakeHost()
	host.addAuth("idx-b", "b.json", cred)
	ops := &blockingSwitchOps{entered: make(chan struct{}, 1), release: make(chan struct{})}
	svc, _ := dsNewService(t, ops)
	body, _ := json.Marshal(map[string]any{"auth_id": cred.ID(), "home_dir": destHome, "restart": false})

	run := func() (*ManagementResult, *Error) {
		res, err := svc.HandleManagement(t.Context(), "cb-1", host.call, http.MethodPost, ManagementBasePath+"/switch-desktop", nil, body, testVersion)
		return &res, asError(err)
	}
	type outcome struct {
		res *ManagementResult
		err *Error
	}
	results := make(chan outcome, 2)
	go func() {
		res, err := run()
		results <- outcome{res, err}
	}()
	// Wait until the first switch is inside Stop (holding switchMu).
	<-ops.entered
	go func() {
		res, err := run()
		results <- outcome{res, err}
	}()
	select {
	case <-ops.entered:
		t.Fatal("second switch entered process control while the first was still running")
	case <-time.After(150 * time.Millisecond):
	}
	close(ops.release)
	for i := 0; i < 2; i++ {
		got := <-results
		if got.err != nil {
			t.Fatalf("concurrent switch failed: %v", got.err)
		}
		if got.res.StatusCode != http.StatusOK {
			t.Fatalf("unexpected status %d: %s", got.res.StatusCode, got.res.Body)
		}
	}
	ops.mu.Lock()
	maxActive := ops.maxActive
	starts := ops.startCount
	ops.mu.Unlock()
	if maxActive != 1 {
		t.Fatalf("switch transactions overlapped: max active=%d", maxActive)
	}
	if starts != 0 {
		t.Fatalf("restart=false must not start the desktop, starts=%d", starts)
	}
	if entries := dsJournalEntries(t, svc); len(entries) != 0 {
		t.Fatalf("journal must be clean after both switches: %v", entries)
	}
}

func TestManagementSwitchDesktopRouteAndStatus(t *testing.T) {
	now := time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	destHome := t.TempDir()
	dsWriteState(t, destHome, site, dsAcctA())
	cred := dsCapturedCredential(t, site, dsAcctB())
	host := newFakeHost()
	host.addAuth("idx-b", "b.json", cred)
	ops := &fakeSwitchOps{}
	svc, _ := dsNewService(t, ops)

	res, apiErr := dsCallSwitch(t, svc, host, map[string]any{"auth_id": cred.ID(), "home_dir": destHome, "restart": false})
	if apiErr != nil {
		t.Fatalf("management switch route failed: %v", apiErr)
	}
	var resp desktopSwitchResponse
	decodeManagementJSON(t, res, &resp)
	if !resp.Switched || resp.AuthID != cred.ID() {
		t.Fatalf("unexpected response: %+v", resp)
	}

	statusRes, apiErr := callManagement(t, svc, host, http.MethodGet, ManagementBasePath+"/status", nil)
	if apiErr != nil {
		t.Fatalf("status failed: %v", apiErr)
	}
	var status struct {
		DesktopSwitch map[string]any `json:"desktop_switch"`
	}
	decodeManagementJSON(t, statusRes, &status)
	if status.DesktopSwitch == nil || status.DesktopSwitch["last_switched_at"] != now.Format(time.RFC3339) ||
		status.DesktopSwitch["last_switched_auth_id"] != cred.ID() {
		t.Fatalf("status must report last desktop switch: %+v", status.DesktopSwitch)
	}
}

// ---- .env merge unit test --------------------------------------------------

func TestMergeDotEnvPreservesUnrelatedLines(t *testing.T) {
	raw := "# header\r\n\r\nMCP_SERVER_API_KEY=keep\r\nAGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_ACCESS_TOKEN=old\r\nexport LLM_API_KEY=\"quoted value\"\r\n# trailing\r\n"
	got := string(mergeDotEnv([]byte(raw), map[string]string{
		"AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_ACCESS_TOKEN": "new-token",
		"LLM_API_KEY":                     "updated-llm",
		"NEW_KEY":                         "has space#hash",
		"AGENTIX_CONFIG_NEW_MISSING_ONE":  "added-2",
		"AGENTIX_CONFIG_NEW_MISSING_ZERO": "added-1",
	}))
	if !strings.Contains(got, "# header\r\n\r\nMCP_SERVER_API_KEY=keep\r\n") {
		t.Fatalf("unrelated CRLF block changed: %q", got)
	}
	if !strings.Contains(got, "AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_ACCESS_TOKEN=new-token\r\n") {
		t.Fatalf("inline token not replaced in place: %q", got)
	}
	if strings.Contains(got, "=old") {
		t.Fatalf("old value survived: %q", got)
	}
	if !strings.Contains(got, "export LLM_API_KEY=updated-llm\r\n") {
		t.Fatalf("export prefix not preserved: %q", got)
	}
	if !strings.Contains(got, "# trailing\r\n") {
		t.Fatalf("trailing comment lost: %q", got)
	}
	if !strings.Contains(got, "AGENTIX_CONFIG_NEW_MISSING_ONE=added-2\r\nAGENTIX_CONFIG_NEW_MISSING_ZERO=added-1\r\n") {
		t.Fatalf("missing keys must be appended sorted with CRLF: %q", got)
	}
	if !strings.Contains(got, `NEW_KEY="has space#hash"`) {
		t.Fatalf("value needing quotes must be quoted: %q", got)
	}
	resolved := parseDotEnv([]byte(got))
	if resolved["NEW_KEY"] != "has space#hash" || resolved["AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_ACCESS_TOKEN"] != "new-token" {
		t.Fatalf("merged .env does not round-trip: %v", resolved)
	}

	// No trailing newline input, LF file: untouched lines stay without CRLF,
	// appended keys get LF and the result ends with a newline.
	lf := "A=1\nB=2"
	out := string(mergeDotEnv([]byte(lf), map[string]string{"B": "22"}))
	if out != "A=1\nB=22" {
		t.Fatalf("unexpected LF merge result: %q", out)
	}
	if string(mergeDotEnv([]byte(lf), nil)) != lf {
		t.Fatal("nil upserts must return the original bytes")
	}
}

func TestCaptureLocalResolvesMapShapedCredentialRef(t *testing.T) {
	home := writeFixture(t, func(cfg map[string]any) {
		diag := cfg["diagnostics"].(map[string]any)
		identity := diag["identity"].(map[string]any)
		identity["login_provenance"] = map[string]any{
			"provider":       "dtcoder_gateway",
			"user_id":        "uid-cn-1",
			"credential_ref": map[string]any{"source": "env", "id": "AGENTIX_IDENTITY_PROOF_DTCODER_GATEWAY_abc123", "kind": "login_proof_secret"},
		}
	}, nil)
	captured, err := CaptureLocal(SiteCN, CaptureOptions{HomeDir: home})
	if err != nil {
		t.Fatalf("capture failed: %v", err)
	}
	if captured.Credential.DesktopBundle == nil || captured.Credential.DesktopBundle.IdentityProofSecret != "proof-secret-1" {
		t.Fatalf("map-shaped credential_ref must resolve the proof secret: %+v", captured.Credential.DesktopBundle)
	}
	if len(captured.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", captured.Warnings)
	}
}
