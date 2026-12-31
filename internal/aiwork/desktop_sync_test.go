package aiwork

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func dsSyncService(t *testing.T, home string) *Service {
	t.Helper()
	svc, _ := dsNewService(t, nil)
	svc.desktopHomeOverride = home
	return svc
}

// dsSyncCred returns the captured credential for acct with fresh tokens applied.
func dsSyncCred(t *testing.T, site Site, acct dsAccount, access, refresh string, expires time.Time) Credential {
	t.Helper()
	cred := dsCapturedCredential(t, site, acct)
	cred.Auth.AccessToken = access
	cred.Auth.RefreshToken = refresh
	cred.Auth.ExpiresAt = FormatExpiresAt(expires.UTC())
	return cred
}

func TestSyncDesktopTokensWritesRefreshedTokensBack(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	stateDir := dsStateDir(home, site)
	envBefore := string(dsRead(t, filepath.Join(stateDir, ".env")))
	authBefore := dsRead(t, filepath.Join(stateDir, "auth.json"))

	exp := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	cred := dsSyncCred(t, site, acct, "at-new-1", "rt-new-1", exp)
	svc := dsSyncService(t, home)

	res := svc.syncDesktopTokens(cred, site)
	if !res.Synced || res.Reason != desktopSyncSynced {
		t.Fatalf("expected synced write-back, got %+v", res)
	}
	if !res.ConfigUpdated {
		t.Fatalf("the numeric config.json expires_at must be rewritten in place, got %+v", res)
	}
	if res.StateDir != stateDir {
		t.Fatalf("unexpected state dir %q", res.StateDir)
	}

	envAfter := string(dsRead(t, filepath.Join(stateDir, ".env")))
	parsed := parseDotEnv([]byte(envAfter))
	wantExpires := strconv.FormatInt(exp.Unix(), 10)
	for _, key := range []string{envAccessToken, envAccessTokenLegacy} {
		if parsed[key] != "at-new-1" {
			t.Fatalf("%s = %q, want at-new-1", key, parsed[key])
		}
	}
	for _, key := range []string{envRefreshToken, envRefreshTokenLegacy} {
		if parsed[key] != "rt-new-1" {
			t.Fatalf("%s = %q, want rt-new-1", key, parsed[key])
		}
	}
	// A real desktop .env never carries an EXPIRES_AT key: the expiry lives in
	// config.json as a JSON number and the write-back rewrites it in place.
	if parsed[envExpiresAt] != "" || parsed[envExpiresAtLegacy] != "" {
		t.Fatal("write-back must not invent .env EXPIRES_AT keys")
	}
	// Unrelated lines, comments, export lines and other secrets stay untouched.
	for _, keep := range []string{
		"# user comments preserved",
		"LLM_BASE_URL=https://api.example.invalid/v1",
		"LLM_API_KEY=user-llm-key",
		"MCP_SERVER_API_KEY=keep-mcp-token",
		"AGENTIX_CONFIG_MODELS_LOOMY_API_KEY=keep-loomy-key",
		"AGENTIX_AUTH_TOKEN=gw-token-123",
		"export AGENTIX_PLUGIN_DIR=/opt/agentix/plugins",
		"AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY=" + acct.RouterAPIKey,
		"AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_CLIENT_ID=" + acct.ClientID,
		"AGENTIX_USER_ID=${AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_CLIENT_ID}",
		dsProofVar(acct.UID) + "=" + acct.ProofSecret,
	} {
		mustContain(t, envAfter, keep)
	}
	if strings.Count(envAfter, "\n") != strings.Count(envBefore, "\n") {
		t.Fatalf("write-back must update lines in place, line count changed")
	}
	for _, stale := range []string{"=at-a\n", "=rt-a\n"} {
		if strings.Contains(envAfter, stale) {
			t.Fatalf("stale token value %q still present in .env", stale)
		}
	}
	// config.json: the numeric expires_at was rewritten in place; auth.json is
	// never touched by the token write-back.
	extCfg := dsSub(t, dsSub(t, dsReadJSON(t, filepath.Join(stateDir, "config.json")), "aiwork"), "external_auth")
	gotNum, isNum := extCfg["expires_at"].(float64)
	if !isNum || strconv.FormatInt(int64(gotNum), 10) != wantExpires {
		t.Fatalf("config.json expires_at = %v, want %s", extCfg["expires_at"], wantExpires)
	}
	if !bytes.Equal(authBefore, dsRead(t, filepath.Join(stateDir, "auth.json"))) {
		t.Fatal("auth.json must not be touched by the token write-back")
	}
	// The desktop reload generation was bumped past the previous value.
	gen := dsReadJSONNum(t, filepath.Join(stateDir, ".config-reload-generation.json"))
	genVal, _ := gen["generation"].(json.Number)
	if genVal == "" || genVal == "1700000000000" {
		t.Fatalf("generation was not bumped: %v", gen)
	}
	if res.ReloadGeneration <= 0 {
		t.Fatalf("missing generation in result: %+v", res)
	}
	view := svc.desktopSyncStatusView()
	if view["reason"] != desktopSyncSynced || view["synced"] != true {
		t.Fatalf("status view must report the sync: %v", view)
	}
	if view["auth_id"] != cred.ID() || view["state_dir"] != stateDir {
		t.Fatalf("unexpected status view: %v", view)
	}
}

func TestSyncDesktopTokensSkipsInactiveAccount(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	home := t.TempDir()
	dsWriteState(t, home, site, dsAcctA())
	stateDir := dsStateDir(home, site)
	envBefore := dsRead(t, filepath.Join(stateDir, ".env"))
	genBefore := dsRead(t, filepath.Join(stateDir, ".config-reload-generation.json"))

	// Desktop is logged in as account A, but the refreshed credential is B.
	cred := dsSyncCred(t, site, dsAcctB(), "at-b-new", "rt-b-new", time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC))
	svc := dsSyncService(t, home)
	res := svc.syncDesktopTokens(cred, site)
	if res.Synced || res.Reason != desktopSyncAccountInactive {
		t.Fatalf("expected account_not_active skip, got %+v", res)
	}
	if !bytes.Equal(envBefore, dsRead(t, filepath.Join(stateDir, ".env"))) {
		t.Fatal("another account's desktop state must not be modified")
	}
	if !bytes.Equal(genBefore, dsRead(t, filepath.Join(stateDir, ".config-reload-generation.json"))) {
		t.Fatal("another account's generation must not be bumped")
	}
}

func TestSyncDesktopTokensSkipsOtherSite(t *testing.T) {
	cn, _ := SelectSite(SiteCN)
	overseas, _ := SelectSite(SiteOverseas)
	home := t.TempDir()
	dsWriteState(t, home, cn, dsAcctA())
	stateDir := dsStateDir(home, cn)
	envBefore := dsRead(t, filepath.Join(stateDir, ".env"))

	// Overseas credential pointed at a home whose .agentix-global is absent,
	// and another case where the CN directory holds CN config.
	cred := dsSyncCred(t, overseas, dsAcctB(), "at-b-new", "rt-b-new", time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC))
	svc := dsSyncService(t, home)
	if res := svc.syncDesktopTokens(cred, overseas); res.Reason != desktopSyncStateDirMissing {
		t.Fatalf("missing overseas state dir must be reported, got %+v", res)
	}

	// A CN config.json wrongly placed under .agentix-global must be refused.
	overseasDir := dsStateDir(home, overseas)
	if err := os.MkdirAll(overseasDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dsCopyFile(t, filepath.Join(stateDir, "config.json"), filepath.Join(overseasDir, "config.json"))
	dsCopyFile(t, filepath.Join(stateDir, ".env"), filepath.Join(overseasDir, ".env"))
	if res := svc.syncDesktopTokens(cred, overseas); res.Synced || res.Reason != desktopSyncSiteMismatch {
		t.Fatalf("expected site_mismatch skip, got %+v", res)
	}
	if !bytes.Equal(envBefore, dsRead(t, filepath.Join(stateDir, ".env"))) {
		t.Fatal("original site .env must not be modified")
	}
}

func TestSyncDesktopTokensNoStateDir(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	home := t.TempDir()
	cred := dsSyncCred(t, site, dsAcctA(), "at-new", "rt-new", time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC))
	svc := dsSyncService(t, home)
	res := svc.syncDesktopTokens(cred, site)
	if res.Synced || res.Reason != desktopSyncStateDirMissing {
		t.Fatalf("expected state_dir_missing, got %+v", res)
	}
}

func TestSyncDesktopTokensInlineStyle(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	stateDir := filepath.Join(home, site.StateDirName)
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"aiwork": map[string]any{
			"external_auth": map[string]any{
				"base_url":      site.AuthBaseURL,
				"access_token":  "at-a",
				"refresh_token": "rt-a",
				"expires_at":    acct.ExpiresAt,
			},
		},
		"diagnostics": map[string]any{"identity": map[string]any{"user_id": acct.UID}},
	}
	rawCfg, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(filepath.Join(stateDir, "config.json"), append(rawCfg, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	env := "USER_KEEP=1\n"
	if err := os.WriteFile(filepath.Join(stateDir, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, ".config-reload-generation.json"), []byte(`{"generation": 1700000000000}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	exp := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	cred := dsSyncCred(t, site, acct, "at-inline-new", "rt-inline-new", exp)
	svc := dsSyncService(t, home)
	res := svc.syncDesktopTokens(cred, site)
	if !res.Synced || res.Reason != desktopSyncSynced || !res.ConfigUpdated {
		t.Fatalf("expected inline config update, got %+v", res)
	}
	if len(res.EnvKeys) != 0 {
		t.Fatalf("inline style must not write env keys, got %v", res.EnvKeys)
	}
	if string(dsRead(t, filepath.Join(stateDir, ".env"))) != env {
		t.Fatal(".env must not be touched for inline style")
	}
	doc := dsReadJSONNum(t, filepath.Join(stateDir, "config.json"))
	ext := dsSub(t, dsSub(t, doc, "aiwork"), "external_auth")
	if ext["access_token"] != "at-inline-new" || ext["refresh_token"] != "rt-inline-new" {
		t.Fatalf("inline tokens not updated: %v", ext)
	}
	expVal, ok := ext["expires_at"].(json.Number)
	if !ok {
		t.Fatalf("inline expires_at must stay a JSON number, got %T (%v)", ext["expires_at"], ext["expires_at"])
	}
	if expVal.String() != strconv.FormatInt(exp.Unix(), 10) {
		t.Fatalf("inline expires_at = %s, want %d", expVal.String(), exp.Unix())
	}
	// Unrelated sections survive the rewrite.
	if _, ok := doc["diagnostics"]; !ok {
		t.Fatal("rewriting config.json must preserve other sections")
	}
	gen := dsReadJSONNum(t, filepath.Join(stateDir, ".config-reload-generation.json"))
	if g, _ := gen["generation"].(json.Number); g == "1700000000000" {
		t.Fatalf("generation not bumped: %v", gen)
	}
}

func TestSyncDesktopTokensUpToDateIsNoop(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	stateDir := dsStateDir(home, site)
	exp := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	cred := dsSyncCred(t, site, acct, "at-same", "rt-same", exp)
	svc := dsSyncService(t, home)
	if res := svc.syncDesktopTokens(cred, site); !res.Synced {
		t.Fatalf("first sync failed: %+v", res)
	}
	envAfter := dsRead(t, filepath.Join(stateDir, ".env"))
	genAfter := dsRead(t, filepath.Join(stateDir, ".config-reload-generation.json"))
	cfgAfter := dsRead(t, filepath.Join(stateDir, "config.json"))

	res := svc.syncDesktopTokens(cred, site)
	if res.Synced || res.Reason != desktopSyncUpToDate {
		t.Fatalf("expected up_to_date, got %+v", res)
	}
	if !bytes.Equal(envAfter, dsRead(t, filepath.Join(stateDir, ".env"))) ||
		!bytes.Equal(genAfter, dsRead(t, filepath.Join(stateDir, ".config-reload-generation.json"))) ||
		!bytes.Equal(cfgAfter, dsRead(t, filepath.Join(stateDir, "config.json"))) {
		t.Fatal("second identical sync must not touch any file")
	}
}

func TestSyncDesktopTokensSkipsWhenSwitchJournalPending(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	stateDir := dsStateDir(home, site)
	envBefore := dsRead(t, filepath.Join(stateDir, ".env"))
	svc := dsSyncService(t, home)
	journalPath := svc.switchJournalPath(site, stateDir)
	if err := os.MkdirAll(filepath.Dir(journalPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(journalPath, []byte(`{"status":"pending"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cred := dsSyncCred(t, site, acct, "at-new", "rt-new", time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC))
	res := svc.syncDesktopTokens(cred, site)
	if res.Synced || res.Reason != desktopSyncSwitchPending {
		t.Fatalf("expected switch_pending, got %+v", res)
	}
	if !bytes.Equal(envBefore, dsRead(t, filepath.Join(stateDir, ".env"))) {
		t.Fatal(".env must be untouched while a switch journal is pending")
	}
}

func TestSyncDesktopTokensWriteFailureIsRecorded(t *testing.T) {
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	stateDir := dsStateDir(home, site)
	envBefore := dsRead(t, filepath.Join(stateDir, ".env"))
	genBefore := dsRead(t, filepath.Join(stateDir, ".config-reload-generation.json"))

	svc := dsSyncService(t, home)
	svc.desktopSyncWrite = func(path string, data []byte, perm os.FileMode) error {
		return errors.New("disk full")
	}
	cred := dsSyncCred(t, site, acct, "at-new", "rt-new", time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC))
	res := svc.syncDesktopTokens(cred, site)
	if res.Synced || res.Reason != desktopSyncWriteFailed {
		t.Fatalf("expected write_failed, got %+v", res)
	}
	mustContain(t, res.Error, "disk full")
	if !bytes.Equal(envBefore, dsRead(t, filepath.Join(stateDir, ".env"))) ||
		!bytes.Equal(genBefore, dsRead(t, filepath.Join(stateDir, ".config-reload-generation.json"))) {
		t.Fatal("failed write must leave the desktop files unchanged")
	}
	view := svc.desktopSyncStatusView()
	if view["reason"] != desktopSyncWriteFailed || !strings.Contains(view["error"].(string), "disk full") {
		t.Fatalf("failure must be visible in /status: %v", view)
	}
	// A later successful attempt clears the error.
	svc.desktopSyncWrite = nil
	if res := svc.syncDesktopTokens(cred, site); !res.Synced {
		t.Fatalf("recovered sync failed: %+v", res)
	}
	if v := svc.desktopSyncStatusView(); v["error"] != nil || v["reason"] != desktopSyncSynced {
		t.Fatalf("success must clear the recorded error: %v", v)
	}
}

func TestRefreshWritesTokensBackToDesktop(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC))()
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	stateDir := dsStateDir(home, site)

	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-rotated","refreshToken":"rt-rotated","expiresIn":7200}}`)}
		}
		return httpResponse{StatusCode: 404}
	}
	svc := dsSyncService(t, home)
	cred := testCredential() // same UID as dsAcctA, router key present
	next, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}
	if next.Auth.AccessToken != "at-rotated" || next.Auth.RefreshToken != "rt-rotated" {
		t.Fatalf("unexpected rotated credential: %+v", next.Auth)
	}
	env := parseDotEnv(dsRead(t, filepath.Join(stateDir, ".env")))
	wantExpires := strconv.FormatInt(time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC).Unix(), 10)
	for _, key := range []string{envAccessToken, envAccessTokenLegacy} {
		if env[key] != "at-rotated" {
			t.Fatalf("%s = %q after refresh, want rotated access token", key, env[key])
		}
	}
	for _, key := range []string{envRefreshToken, envRefreshTokenLegacy} {
		if env[key] != "rt-rotated" {
			t.Fatalf("%s = %q after refresh, want rotated refresh token", key, env[key])
		}
	}
	// The real desktop stamps the expiry as a JSON number in config.json and
	// never carries an EXPIRES_AT key in .env.
	if env[envExpiresAt] != "" || env[envExpiresAtLegacy] != "" {
		t.Fatalf("write-back must not invent .env EXPIRES_AT keys: %q / %q", env[envExpiresAt], env[envExpiresAtLegacy])
	}
	// Desktop files are syntactically intact and unrelated keys survived.
	cfg := dsReadJSON(t, filepath.Join(stateDir, "config.json"))
	extCfg := dsSub(t, dsSub(t, cfg, "aiwork"), "external_auth")
	n, isNum := extCfg["expires_at"].(float64)
	if !isNum || strconv.FormatInt(int64(n), 10) != wantExpires {
		t.Fatalf("config.json expires_at = %v after refresh, want %s", extCfg["expires_at"], wantExpires)
	}
	mustContain(t, string(dsRead(t, filepath.Join(stateDir, ".env"))), "MCP_SERVER_API_KEY=keep-mcp-token")
	if view := svc.desktopSyncStatusView(); view["reason"] != desktopSyncSynced || view["synced"] != true {
		t.Fatalf("status must report the write-back: %v", view)
	}
}

func TestRefreshSkipsWriteBackForOtherDesktopAccount(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC))()
	site, _ := SelectSite(SiteCN)
	home := t.TempDir()
	dsWriteState(t, home, site, dsAcctB()) // desktop is logged in as B
	stateDir := dsStateDir(home, site)
	envBefore := dsRead(t, filepath.Join(stateDir, ".env"))

	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-rotated","refreshToken":"rt-rotated","expiresIn":7200}}`)}
		}
		return httpResponse{StatusCode: 404}
	}
	svc := dsSyncService(t, home)
	cred := testCredential() // uid A
	if _, err := svc.refreshCredential(context.Background(), cred, "", host.call, false); err != nil {
		t.Fatalf("refresh failed: %v", err)
	}
	if !bytes.Equal(envBefore, dsRead(t, filepath.Join(stateDir, ".env"))) {
		t.Fatal("desktop logged in as another account must not be modified")
	}
	if view := svc.desktopSyncStatusView(); view["reason"] != desktopSyncAccountInactive {
		t.Fatalf("expected account_not_active in status, got %v", view)
	}
}

func TestRefreshSyncFailureDoesNotFailRotation(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC))()
	site, _ := SelectSite(SiteCN)
	home := t.TempDir()
	dsWriteState(t, home, site, dsAcctA())
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-rotated","refreshToken":"rt-rotated","expiresIn":7200}}`)}
		}
		return httpResponse{StatusCode: 404}
	}
	svc := dsSyncService(t, home)
	svc.desktopSyncWrite = func(path string, data []byte, perm os.FileMode) error {
		return errors.New("read-only filesystem")
	}
	next, err := svc.refreshCredential(context.Background(), testCredential(), "", host.call, false)
	if err != nil {
		t.Fatalf("write-back failure must not fail the rotation: %v", err)
	}
	if next.Auth.RefreshToken != "rt-rotated" {
		t.Fatalf("unexpected rotated credential: %+v", next.Auth)
	}
	if view := svc.desktopSyncStatusView(); view["reason"] != desktopSyncWriteFailed {
		t.Fatalf("write-back failure must be recorded, got %v", view)
	}
}

func dsReadJSONNum(t *testing.T, path string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(dsRead(t, path)))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return doc
}

func dsCopyFile(t *testing.T, src, dst string) {
	t.Helper()
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
