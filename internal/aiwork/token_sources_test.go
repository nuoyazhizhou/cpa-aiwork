package aiwork

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// tsSetDesktopTokens rewrites the OAuth pair in a fixture desktop state the
// way the REAL desktop lays it out (measured 2026-12-31): the tokens live in
// the .env under the fixed AGENTIX keys, while the expiry is stamped ONLY in
// config.json as a JSON number 鈥?the desktop never writes an EXPIRES_AT key
// into .env at all.
func tsSetDesktopTokens(t *testing.T, home string, site Site, access, refresh string, exp time.Time) {
	t.Helper()
	dir := filepath.Join(home, site.StateDirName)
	envPath := filepath.Join(dir, ".env")
	merged := mergeDotEnv(dsRead(t, envPath), map[string]string{
		envAccessToken:        access,
		envAccessTokenLegacy:  access,
		envRefreshToken:       refresh,
		envRefreshTokenLegacy: refresh,
	})
	if err := os.WriteFile(envPath, merged, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	var cfg map[string]any
	dec := json.NewDecoder(strings.NewReader(string(dsRead(t, cfgPath))))
	dec.UseNumber()
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("fixture config.json is not JSON: %v", err)
	}
	aiwork, ok := cfg["aiwork"].(map[string]any)
	if !ok {
		t.Fatal("fixture config.json has no aiwork section")
	}
	ext, ok := aiwork["external_auth"].(map[string]any)
	if !ok {
		t.Fatal("fixture config.json has no aiwork.external_auth section")
	}
	ext["expires_at"] = exp.Unix()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func tsRefreshBodyToken(t *testing.T, body []byte) string {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("refresh body is not JSON: %v (%s)", err, body)
	}
	got, _ := payload["refreshToken"].(string)
	return got
}

// The desktop owns its active login: a newer desktop pair is never absorbed
// and no network refresh is issued by the plugin.
func TestRefreshSkipsDesktopActiveAccountWithFreshDesktopPair(t *testing.T) {
	now := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	deskExp := now.Add(2 * time.Hour)
	tsSetDesktopTokens(t, home, site, "at-desk", "rt-desk", deskExp)
	cred := dsSyncCred(t, site, acct, "at-cpa", "rt-cpa", now.Add(-30*time.Minute))

	host := newFakeHost()
	var calls atomic.Int32
	host.http = func(req hostRequest) httpResponse {
		calls.Add(1)
		t.Fatal("desktop-active account must not trigger an upstream refresh")
		return httpResponse{StatusCode: 404}
	}
	svc := newRefreshService(t)
	svc.desktopHomeOverride = home
	defer svc.Close()

	next, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	if err != nil {
		t.Fatalf("skipped refresh failed: %v", err)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("desktop-active account made %d upstream calls", got)
	}
	if next.Auth.AccessToken != "at-cpa" || next.Auth.RefreshToken != "rt-cpa" {
		t.Fatalf("desktop-active credential was modified: %+v", next.Auth)
	}
}

// Even an expired desktop token pair must not be refreshed by the plugin
// while the desktop holds that active login.
func TestRefreshSkipsDesktopActiveAccountWithExpiredDesktopPair(t *testing.T) {
	now := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	tsSetDesktopTokens(t, home, site, "at-desk-expired", "rt-desk", now.Add(-10*time.Minute))
	cred := dsSyncCred(t, site, acct, "at-cpa", "rt-cpa", now.Add(-2*time.Hour))

	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			t.Fatal("desktop-active account must not trigger an upstream refresh")
		}
		return httpResponse{StatusCode: 404}
	}
	svc := newRefreshService(t)
	svc.desktopHomeOverride = home
	defer svc.Close()

	next, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	if err != nil {
		t.Fatalf("skipped refresh failed: %v", err)
	}
	if next.Auth.AccessToken != "at-cpa" || next.Auth.RefreshToken != "rt-cpa" {
		t.Fatalf("desktop-active credential was modified: %+v", next.Auth)
	}
}

// Stale desktop pairs are likewise never absorbed or refreshed by the plugin.
func TestRefreshSkipsDesktopActiveAccountWithStaleDesktopPair(t *testing.T) {
	now := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	tsSetDesktopTokens(t, home, site, "at-stale", "rt-stale", now.Add(-90*time.Minute))
	cred := dsSyncCred(t, site, acct, "at-cpa", "rt-cpa", now.Add(-30*time.Minute))

	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			t.Fatal("desktop-active account must not trigger an upstream refresh")
		}
		return httpResponse{StatusCode: 404}
	}
	svc := newRefreshService(t)
	svc.desktopHomeOverride = home
	defer svc.Close()

	next, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	if err != nil {
		t.Fatalf("skipped refresh failed: %v", err)
	}
	if next.Auth.AccessToken != "at-cpa" || next.Auth.RefreshToken != "rt-cpa" {
		t.Fatalf("desktop-active credential was modified: %+v", next.Auth)
	}
}

// Rotation races with the desktop are avoided by never refreshing the
// desktop-active account at all.
func TestRefreshSkipsDesktopActiveAccountDuringRotationRace(t *testing.T) {
	now := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	tsSetDesktopTokens(t, home, site, "at-a-old", "rt-cpa", now.Add(-90*time.Minute))
	cred := dsSyncCred(t, site, acct, "at-cpa", "rt-cpa", now.Add(-30*time.Minute))

	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			t.Fatal("desktop-active account must not trigger an upstream refresh")
		}
		return httpResponse{StatusCode: 404}
	}
	svc := newRefreshService(t)
	svc.desktopHomeOverride = home
	defer svc.Close()

	next, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	if err != nil {
		t.Fatalf("skipped refresh failed: %v", err)
	}
	if next.Auth.AccessToken != "at-cpa" || next.Auth.RefreshToken != "rt-cpa" {
		t.Fatalf("desktop-active credential was modified: %+v", next.Auth)
	}
}

// A desktop logged in as a DIFFERENT account is never a token source.
func TestRefreshDoesNotAbsorbForeignAccountPair(t *testing.T) {
	now := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	home := t.TempDir()
	dsWriteState(t, home, site, dsAcctB())
	tsSetDesktopTokens(t, home, site, "at-b", "rt-b", now.Add(2*time.Hour))
	cred := dsSyncCred(t, site, dsAcctA(), "at-cpa", "rt-cpa", now.Add(-30*time.Minute))

	var gotBody string
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			gotBody = string(req.Body)
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-new","refreshToken":"rt-new","expiresIn":7200}}`)}
		}
		return httpResponse{StatusCode: 404}
	}
	svc := newRefreshService(t)
	svc.desktopHomeOverride = home
	defer svc.Close()

	if _, err := svc.refreshCredential(context.Background(), cred, "", host.call, false); err != nil {
		t.Fatalf("refresh failed: %v", err)
	}
	if got := tsRefreshBodyToken(t, []byte(gotBody)); got != "rt-cpa" {
		t.Fatalf("another account's pair must never be absorbed, sent %q", got)
	}
}

// Provenance semantics: nil (legacy) counts as shared; only an explicit false
// marks a panel-login session.
func TestSharesLoginWithDesktopDefaults(t *testing.T) {
	var legacy Credential
	if !legacy.SharesLoginWithDesktop() {
		t.Fatal("a legacy credential without the provenance field must default to shared")
	}
	shared := Credential{DesktopShared: boolPtr(true)}
	if !shared.SharesLoginWithDesktop() {
		t.Fatal("an explicit desktop-shared credential must report shared")
	}
	panel := Credential{DesktopShared: boolPtr(false)}
	if panel.SharesLoginWithDesktop() {
		t.Fatal("a panel-login credential must not report shared")
	}
}

// A panel-login session is the plugin's OWN grant: AiWork keeps other sessions
// alive (measured 2026-12-31), so the refresh ignores the desktop entirely 鈥?// no absorption even when the desktop holds a newer pair, and no write-back
// that would hijack the desktop's own live login.
func TestRefreshPanelSessionSkipsDesktopConvergence(t *testing.T) {
	now := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	envPath := filepath.Join(home, site.StateDirName, ".env")
	// The desktop holds a strictly newer pair that must NOT be absorbed.
	tsSetDesktopTokens(t, home, site, "at-desk", "rt-desk", now.Add(2*time.Hour))
	cred := dsSyncCred(t, site, acct, "at-cpa", "rt-cpa", now.Add(-30*time.Minute))
	cred.DesktopShared = boolPtr(false)
	// Baseline AFTER the setup helpers ran: only refreshCredential may change
	// the file from here on.
	envBefore := string(dsRead(t, envPath))

	var gotBody string
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			gotBody = string(req.Body)
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-new","refreshToken":"rt-new","expiresIn":7200}}`)}
		}
		return httpResponse{StatusCode: 404}
	}
	svc := newRefreshService(t)
	svc.desktopHomeOverride = home
	defer svc.Close()

	next, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}
	if got := tsRefreshBodyToken(t, []byte(gotBody)); got != "rt-cpa" {
		t.Fatalf("a panel session must rotate its own refresh token, sent %q", got)
	}
	if next.Auth.RefreshToken != "rt-new" {
		t.Fatalf("unexpected rotated tokens: %+v", next.Auth)
	}
	if next.DesktopShared == nil || *next.DesktopShared {
		t.Fatalf("panel-session provenance must survive a refresh: %+v", next.DesktopShared)
	}
	if after := string(dsRead(t, envPath)); after != envBefore {
		t.Fatalf("a panel session must never write the desktop .env")
	}
}
