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

// Phase A: the desktop rotated more recently and its access token is still
// fresh 鈥?the plugin adopts the pair without any network call.
func TestRefreshAbsorbsNewerDesktopPairWithoutNetwork(t *testing.T) {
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
		return httpResponse{StatusCode: 500, Body: []byte(`{"success":false}`)}
	}
	svc := newRefreshService(t)
	svc.desktopHomeOverride = home
	defer svc.Close()

	next, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	if err != nil {
		t.Fatalf("absorb refresh failed: %v", err)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("a fresh external pair must be adopted without network calls, got %d", got)
	}
	if next.Auth.AccessToken != "at-desk" || next.Auth.RefreshToken != "rt-desk" {
		t.Fatalf("absorbed pair not adopted: %+v", next.Auth)
	}
	if next.Auth.ExpiresAt != FormatExpiresAt(deskExp) {
		t.Fatalf("absorbed expiry not adopted: %s", next.Auth.ExpiresAt)
	}
	if next.Auth.ExpiresIn != int64((2*time.Hour)/time.Second) {
		t.Fatalf("absorbed expires_in not derived from the desktop expiry: %+v", next.Auth)
	}
	if next.DesktopBundle == nil {
		t.Fatal("the desktop bundle must be preserved across absorption")
	}
}

// Phase A fallback: the desktop pair is newer but its access token already
// expired 鈥?the plugin refreshes over the network using the desktop's
// refresh token, because its own stored one was invalidated by that rotation.
func TestRefreshUsesNewerDesktopRefreshTokenWhenAbsorbedPairExpired(t *testing.T) {
	now := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	tsSetDesktopTokens(t, home, site, "at-desk-expired", "rt-desk", now.Add(-10*time.Minute))
	cred := dsSyncCred(t, site, acct, "at-cpa", "rt-cpa", now.Add(-2*time.Hour))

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
	if got := tsRefreshBodyToken(t, []byte(gotBody)); got != "rt-desk" {
		t.Fatalf("expired absorbed pair must fall back to the newer desktop refresh token, sent %q", got)
	}
	if next.Auth.AccessToken != "at-new" || next.Auth.RefreshToken != "rt-new" {
		t.Fatalf("unexpected rotated tokens: %+v", next.Auth)
	}
}

// Safety guard: a source holding an OLDER pair means our side rotated last and
// its write-back failed 鈥?the stale pair must never be adopted.
func TestRefreshDoesNotAbsorbStaleDesktopPair(t *testing.T) {
	now := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	tsSetDesktopTokens(t, home, site, "at-stale", "rt-stale", now.Add(-90*time.Minute))
	cred := dsSyncCred(t, site, acct, "at-cpa", "rt-cpa", now.Add(-30*time.Minute))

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
		t.Fatalf("a stale desktop pair must not be adopted, sent %q", got)
	}
	if next.Auth.RefreshToken != "rt-new" {
		t.Fatalf("unexpected rotated tokens: %+v", next.Auth)
	}
}

// Phase B: the desktop rotates between our capture and the network call 鈥?the
// server rejects our refresh token, the sources are re-read once and the
// newer token wins instead of declaring the login dead.
func TestRefreshRecoversFromRotationRaceViaDesktopEnv(t *testing.T) {
	now := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)
	defer fixedNow(now)()
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	// Desktop still holds the SAME (old) refresh token when phase A runs.
	tsSetDesktopTokens(t, home, site, "at-a-old", "rt-cpa", now.Add(-90*time.Minute))
	cred := dsSyncCred(t, site, acct, "at-cpa", "rt-cpa", now.Add(-30*time.Minute))

	var bodies []string
	var once atomic.Bool
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if !strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			return httpResponse{StatusCode: 404}
		}
		bodies = append(bodies, string(req.Body))
		if tsRefreshBodyToken(t, []byte(req.Body)) == "rt-cpa" && once.CompareAndSwap(false, true) {
			// The desktop wins the race while our rejected request is in flight.
			tsSetDesktopTokens(t, home, site, "at-desk", "rt-desk", now.Add(2*time.Hour))
			return httpResponse{StatusCode: 401, Body: []byte(`{"success":false,"data":null,"code":401,"errorCode":"REFRESH_TOKEN_INVALID","errorMessage":"Invalid refresh token"}`)}
		}
		return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-new","refreshToken":"rt-new","expiresIn":7200}}`)}
	}
	svc := newRefreshService(t)
	svc.desktopHomeOverride = home
	defer svc.Close()

	next, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	if err != nil {
		t.Fatalf("race recovery failed: %v", err)
	}
	if len(bodies) != 2 {
		t.Fatalf("expected one rejected attempt plus one retry, got %d: %v", len(bodies), bodies)
	}
	if got := tsRefreshBodyToken(t, []byte(bodies[1])); got != "rt-desk" {
		t.Fatalf("retry must use the newer desktop refresh token, sent %q", got)
	}
	if next.Auth.AccessToken != "at-new" || next.Auth.RefreshToken != "rt-new" {
		t.Fatalf("unexpected rotated tokens: %+v", next.Auth)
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
