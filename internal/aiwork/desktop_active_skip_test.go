package aiwork

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSchedulerSkipsDesktopActiveAccount(t *testing.T) {
	defer fixedNow(shanghaiTime(t, 2026, 12, 31, 10, 0))()
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)

	transport := &fakeTransport{claim: CheckinResult{Awarded: 5}}
	svc, host := newSchedulerService(t, transport)
	svc.desktopHomeOverride = home
	defer svc.Close()
	cred := dsSyncCred(t, site, acct, "at-cpa", "rt-cpa", shanghaiTime(t, 2026, 12, 31, 23, 0))
	host.addAuth("idx-a", "a.json", cred)

	// The scheduler has one CN credential, and the desktop is logged in as
	// that same account. No check-in probe or claim may be sent.
	late := shanghaiTime(t, 2026, 12, 31, 11, 59)
	if err := svc.runSchedulerTick(context.Background(), host.call, late); err != nil {
		t.Fatalf("scheduler tick: %v", err)
	}
	if got := transport.claimCount(); got != 0 {
		t.Fatalf("desktop-active account received %d claims, want 0", got)
	}
	if got := transport.statusCount(); got != 0 {
		t.Fatalf("desktop-active account received %d status probes, want 0", got)
	}
	if state := svc.loadSchedulerState(); len(state.Plan) != 0 || len(state.Handled) != 0 {
		t.Fatalf("desktop-active account must not be planned: %+v", state)
	}
}

func TestAuthRefreshSkipsDesktopActiveAccount(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC))()
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)

	svc := dsSyncService(t, home)
	defer svc.Close()
	cred := dsSyncCred(t, site, acct, "at-cpa", "rt-cpa", time.Date(2026, 12, 31, 6, 0, 0, 0, time.UTC))
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		t.Fatal("auth.refresh must not call upstream for the desktop-active account")
		return httpResponse{StatusCode: 404}
	}
	data := refreshRequestRaw(t, cred)
	resp, err := svc.authRefresh(context.Background(), data, host.call)
	if err != nil {
		t.Fatal(err)
	}
	got := resp.(RefreshResponse)
	parsed, handled, err := credentialFromJSON(got.Auth.StorageJSON)
	if err != nil || !handled {
		t.Fatalf("auth.refresh returned unusable credentials: %v", err)
	}
	if parsed.Auth.AccessToken != "at-cpa" || parsed.Auth.RefreshToken != "rt-cpa" {
		t.Fatalf("desktop-active credential was rotated: %+v", parsed.Auth)
	}
	if got.NextRefreshAfter.Before(timeNow().Add(23 * time.Hour)) {
		t.Fatalf("desktop-active refresh was not postponed: %v", got.NextRefreshAfter)
	}
}

func TestRefreshConvergesWhenDesktopRefreshedNewer(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC))()
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	stateDir := dsStateDir(home, site)

	now := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)
	tsSetDesktopTokens(t, home, site, "at-desk", "rt-desk", now.Add(2*time.Hour))
	envBefore := dsRead(t, filepath.Join(stateDir, ".env"))
	cfgBefore := dsRead(t, filepath.Join(stateDir, "config.json"))
	cred := dsSyncCred(t, site, acct, "at-cpa", "rt-cpa", now.Add(-30*time.Minute))

	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			if got := tsRefreshBodyToken(t, req.Body); got != "rt-cpa" {
				t.Fatalf("convergence must use our own refresh token, sent %q", got)
			}
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-converged","refreshToken":"rt-converged","expiresIn":7200}}`)}
		}
		return httpResponse{StatusCode: 404}
	}
	svc := dsSyncService(t, home)
	defer svc.Close()

	next, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	if err != nil {
		t.Fatalf("convergence refresh failed: %v", err)
	}
	if next.Auth.AccessToken != "at-converged" || next.Auth.RefreshToken != "rt-converged" {
		t.Fatalf("unexpected converged tokens: %+v", next.Auth)
	}
	if !bytes.Equal(envBefore, dsRead(t, filepath.Join(stateDir, ".env"))) || !bytes.Equal(cfgBefore, dsRead(t, filepath.Join(stateDir, "config.json"))) {
		t.Fatal("desktop state must never be written by the plugin")
	}
}

func TestRefreshRotatesExpiredDesktopOwnedCredential(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC))()
	site, _ := SelectSite(SiteCN)
	acct := dsAcctA()
	home := t.TempDir()
	dsWriteState(t, home, site, acct)
	// The desktop state is stale too: its own token expired earlier than ours,
	// so nothing is newer and the old skip logic returned success unchanged.
	now := time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC)
	tsSetDesktopTokens(t, home, site, "at-desk-stale", "rt-desk-stale", now.Add(-3*time.Hour))
	cred := dsSyncCred(t, site, acct, "at-cpa", "rt-cpa", now.Add(-2*time.Hour))

	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			if got := tsRefreshBodyToken(t, req.Body); got != "rt-cpa" {
				t.Fatalf("expired credential must rotate with our own refresh token, sent %q", got)
			}
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-renewed","refreshToken":"rt-renewed","expiresIn":7200}}`)}
		}
		return httpResponse{StatusCode: 404}
	}
	svc := dsSyncService(t, home)
	defer svc.Close()

	next, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	if err != nil {
		t.Fatalf("expired renewal failed: %v", err)
	}
	if next.Auth.AccessToken != "at-renewed" || next.Auth.RefreshToken != "rt-renewed" {
		t.Fatalf("expired credential was not renewed: %+v", next.Auth)
	}
}
