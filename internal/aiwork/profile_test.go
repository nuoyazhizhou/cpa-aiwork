package aiwork

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestMaskPhone(t *testing.T) {
	cases := map[string]string{
		"":              "",
		"186******99":   "186******99",
		"13812345678":   "138****78",
		"1234567":       "1****67",
		"12345":         "1****45",
		"1234":          "***",
		"  13900001111": "139****11",
	}
	for input, want := range cases {
		if got := MaskPhone(input); got != want {
			t.Errorf("MaskPhone(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestProfileMissing(t *testing.T) {
	cred := testCredential()
	if profileMissing(cred) {
		t.Fatal("a credential with display name and email is not missing a profile")
	}
	cred.DisplayName, cred.Email = "", ""
	if !profileMissing(cred) {
		t.Fatal("an empty nickname/email/phone must be reported as missing")
	}
	cred.Phone = "186******99"
	if profileMissing(cred) {
		t.Fatal("a phone hint alone is enough to identify the account")
	}
}

func profileUserMeBody(uid string) string {
	return `{"success":true,"data":{"accountId":"` + uid + `","accountType":"INDIVIDUAL","phone":"186******99","nickname":"8499","status":"ACTIVE"}}`
}

// TestProfileBackfillOnDashboardRefresh: an account stored without nickname,
// email or phone gets them from user/me on ?refresh=1, the update rewrites the
// existing auth file (no rename / duplicate) and preserves host metadata.
func TestProfileBackfillOnDashboardRefresh(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 1, 30, 0, 0, time.UTC))()
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	svc.newTransport = &fakeTransport{
		status: CheckinStatus{CheckedIn: true, Message: "sign-in"},
		snap:   QuotaSnapshot{Total: 100, Used: 20, Remaining: 80, FetchedAt: time.Date(2026, 12, 30, 1, 30, 0, 0, time.UTC)},
	}
	host := newFakeHost()
	cred := testCredential()
	cred.DisplayName, cred.Email, cred.Phone = "", "", ""
	host.addAuth("idx-1", "aiwork-abc.json", cred)
	meCalls := 0
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/user/me") {
			meCalls++
			if firstHeader(req.Headers, "Authorization") != "Bearer "+cred.Auth.AccessToken {
				return httpResponse{StatusCode: 401, Body: []byte(`{"success":false,"errorCode":"UNAUTHORIZED"}`)}
			}
			return httpResponse{StatusCode: 200, Headers: loginTestCT(), Body: []byte(profileUserMeBody(cred.UID))}
		}
		return httpResponse{StatusCode: 404}
	}

	res, apiErr := callManagementQuery(t, svc, host, http.MethodGet, ManagementBasePath+"/dashboard", url.Values{"refresh": {"1"}}, nil)
	if apiErr != nil {
		t.Fatalf("dashboard refresh failed: %v", apiErr)
	}
	var body struct {
		Accounts []accountView `json:"accounts"`
	}
	decodeManagementJSON(t, res, &body)
	if len(body.Accounts) != 1 {
		t.Fatalf("expected one account, got %+v", body.Accounts)
	}
	acc := body.Accounts[0]
	if acc.DisplayName != "8499" || acc.Phone != "186******99" {
		t.Fatalf("profile was not backfilled into the view: %+v", acc)
	}
	if meCalls != 1 {
		t.Fatalf("expected exactly one user/me call, got %d", meCalls)
	}
	if len(host.saved) != 1 || host.saved[0] != "aiwork-abc.json" {
		t.Fatalf("profile update must keep the existing auth file name, saved=%v", host.saved)
	}
	saved, ok := host.auths["saved:aiwork-abc.json"]
	if !ok {
		t.Fatalf("updated credential not found: %v", host.saved)
	}
	updated, handled, err := credentialFromJSON(saved.JSON)
	if err != nil || !handled {
		t.Fatalf("saved credential invalid: %v", err)
	}
	if updated.DisplayName != "8499" || updated.Phone != "186******99" {
		t.Fatalf("profile not persisted: %+v", updated)
	}
	if updated.Auth.AccessToken != cred.Auth.AccessToken || updated.Auth.RefreshToken != cred.Auth.RefreshToken {
		t.Fatalf("a valid token must not be rotated just for a profile backfill: %+v", updated.Auth)
	}
	if updated.Note != cred.Note || updated.Priority != cred.Priority || updated.ProxyURL != cred.ProxyURL {
		t.Fatalf("host metadata must survive the profile save: %+v", updated)
	}

	// Once the profile is known a second refresh must not hit user/me again.
	// The real host replaces the auth record for the rewritten path; mirror
	// that in the fake host so only the updated credential remains.
	host.mu.Lock()
	delete(host.auths, "idx-1")
	host.mu.Unlock()
	if _, apiErr := callManagementQuery(t, svc, host, http.MethodGet, ManagementBasePath+"/dashboard", url.Values{"refresh": {"1"}}, nil); apiErr != nil {
		t.Fatalf("second dashboard refresh failed: %v", apiErr)
	}
	if meCalls != 1 {
		t.Fatalf("profile backfill must be a one-off, user/me calls=%d", meCalls)
	}
}

// TestProfileBackfillRotatesExpiredTokenOnce: when the stored access token is
// rejected the backfill rotates the token pair (same path as /renew) and retries
// user/me, then persists tokens and profile together.
func TestProfileBackfillRotatesExpiredTokenOnce(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 1, 30, 0, 0, time.UTC))()
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	svc.newTransport = &fakeTransport{
		status: CheckinStatus{CheckedIn: true, Message: "sign-in"},
		snap:   QuotaSnapshot{Total: 100, Used: 20, Remaining: 80, FetchedAt: time.Date(2026, 12, 30, 1, 30, 0, 0, time.UTC)},
	}
	host := newFakeHost()
	cred := testCredential()
	cred.DisplayName, cred.Email, cred.Phone = "", "", ""
	host.addAuth("idx-1", "aiwork-abc.json", cred)
	meCalls, refreshCalls := 0, 0
	host.http = func(req hostRequest) httpResponse {
		switch {
		case strings.HasSuffix(req.URL, "/api/v1/user/me"):
			meCalls++
			if firstHeader(req.Headers, "Authorization") != "Bearer at-rot" {
				return httpResponse{StatusCode: 401, Body: []byte(`{"success":false,"errorCode":"UNAUTHORIZED"}`)}
			}
			return httpResponse{StatusCode: 200, Headers: loginTestCT(), Body: []byte(profileUserMeBody(cred.UID))}
		case strings.HasSuffix(req.URL, "/api/v1/token/refresh"):
			refreshCalls++
			return httpResponse{StatusCode: 200, Headers: loginTestCT(), Body: []byte(`{"success":true,"data":{"accessToken":"at-rot","refreshToken":"rt-rot","expiresIn":7200}}`)}
		default:
			return httpResponse{StatusCode: 404}
		}
	}

	res, apiErr := callManagementQuery(t, svc, host, http.MethodGet, ManagementBasePath+"/dashboard", url.Values{"refresh": {"1"}}, nil)
	if apiErr != nil {
		t.Fatalf("dashboard refresh failed: %v", apiErr)
	}
	var body struct {
		Accounts []accountView `json:"accounts"`
	}
	decodeManagementJSON(t, res, &body)
	if len(body.Accounts) != 1 {
		t.Fatalf("expected one account, got %+v", body.Accounts)
	}
	acc := body.Accounts[0]
	if acc.DisplayName != "8499" || acc.Phone != "186******99" {
		t.Fatalf("profile was not backfilled after token rotation: %+v", acc)
	}
	if acc.Expired {
		t.Fatalf("rotated token must not be reported as expired: %+v", acc)
	}
	if meCalls != 2 || refreshCalls != 1 {
		t.Fatalf("expected one refresh and two user/me calls, got refresh=%d me=%d", refreshCalls, meCalls)
	}
	if len(host.saved) != 1 || host.saved[0] != "aiwork-abc.json" {
		t.Fatalf("profile update must keep the existing auth file name, saved=%v", host.saved)
	}
	saved, ok := host.auths["saved:aiwork-abc.json"]
	if !ok {
		t.Fatalf("updated credential not found: %v", host.saved)
	}
	updated, _, err := credentialFromJSON(saved.JSON)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Auth.AccessToken != "at-rot" || updated.Auth.RefreshToken != "rt-rot" {
		t.Fatalf("rotated tokens not persisted: %+v", updated.Auth)
	}
	if updated.DisplayName != "8499" || updated.Phone != "186******99" {
		t.Fatalf("profile not persisted with the rotation: %+v", updated)
	}
}

// TestRenewBackfillsProfileFromUserMe: /renew uses the fresh token to fill the
// nickname/phone and reports them back in the result.
func TestRenewBackfillsProfileFromUserMe(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 1, 30, 0, 0, time.UTC))()
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	host := newFakeHost()
	cred := testCredential()
	cred.DisplayName, cred.Email, cred.Phone = "", "", ""
	host.addAuth("idx-1", "aiwork-abc.json", cred)
	host.http = func(req hostRequest) httpResponse {
		switch {
		case strings.HasSuffix(req.URL, "/api/v1/token/refresh"):
			return httpResponse{StatusCode: 200, Headers: loginTestCT(), Body: []byte(`{"success":true,"data":{"accessToken":"at-rot","refreshToken":"rt-rot","expiresIn":7200}}`)}
		case strings.HasSuffix(req.URL, "/api/v1/user/me"):
			if firstHeader(req.Headers, "Authorization") != "Bearer at-rot" {
				return httpResponse{StatusCode: 401, Body: []byte(`{"success":false,"errorCode":"UNAUTHORIZED"}`)}
			}
			return httpResponse{StatusCode: 200, Headers: loginTestCT(), Body: []byte(profileUserMeBody(cred.UID))}
		default:
			return httpResponse{StatusCode: 404}
		}
	}

	res, apiErr := callManagement(t, svc, host, http.MethodPost, ManagementBasePath+"/renew", []byte(`{}`))
	if apiErr != nil {
		t.Fatalf("renew failed: %v", apiErr)
	}
	var out struct {
		Results []struct {
			ID          string `json:"id"`
			OK          bool   `json:"ok"`
			DisplayName string `json:"display_name"`
			Phone       string `json:"phone"`
		} `json:"results"`
	}
	decodeManagementJSON(t, res, &out)
	if len(out.Results) != 1 || !out.Results[0].OK {
		t.Fatalf("unexpected renew result: %+v", out)
	}
	if out.Results[0].DisplayName != "8499" || out.Results[0].Phone != "186******99" {
		t.Fatalf("renew should report the backfilled profile: %+v", out.Results[0])
	}
	saved, ok := host.auths["saved:aiwork-abc.json"]
	if !ok {
		t.Fatalf("renewed credential not found: %v", host.saved)
	}
	updated, _, err := credentialFromJSON(saved.JSON)
	if err != nil {
		t.Fatal(err)
	}
	if updated.DisplayName != "8499" || updated.Phone != "186******99" || updated.Auth.AccessToken != "at-rot" {
		t.Fatalf("renew must persist rotated tokens and profile together: %+v", updated)
	}
}

// TestUsageAndModelsExposeMaskedContactHints: usage/model/dashboard views carry
// masked email and phone so the panel can show who an account belongs to, and
// raw values never leak.
func TestUsageAndModelsExposeMaskedContactHints(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 1, 30, 0, 0, time.UTC))()
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	svc.newTransport = &fakeTransport{
		status: CheckinStatus{CheckedIn: true},
		snap:   QuotaSnapshot{Total: 100, Used: 20, Remaining: 80, FetchedAt: time.Date(2026, 12, 30, 1, 30, 0, 0, time.UTC)},
	}
	host := newFakeHost()
	cred := testCredential()
	cred.DisplayName = ""
	cred.Email = "uniu@example.com"
	cred.Phone = "13812345678"
	host.addAuth("idx-1", "aiwork-abc.json", cred)

	res, apiErr := callManagementQuery(t, svc, host, http.MethodGet, ManagementBasePath+"/usage", url.Values{"refresh": {"1"}}, nil)
	if apiErr != nil {
		t.Fatalf("usage failed: %v", apiErr)
	}
	raw := string(res.Body)
	if strings.Contains(raw, "13812345678") || strings.Contains(raw, "uniu@example.com") {
		t.Fatalf("usage leaked raw contact details: %s", raw)
	}
	var body struct {
		Accounts []usageAccount `json:"accounts"`
		Checkin  struct {
			Records []usageCheckinRecord `json:"records"`
		} `json:"checkin"`
		Models struct {
			Accounts []usageModelAccount `json:"accounts"`
		} `json:"models"`
	}
	decodeManagementJSON(t, res, &body)
	if len(body.Accounts) != 1 || body.Accounts[0].Phone != "138****78" || body.Accounts[0].Email != "u***@example.com" {
		t.Fatalf("usage account must expose masked phone/email: %+v", body.Accounts)
	}
	if len(body.Checkin.Records) != 1 || body.Checkin.Records[0].Phone != "138****78" {
		t.Fatalf("check-in record must expose masked phone: %+v", body.Checkin.Records)
	}
	if len(body.Models.Accounts) != 1 || body.Models.Accounts[0].Email != "u***@example.com" || body.Models.Accounts[0].Phone != "138****78" {
		t.Fatalf("model account must expose masked phone/email: %+v", body.Models.Accounts)
	}
}

// TestCredentialRoundTripPreservesPhone: export -> import keeps the phone hint.
func TestCredentialRoundTripPreservesPhone(t *testing.T) {
	cred := testCredential()
	cred.Phone = "186******99"
	raw, err := json.Marshal(cred)
	if err != nil {
		t.Fatal(err)
	}
	got, handled, err := credentialFromJSON(raw)
	if err != nil || !handled {
		t.Fatalf("round trip failed: %v", err)
	}
	if got.Phone != "186******99" {
		t.Fatalf("phone lost in round trip: %+v", got)
	}
	auth, err := authFromCredential(got, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if auth.Metadata["phone"] != "186******99" {
		t.Fatalf("auth metadata must carry the masked phone: %+v", auth.Metadata)
	}
}

// TestAuthMetadataCarriesTokensAndInterval: the CPA conductor reads
// access_token/expires_at for credential health and refresh_interval_seconds
// for proactive refresh scheduling. Without them an expired account stays
// "active" in the credential page and its token is never rotated.
func TestAuthMetadataCarriesTokensAndInterval(t *testing.T) {
	auth, err := authFromCredential(testCredential(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if auth.Metadata["access_token"] != "at-old" {
		t.Fatalf("metadata must carry access_token for expiry checks: %+v", auth.Metadata)
	}
	if auth.Metadata["refresh_token"] != "rt-old" {
		t.Fatalf("metadata must carry refresh_token: %+v", auth.Metadata)
	}
	if auth.Metadata["expires_at"] != "2027-01-31T12:00:00Z" {
		t.Fatalf("metadata must carry expires_at: %+v", auth.Metadata)
	}
	interval, ok := auth.Metadata["refresh_interval_seconds"].(int64)
	if !ok || interval != 6900 { // 7200 - 300 lead
		t.Fatalf("metadata must schedule proactive refresh near expiry, got %+v", auth.Metadata["refresh_interval_seconds"])
	}
}

// TestRefreshIntervalSeconds: long lifetimes refresh one lead before expiry,
// short or unknown ones fall back to the lead itself.
func TestRefreshIntervalSeconds(t *testing.T) {
	cases := []struct {
		expiresIn, want int64
	}{
		{7200, 6900},
		{600, 300},
		{0, 300},
		{300, 300},
		{601, 301},
	}
	for _, tc := range cases {
		if got := refreshIntervalSeconds(tc.expiresIn); got != tc.want {
			t.Fatalf("refreshIntervalSeconds(%d) = %d, want %d", tc.expiresIn, got, tc.want)
		}
	}
}
