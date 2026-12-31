package aiwork

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func refreshRequestRaw(t *testing.T, cred Credential) []byte {
	t.Helper()
	rawCred, err := marshalCredential(cred)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"AuthID":       cred.ID(),
		"AuthProvider": Provider,
		"StorageJSON":  rawCred,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// newRefreshService builds a service with the desktop state redirected to an
// empty temp dir so token absorption and write-back never touch the real
// machine during refresh tests.
func newRefreshService(t *testing.T) *Service {
	t.Helper()
	svc := New()
	svc.desktopHomeOverride = t.TempDir()
	return svc
}

func TestRefreshConcurrentSingleFlight(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC))()
	host := newFakeHost()
	var tokenCalls atomic.Int32
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			tokenCalls.Add(1)
			// A small delay widens the race window on purpose.
			return httpResponse{
				StatusCode: 200,
				Headers:    map[string][]string{"Content-Type": {"application/json"}},
				Body:       []byte(`{"success":true,"data":{"accessToken":"at-new","refreshToken":"rt-new","expiresIn":7200}}`),
			}
		}
		return httpResponse{StatusCode: 404}
	}
	svc := newRefreshService(t)
	defer svc.Close()
	cred := testCredential()
	raw := refreshRequestRaw(t, cred)

	const workers = 10
	var wg sync.WaitGroup
	results := make([]any, workers)
	errs := make([]error, workers)
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = svc.authRefresh(context.Background(), raw, host.call)
		}(i)
	}
	wg.Wait()

	if got := tokenCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 upstream refresh for 10 concurrent callers, got %d", got)
	}
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		resp := results[i].(RefreshResponse)
		auth, handled, err := credentialFromJSON(resp.Auth.StorageJSON)
		if err != nil || !handled {
			t.Fatalf("worker %d returned invalid storage json: %v", i, err)
		}
		if auth.Auth.AccessToken != "at-new" || auth.Auth.RefreshToken != "rt-new" {
			t.Fatalf("worker %d got stale tokens: %+v", i, auth.Auth)
		}
		if auth.Note != "primary" || auth.Priority != 2 || auth.ProxyURL != "http://127.0.0.1:7890" || auth.Disabled {
			t.Fatalf("host metadata was not preserved: %+v", auth)
		}
	}
}

func TestRefreshInvalidGrantRequiresReauth(t *testing.T) {
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		return httpResponse{StatusCode: 401, Body: []byte(`{"success":false,"data":null,"code":401,"errorCode":"REFRESH_TOKEN_INVALID","errorMessage":"Invalid refresh token","traceId":"x"}`)}
	}
	svc := newRefreshService(t)
	defer svc.Close()
	cred := testCredential()
	_, err := svc.authRefresh(context.Background(), refreshRequestRaw(t, cred), host.call)
	e := asError(err)
	if e == nil || e.Code != "reauth_required" || e.HTTPStatus != 401 {
		t.Fatalf("expected 401 reauth_required, got %v", err)
	}
	if strings.Contains(e.Message, cred.Auth.RefreshToken) {
		t.Fatal("error message leaked the refresh token")
	}
}

func TestRefreshRateLimitKeepsCredential(t *testing.T) {
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		return httpResponse{StatusCode: 429, Headers: map[string][]string{"Retry-After": {"30"}}, Body: []byte(`{"error":"too_many_requests"}`)}
	}
	svc := newRefreshService(t)
	defer svc.Close()
	cred := testCredential()
	_, err := svc.authRefresh(context.Background(), refreshRequestRaw(t, cred), host.call)
	e := asError(err)
	if e == nil || e.Code != "rate_limited" || e.HTTPStatus != 429 || e.RetryAfter != "30" {
		t.Fatalf("expected 429 rate_limited with Retry-After, got %v", err)
	}
	// No rotation result may be cached on failure.
	acct := svc.refreshAccountFor(cred.ID())
	if len(acct.results) != 0 {
		t.Fatal("failed refresh must not cache a rotation")
	}
}

func TestRefreshExchangesRouterKeyWhenMissing(t *testing.T) {
	host := newFakeHost()
	var exchangeAuth, exchangeMethod, exchangeBody string
	host.http = func(req hostRequest) httpResponse {
		switch {
		case strings.HasSuffix(req.URL, "/api/v1/token/refresh"):
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-new","refreshToken":"rt-new","expiresIn":7200}}`)}
		case strings.Contains(req.URL, "/router/apikey/exchange"):
			exchangeAuth = firstHeader(req.Headers, "Authorization")
			exchangeMethod = req.Method
			exchangeBody = string(req.Body)
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"sk":"rk-exchanged","routerBaseUrl":"https://aiwork-api.dtagi.cn","status":"ACTIVE"},"code":null,"errorCode":null,"errorMessage":null,"traceId":"t"}`)}
		default:
			return httpResponse{StatusCode: 404}
		}
	}
	svc := newRefreshService(t)
	defer svc.Close()
	cred := testCredential()
	cred.Auth.RouterAPIKey = ""
	cred.ExchangeURL = "https://aiwork.dtagi.cn/api/v1/router/apikey/exchange"
	next, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}
	if next.Auth.RouterAPIKey != "rk-exchanged" {
		t.Fatalf("expected exchanged router key, got %q", next.Auth.RouterAPIKey)
	}
	if exchangeAuth != "Bearer at-new" {
		t.Fatalf("exchange must use the refreshed access token, got %q", exchangeAuth)
	}
	if exchangeMethod != http.MethodPost || exchangeBody != "{}" {
		t.Fatalf("exchange must be POST with an empty JSON object body, got %s %q", exchangeMethod, exchangeBody)
	}
}

func TestExchangeRouterKeyAdoptsAllowedRouterBase(t *testing.T) {
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"sk":"rk-1","routerBaseUrl":"https://aiwork-api.dtagi.cn/","status":"ACTIVE"}}`)}
	}
	svc := newRefreshService(t)
	defer svc.Close()
	cred := testCredential()
	cred.ExchangeURL = "https://aiwork.dtagi.cn/api/v1/router/apikey/exchange"
	cred.RouterBaseURL = "https://aiwork-api.dtagi.cn/legacy/v1"
	key, base, err := svc.exchangeRouterKey(context.Background(), cred, "", host.call)
	if err != nil || key != "rk-1" {
		t.Fatalf("exchange failed: key=%q err=%v", key, err)
	}
	if base != "https://aiwork-api.dtagi.cn/v1" {
		t.Fatalf("routerBaseUrl must be normalised to the /v1 OpenAI base, got %q", base)
	}

	host.http = func(req hostRequest) httpResponse {
		return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"sk":"rk-2","routerBaseUrl":"https://evil.example"}}`)}
	}
	_, base, err = svc.exchangeRouterKey(context.Background(), cred, "", host.call)
	if err != nil {
		t.Fatalf("exchange failed: %v", err)
	}
	if base != "" {
		t.Fatalf("an off-allowlist routerBaseUrl must be ignored, got %q", base)
	}
}

func TestExchangeRouterKeyErrorMapping(t *testing.T) {
	svc := newRefreshService(t)
	defer svc.Close()
	cred := testCredential()
	cred.ExchangeURL = "https://aiwork.dtagi.cn/api/v1/router/apikey/exchange"

	cases := []struct {
		name       string
		status     int
		body       string
		wantCode   string
		wantHTTP   int
		wantUpstrm string
	}{
		{
			name:       "unauthorized envelope",
			status:     http.StatusUnauthorized,
			body:       `{"success":false,"data":null,"code":401,"errorCode":"token_invalid","errorMessage":"Invalid or expired token","traceId":"x"}`,
			wantCode:   "reauth_required",
			wantHTTP:   http.StatusUnauthorized,
			wantUpstrm: "token_invalid",
		},
		{
			name:       "missing bearer",
			status:     http.StatusUnauthorized,
			body:       `{"success":false,"data":null,"code":401,"errorCode":"UNAUTHORIZED","errorMessage":"Authentication required","traceId":"x"}`,
			wantCode:   "reauth_required",
			wantHTTP:   http.StatusUnauthorized,
			wantUpstrm: "UNAUTHORIZED",
		},
		{
			name:       "server error",
			status:     http.StatusBadGateway,
			body:       `{"success":false,"errorCode":"UPSTREAM","errorMessage":"boom"}`,
			wantCode:   "key_exchange_failed",
			wantHTTP:   http.StatusBadGateway,
			wantUpstrm: "UPSTREAM",
		},
		{
			name:       "success without sk",
			status:     http.StatusOK,
			body:       `{"success":true,"data":{"routerBaseUrl":"https://aiwork-api.dtagi.cn"}}`,
			wantCode:   "key_exchange_failed",
			wantHTTP:   http.StatusBadGateway,
			wantUpstrm: "missing_sk",
		},
		{
			name:       "success false with 200",
			status:     http.StatusOK,
			body:       `{"success":false,"data":null,"errorCode":"ACCOUNT_DISABLED"}`,
			wantCode:   "key_exchange_failed",
			wantHTTP:   http.StatusBadGateway,
			wantUpstrm: "ACCOUNT_DISABLED",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := newFakeHost()
			host.http = func(req hostRequest) httpResponse {
				return httpResponse{StatusCode: tc.status, Body: []byte(tc.body)}
			}
			_, _, err := svc.exchangeRouterKey(context.Background(), cred, "", host.call)
			e := asError(err)
			if e == nil || e.Code != tc.wantCode || e.HTTPStatus != tc.wantHTTP || e.UpstreamCode != tc.wantUpstrm {
				t.Fatalf("got %+v, want code=%s http=%d upstream=%s", e, tc.wantCode, tc.wantHTTP, tc.wantUpstrm)
			}
			if strings.Contains(e.Message, "rk-") || strings.Contains(e.Message, "Bearer") {
				t.Fatalf("error message leaked credential material: %s", e.Message)
			}
		})
	}
}

func TestRefreshWithoutExchangeURLFailsClearly(t *testing.T) {
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-new","refreshToken":"rt-new","expiresIn":7200}}`)}
		}
		return httpResponse{StatusCode: 404}
	}
	svc := newRefreshService(t)
	defer svc.Close()
	cred := testCredential()
	cred.Auth.RouterAPIKey = ""
	cred.ExchangeURL = ""
	_, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	e := asError(err)
	if e == nil || e.Code != "key_exchange_unverified" {
		t.Fatalf("expected key_exchange_unverified, got %v", err)
	}
}

func TestRefreshUsesVerifiedEndpointAndPayload(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC))()
	host := newFakeHost()
	var gotURL, gotMethod, gotBody, gotCT string
	host.http = func(req hostRequest) httpResponse {
		gotURL, gotMethod, gotBody = req.URL, req.Method, string(req.Body)
		gotCT = firstHeader(req.Headers, "Content-Type")
		return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-new","refreshToken":"rt-new","expiresIn":7200},"code":null,"errorCode":null,"errorMessage":null,"traceId":"t"}`)}
	}
	svc := newRefreshService(t)
	defer svc.Close()
	cred := testCredential()
	next, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}
	if gotMethod != http.MethodPost || gotURL != "https://aiwork.dtagi.cn/api/v1/token/refresh" {
		t.Fatalf("refresh must POST /api/v1/token/refresh, got %s %s", gotMethod, gotURL)
	}
	if !strings.Contains(gotCT, "application/json") {
		t.Fatalf("refresh must send JSON, got Content-Type %q", gotCT)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(gotBody), &payload); err != nil {
		t.Fatalf("refresh body is not JSON: %v (%s)", err, gotBody)
	}
	// The endpoint reads the camelCase field; snake_case is reported as REFRESH_TOKEN_REQUIRED.
	if payload["refreshToken"] != "rt-old" {
		t.Fatalf("refresh body must carry refreshToken=rt-old, got %s", gotBody)
	}
	if _, hasSnake := payload["refresh_token"]; hasSnake {
		t.Fatalf("refresh body must not use the legacy snake_case field: %s", gotBody)
	}
	if len(payload) != 1 {
		t.Fatalf("refresh body must only carry refreshToken, got %s", gotBody)
	}
	if next.Auth.AccessToken != "at-new" || next.Auth.RefreshToken != "rt-new" {
		t.Fatalf("unexpected rotated tokens: %+v", next.Auth)
	}
	if next.Auth.ExpiresAt != "2026-12-30T06:00:00Z" {
		t.Fatalf("expires_at must be now+expiresIn, got %s", next.Auth.ExpiresAt)
	}
}

func TestRefreshKeepsOldRefreshTokenWhenServerDoesNotRotate(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 4, 0, 0, 0, time.UTC))()
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-new","refreshToken":"","expiresIn":7200}}`)}
	}
	svc := newRefreshService(t)
	defer svc.Close()
	cred := testCredential()
	next, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
	if err != nil {
		t.Fatalf("refresh failed: %v", err)
	}
	if next.Auth.AccessToken != "at-new" {
		t.Fatalf("access token not refreshed: %+v", next.Auth)
	}
	if next.Auth.RefreshToken != "rt-old" {
		t.Fatalf("empty refreshToken in the response must keep the stored one, got %q", next.Auth.RefreshToken)
	}
}

func TestRefreshEnvelopeErrorMapping(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		body        string
		wantCode    string
		wantHTTP    int
		wantUpstrm  string
		wantNoCache bool
	}{
		{
			name:        "invalid refresh token",
			status:      401,
			body:        `{"success":false,"data":null,"code":401,"errorCode":"REFRESH_TOKEN_INVALID","errorMessage":"Invalid refresh token"}`,
			wantCode:    "reauth_required",
			wantHTTP:    401,
			wantUpstrm:  "REFRESH_TOKEN_INVALID",
			wantNoCache: true,
		},
		{
			name:        "expired refresh token with http 200",
			status:      200,
			body:        `{"success":false,"data":null,"code":401,"errorCode":"REFRESH_TOKEN_EXPIRED","errorMessage":"Refresh token expired"}`,
			wantCode:    "reauth_required",
			wantHTTP:    401,
			wantUpstrm:  "REFRESH_TOKEN_EXPIRED",
			wantNoCache: true,
		},
		{
			name:        "auth code on http 200",
			status:      200,
			body:        `{"success":false,"data":null,"code":400,"errorCode":"REFRESH_TOKEN_INVALID","errorMessage":"Invalid refresh token"}`,
			wantCode:    "reauth_required",
			wantHTTP:    401,
			wantUpstrm:  "REFRESH_TOKEN_INVALID",
			wantNoCache: true,
		},
		{
			name:        "missing refresh token field",
			status:      200,
			body:        `{"success":false,"data":null,"code":400,"errorCode":"REFRESH_TOKEN_REQUIRED","errorMessage":"Refresh token is required"}`,
			wantCode:    "refresh_transient",
			wantHTTP:    502,
			wantUpstrm:  "REFRESH_TOKEN_REQUIRED",
			wantNoCache: true,
		},
		{
			name:        "server error",
			status:      500,
			body:        `{"success":false,"data":null,"code":500,"errorCode":"INTERNAL_ERROR","errorMessage":"boom"}`,
			wantCode:    "refresh_transient",
			wantHTTP:    502,
			wantUpstrm:  "INTERNAL_ERROR",
			wantNoCache: true,
		},
		{
			name:        "success without access token",
			status:      200,
			body:        `{"success":true,"data":{"accessToken":"","refreshToken":"rt-new","expiresIn":7200}}`,
			wantCode:    "invalid_upstream",
			wantHTTP:    502,
			wantUpstrm:  "empty_access_token",
			wantNoCache: true,
		},
		{
			name:        "success without data",
			status:      200,
			body:        `{"success":true,"data":null}`,
			wantCode:    "invalid_upstream",
			wantHTTP:    502,
			wantUpstrm:  "empty_access_token",
			wantNoCache: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := newFakeHost()
			host.http = func(req hostRequest) httpResponse {
				return httpResponse{StatusCode: tc.status, Body: []byte(tc.body)}
			}
			svc := newRefreshService(t)
			defer svc.Close()
			cred := testCredential()
			_, err := svc.refreshCredential(context.Background(), cred, "", host.call, false)
			e := asError(err)
			if e == nil || e.Code != tc.wantCode || e.HTTPStatus != tc.wantHTTP || e.UpstreamCode != tc.wantUpstrm {
				t.Fatalf("got %+v, want code=%s http=%d upstream=%s", e, tc.wantCode, tc.wantHTTP, tc.wantUpstrm)
			}
			if strings.Contains(e.Message, "rt-old") {
				t.Fatalf("error message leaked the refresh token: %s", e.Message)
			}
			if tc.wantNoCache {
				if acct := svc.refreshAccountFor(cred.ID()); len(acct.results) != 0 {
					t.Fatal("failed refresh must not cache a rotation")
				}
			}
		})
	}
}
