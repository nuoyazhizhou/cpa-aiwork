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

func loginTestCT() map[string][]string {
	return map[string][]string{"Content-Type": {"application/json"}}
}

const (
	loginAuthorizeBody = `{"success":true,"data":{"deviceCode":"dc-test","userCode":"ABCD-1234","verificationUri":"https://aiwork.dtagi.cn/account/auth/device?type=AiWorkGUI","verificationUriComplete":"https://aiwork.dtagi.cn/account/auth/device?user_code=ABCD-1234&type=AiWorkGUI","expiresIn":180,"interval":5}}`
	loginPendingBody   = `{"success":true,"data":{"accessToken":null,"refreshToken":null,"expiresIn":0}}`
	loginGrantedBody   = `{"success":true,"data":{"accessToken":"at-login","refreshToken":"rt-login","expiresIn":7200}}`
	loginUserMeBody    = `{"success":true,"data":{"accountId":"uid-new","accountType":"INDIVIDUAL","phone":"130******89","nickname":"AiWork6089","status":"ACTIVE"}}`
	loginExchangeBody  = `{"success":true,"data":{"sk":"rk-login","routerBaseUrl":"https://aiwork-api.dtagi.cn","status":"ACTIVE"},"code":null,"errorCode":null,"errorMessage":null}`
)

// loginHost builds a fake host serving a complete device-flow login.
func loginHost(t *testing.T, requests *[]hostRequest, tokenCalls *atomic.Int32) *fakeHost {
	t.Helper()
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if requests != nil {
			*requests = append(*requests, req)
		}
		switch {
		case strings.HasSuffix(req.URL, "/api/v1/auth/device/authorize"):
			return httpResponse{StatusCode: 200, Headers: loginTestCT(), Body: []byte(loginAuthorizeBody)}
		case strings.HasSuffix(req.URL, "/api/v1/auth/device/token"):
			n := tokenCalls.Add(1)
			if n == 1 {
				return httpResponse{StatusCode: 200, Headers: loginTestCT(), Body: []byte(loginPendingBody)}
			}
			return httpResponse{StatusCode: 200, Headers: loginTestCT(), Body: []byte(loginGrantedBody)}
		case strings.HasSuffix(req.URL, "/api/v1/auth/device/cancel"):
			return httpResponse{StatusCode: 200, Headers: loginTestCT(), Body: []byte(`{"success":true,"data":null}`)}
		case strings.HasSuffix(req.URL, "/api/v1/user/me"):
			return httpResponse{StatusCode: 200, Headers: loginTestCT(), Body: []byte(loginUserMeBody)}
		case strings.HasSuffix(req.URL, "/api/v1/router/apikey/exchange"):
			return httpResponse{StatusCode: 200, Headers: loginTestCT(), Body: []byte(loginExchangeBody)}
		case strings.HasSuffix(req.URL, "/v1/models"):
			return httpResponse{StatusCode: 200, Headers: loginTestCT(), Body: []byte(`{"data":[{"id":"glm-5.3"},{"id":"kimi-k3"}]}`)}
		case strings.HasSuffix(req.URL, "/api/v1/user/usage-summary"):
			return httpResponse{StatusCode: 200, Headers: loginTestCT(), Body: []byte(`{"success":true,"data":{"totalCredits":100,"usedCredits":20,"remainingCredits":80}}`)}
		default:
			return httpResponse{StatusCode: 404}
		}
	}
	return host
}

func TestLoginStartAndPollCompletes(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC))()
	var requests []hostRequest
	var tokenCalls atomic.Int32
	host := loginHost(t, &requests, &tokenCalls)
	svc := New()
	defer svc.Close()

	start, err := svc.startLogin(context.Background(), SiteCN, "cb-1", host.call)
	if err != nil {
		t.Fatalf("startLogin failed: %v", err)
	}
	if start.FlowID == "" || start.UserCode != "ABCD-1234" || start.IntervalSeconds != 5 {
		t.Fatalf("unexpected start view: %+v", start)
	}
	if !strings.Contains(start.VerificationURIComplete, "user_code=ABCD-1234") || start.Status != LoginStatusPending {
		t.Fatalf("unexpected verification url/status: %+v", start)
	}
	if start.ExpiresAt != "2026-12-30T16:03:00Z" {
		t.Fatalf("unexpected expiry: %s", start.ExpiresAt)
	}
	// The authorize request must carry the desktop client id and never a secret.
	if len(requests) != 1 || requests[0].Method != http.MethodPost ||
		requests[0].URL != "https://aiwork.dtagi.cn/api/v1/auth/device/authorize" ||
		string(requests[0].Body) != `{"clientId":"AiWorkGUI"}` || requests[0].HostCallbackID != "cb-1" {
		t.Fatalf("unexpected authorize request: %+v", requests)
	}

	// Poll #1: user has not authorized yet -> pending, nothing stored.
	pending, err := svc.pollLogin(context.Background(), start.FlowID, "cb-1", host.call)
	if err != nil {
		t.Fatalf("first poll failed: %v", err)
	}
	if pending.Status != LoginStatusPending || pending.Account != nil || pending.IntervalSeconds != 5 {
		t.Fatalf("expected pending, got %+v", pending)
	}
	if len(host.saved) != 0 {
		t.Fatalf("pending login must not store credentials: %v", host.saved)
	}
	if requests[1].URL != "https://aiwork.dtagi.cn/api/v1/auth/device/token" || string(requests[1].Body) != `{"deviceCode":"dc-test"}` {
		t.Fatalf("unexpected token poll request: %+v", requests[1])
	}

	// Poll #2: authorized -> identity, router key exchange, credential saved.
	done, err := svc.pollLogin(context.Background(), start.FlowID, "cb-1", host.call)
	if err != nil {
		t.Fatalf("second poll failed: %v", err)
	}
	if done.Status != LoginStatusCompleted || done.Account == nil {
		t.Fatalf("expected completed, got %+v", done)
	}
	if done.Account.UID != "uid-new" || done.Account.Site != SiteCN || done.Account.DisplayName != "AiWork6089" ||
		done.Account.Phone != "130******89" ||
		!done.Account.HasRouterKey || done.Account.Updated || len(done.Warnings) != 0 {
		t.Fatalf("unexpected account view: %+v (warnings %v)", done.Account, done.Warnings)
	}
	if !done.Account.Verified || !done.Account.RouterKeyOK || !done.Account.Pooled || done.Account.ModelCount != 2 {
		t.Fatalf("login must verify tokens + router key and confirm pool admission: %+v", done.Account)
	}
	if done.Account.Quota == nil || done.Account.Quota.Remaining != 80 || done.Account.QuotaSummary == "" {
		t.Fatalf("login should warm the quota snapshot: %+v", done.Account)
	}
	if len(host.saved) != 1 {
		t.Fatalf("expected exactly one saved credential, got %v", host.saved)
	}
	rec, ok := host.auths["saved:"+host.saved[0]]
	if !ok {
		t.Fatalf("saved credential not found in host: %v", host.saved)
	}
	cred, handled, err := credentialFromJSON(rec.JSON)
	if err != nil || !handled {
		t.Fatalf("saved credential is invalid: %v", err)
	}
	if cred.Site != SiteCN || cred.UID != "uid-new" || cred.DisplayName != "AiWork6089" || cred.Phone != "130******89" {
		t.Fatalf("unexpected stored identity: %+v", cred)
	}
	if cred.Auth.AccessToken != "at-login" || cred.Auth.RefreshToken != "rt-login" ||
		cred.Auth.RouterAPIKey != "rk-login" || cred.Auth.ClientID != "AiWorkGUI" ||
		cred.Auth.ExpiresAt != "2026-12-30T18:00:00Z" || cred.Auth.ExpiresIn != 7200 {
		t.Fatalf("unexpected stored auth: %+v", cred.Auth)
	}
	if cred.BaseURL != "https://aiwork.dtagi.cn" || cred.RouterBaseURL != "https://aiwork-api.dtagi.cn/v1" ||
		cred.ExchangeURL != "https://aiwork.dtagi.cn/api/v1/router/apikey/exchange" {
		t.Fatalf("unexpected stored endpoints: %+v", cred)
	}
	if cred.DesktopBundle != nil {
		t.Fatalf("a browser login must not invent a desktop bundle: %+v", cred.DesktopBundle)
	}
	if cred.DesktopShared == nil || *cred.DesktopShared {
		t.Fatalf("a panel login must store a plugin-owned session (desktop_shared=false), got %+v", cred.DesktopShared)
	}
	if len(cred.ModelSnapshot) != 2 || cred.ModelSnapshot[0] != "glm-5.3" || cred.ModelSnapshot[1] != "kimi-k3" {
		t.Fatalf("router key verification must persist the model snapshot: %v", cred.ModelSnapshot)
	}
	if cred.ID() != done.Account.ID {
		t.Fatalf("account id mismatch: view=%s cred=%s", done.Account.ID, cred.ID())
	}
	// user/me must be authenticated with the freshly issued access token.
	var meReq, exchangeReq, modelsReq *hostRequest
	for i := range requests {
		switch {
		case strings.HasSuffix(requests[i].URL, "/api/v1/user/me"):
			meReq = &requests[i]
		case strings.HasSuffix(requests[i].URL, "/api/v1/router/apikey/exchange"):
			exchangeReq = &requests[i]
		case strings.HasSuffix(requests[i].URL, "/v1/models"):
			modelsReq = &requests[i]
		}
	}
	if meReq == nil || meReq.Method != http.MethodGet || firstHeader(meReq.Headers, "Authorization") != "Bearer at-login" {
		t.Fatalf("unexpected user/me request: %+v", meReq)
	}
	if exchangeReq == nil || exchangeReq.Method != http.MethodPost || firstHeader(exchangeReq.Headers, "Authorization") != "Bearer at-login" {
		t.Fatalf("unexpected exchange request: %+v", exchangeReq)
	}
	if modelsReq == nil || modelsReq.Method != http.MethodGet || firstHeader(modelsReq.Headers, "Authorization") != "Bearer rk-login" ||
		modelsReq.URL != "https://aiwork-api.dtagi.cn/v1/models" {
		t.Fatalf("router key must be verified against /v1/models: %+v", modelsReq)
	}

	// A finished flow cannot be polled again.
	if _, err := svc.pollLogin(context.Background(), start.FlowID, "cb-1", host.call); err == nil || asError(err).Code != "login_flow_not_found" {
		t.Fatalf("expected login_flow_not_found after completion, got %v", err)
	}
}

func TestLoginFlowExpiresAndCancelsUpstream(t *testing.T) {
	now := time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC)
	prev := timeNow
	timeNow = func() time.Time { return now }
	defer func() { timeNow = prev }()

	var requests []hostRequest
	var tokenCalls atomic.Int32
	host := loginHost(t, &requests, &tokenCalls)
	svc := New()
	defer svc.Close()

	start, err := svc.startLogin(context.Background(), SiteCN, "", host.call)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(181 * time.Second)
	res, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call)
	if err != nil {
		t.Fatalf("expired poll should report a status, not an error: %v", err)
	}
	if res.Status != LoginStatusExpired || res.Account != nil {
		t.Fatalf("expected expired, got %+v", res)
	}
	if tokenCalls.Load() != 0 {
		t.Fatal("an expired flow must not poll the token endpoint")
	}
	cancelled := false
	for _, r := range requests {
		if strings.HasSuffix(r.URL, "/api/v1/auth/device/cancel") && string(r.Body) == `{"deviceCode":"dc-test"}` {
			cancelled = true
		}
	}
	if !cancelled {
		t.Fatal("expired flow should best-effort cancel upstream")
	}
	if _, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call); err == nil || asError(err).Code != "login_flow_not_found" {
		t.Fatalf("expired flow must be removed, got %v", err)
	}
}

func TestLoginDeadDeviceCodeReportsExpired(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC))()
	host := loginHost(t, nil, &atomic.Int32{})
	cancelCalls := 0
	host.http = func(req hostRequest) httpResponse {
		switch {
		case strings.HasSuffix(req.URL, "/api/v1/auth/device/authorize"):
			return httpResponse{StatusCode: 200, Body: []byte(loginAuthorizeBody)}
		case strings.HasSuffix(req.URL, "/api/v1/auth/device/token"):
			return httpResponse{StatusCode: 400, Body: []byte(`{"success":false,"data":null,"code":400,"errorCode":"DEVICE_CODE_EXPIRED","errorMessage":"expired"}`)}
		case strings.HasSuffix(req.URL, "/api/v1/auth/device/cancel"):
			cancelCalls++
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":null}`)}
		}
		return httpResponse{StatusCode: 404}
	}
	svc := New()
	defer svc.Close()
	start, err := svc.startLogin(context.Background(), SiteCN, "", host.call)
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.pollLogin(context.Background(), start.FlowID, "", host.call)
	e := asError(err)
	if e == nil || e.Code != "login_expired" || e.HTTPStatus != 410 {
		t.Fatalf("expected 410 login_expired, got %v", err)
	}
	if cancelCalls == 0 {
		t.Fatal("dead device code should trigger a best-effort upstream cancel")
	}
	if len(svc.loginFlows) != 0 {
		t.Fatalf("dead flow must be removed, have %d", len(svc.loginFlows))
	}
}

func TestLoginTransientPollErrorKeepsFlow(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC))()
	host := loginHost(t, nil, &atomic.Int32{})
	tokenCalls := 0
	host.http = func(req hostRequest) httpResponse {
		switch {
		case strings.HasSuffix(req.URL, "/api/v1/auth/device/authorize"):
			return httpResponse{StatusCode: 200, Body: []byte(loginAuthorizeBody)}
		case strings.HasSuffix(req.URL, "/api/v1/auth/device/token"):
			tokenCalls++
			if tokenCalls == 1 {
				return httpResponse{StatusCode: 503, Body: []byte(`{"success":false,"errorCode":"UPSTREAM_BUSY"}`)}
			}
			return httpResponse{StatusCode: 200, Body: []byte(loginGrantedBody)}
		case strings.HasSuffix(req.URL, "/api/v1/user/me"):
			return httpResponse{StatusCode: 200, Body: []byte(loginUserMeBody)}
		case strings.HasSuffix(req.URL, "/api/v1/router/apikey/exchange"):
			return httpResponse{StatusCode: 200, Body: []byte(loginExchangeBody)}
		}
		return httpResponse{StatusCode: 404}
	}
	svc := New()
	defer svc.Close()
	start, err := svc.startLogin(context.Background(), SiteCN, "", host.call)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call); err == nil || asError(err).Code != "login_transient" {
		t.Fatalf("expected login_transient, got %v", err)
	}
	if len(svc.loginFlows) != 1 {
		t.Fatal("a transient poll failure must keep the flow alive")
	}
	res, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call)
	if err != nil || res.Status != LoginStatusCompleted {
		t.Fatalf("retry after transient failure should complete: %v %+v", err, res)
	}
}

func TestLoginSaveFailureKeepsGrantForRetry(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC))()
	var tokenCalls atomic.Int32
	host := loginHost(t, nil, &tokenCalls)
	host.saveErr = true
	svc := New()
	defer svc.Close()
	start, err := svc.startLogin(context.Background(), SiteCN, "", host.call)
	if err != nil {
		t.Fatal(err)
	}
	// Poll #1 pending, poll #2 grants tokens but host save fails.
	if _, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call); err == nil {
		t.Fatal("expected host save failure")
	}
	// Retry must reuse the granted token instead of polling the device code again.
	host.saveErr = false
	before := tokenCalls.Load()
	res, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call)
	if err != nil || res.Status != LoginStatusCompleted {
		t.Fatalf("retry after save failure should complete: %v %+v", err, res)
	}
	if tokenCalls.Load() != before {
		t.Fatalf("retry must reuse the granted token; token calls went %d -> %d", before, tokenCalls.Load())
	}
}

func TestLoginStartRejectsInvalidSiteAndUntrustedURL(t *testing.T) {
	svc := New()
	defer svc.Close()
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"deviceCode":"dc-evil","userCode":"EVIL-0001","verificationUri":"https://evil.example/device","verificationUriComplete":"https://evil.example/device?user_code=EVIL-0001","expiresIn":180,"interval":5}}`)}
	}
	if _, err := svc.startLogin(context.Background(), "nope", "", host.call); err == nil || asError(err).Code != "invalid_site" {
		t.Fatalf("expected invalid_site, got %v", err)
	}
	if host.httpCalls != 0 {
		t.Fatal("invalid site must not issue any outbound request")
	}
	if _, err := svc.startLogin(context.Background(), SiteCN, "", host.call); err == nil || asError(err).Code != "untrusted_login_url" {
		t.Fatalf("expected untrusted_login_url, got %v", err)
	}
	if len(svc.loginFlows) != 0 {
		t.Fatal("rejected authorize response must not create a flow")
	}

	host.http = func(req hostRequest) httpResponse {
		return httpResponse{StatusCode: 400, Body: []byte(`{"success":false,"data":null,"errorCode":"RATE_LIMITED","errorMessage":"slow down"}`)}
	}
	_, err := svc.startLogin(context.Background(), SiteCN, "", host.call)
	e := asError(err)
	if e == nil || e.Code != "login_start_failed" || e.HTTPStatus != 502 || e.UpstreamCode != "RATE_LIMITED" {
		t.Fatalf("expected login_start_failed/RATE_LIMITED, got %v", err)
	}
}

func TestLoginCancelRemovesFlow(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC))()
	var requests []hostRequest
	host := loginHost(t, &requests, &atomic.Int32{})
	base := host.http
	// The Overseas deployment returns site-relative verification links; they
	// must be resolved against the site's web origin before being shown.
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/auth/device/authorize") {
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"deviceCode":"dc-overseas","userCode":"OVER-0001","verificationUri":"/auth/device?type=AiWorkGUI","verificationUriComplete":"/auth/device?user_code=OVER-0001&type=AiWorkGUI","expiresIn":180,"interval":5}}`)}
		}
		return base(req)
	}
	svc := New()
	defer svc.Close()
	start, err := svc.startLogin(context.Background(), SiteOverseas, "", host.call)
	if err != nil {
		t.Fatal(err)
	}
	if start.VerificationURIComplete != "https://aiwork.dtagi.ai/account/auth/device?user_code=OVER-0001&type=AiWorkGUI" ||
		start.VerificationURI != "https://aiwork.dtagi.ai/account/auth/device?type=AiWorkGUI" {
		t.Fatalf("relative verification links were not resolved: %+v", start)
	}
	out, err := svc.cancelLogin(context.Background(), start.FlowID, "", host.call)
	if err != nil {
		t.Fatalf("cancelLogin failed: %v", err)
	}
	if out["status"] != "cancelled" {
		t.Fatalf("unexpected cancel result: %+v", out)
	}
	cancelled := false
	for _, r := range requests {
		if strings.HasSuffix(r.URL, "/api/v1/auth/device/cancel") {
			cancelled = true
			if !strings.HasPrefix(r.URL, "https://aiwork.dtagi.ai/") {
				t.Fatalf("overseas flow must cancel on the overseas host: %s", r.URL)
			}
		}
	}
	if !cancelled {
		t.Fatal("cancel must reach the upstream cancel endpoint")
	}
	if _, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call); err == nil || asError(err).Code != "login_flow_not_found" {
		t.Fatalf("cancelled flow must be gone, got %v", err)
	}
	if _, err := svc.cancelLogin(context.Background(), start.FlowID, "", host.call); err == nil || asError(err).Code != "login_flow_not_found" {
		t.Fatalf("second cancel must return login_flow_not_found, got %v", err)
	}
}

func TestLoginMergesIntoExistingAccountWithoutLosingDesktopBundle(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC))()
	host := loginHost(t, nil, &atomic.Int32{})
	existing := testCredential()
	existing.UID = "uid-new"
	existing.DisplayName = "Old Name"
	existing.Auth.AccessToken = "at-old"
	existing.Auth.RefreshToken = "rt-old"
	existing.Auth.RouterAPIKey = "rk-old"
	existing.DesktopBundle = &DesktopBundle{
		ActiveLogin:         map[string]any{"owner_distribution": "external"},
		Identity:            map[string]any{"user_id": "uid-new"},
		IdentityProofSecret: "proof-secret",
		AuthJSON:            json.RawMessage(`{"entries":[{"user_id":"uid-new"}]}`),
	}
	host.addAuth("a-1", "old.json", existing)
	svc := New()
	defer svc.Close()

	start, err := svc.startLogin(context.Background(), SiteCN, "", host.call)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call); err != nil {
		t.Fatal(err)
	}
	res, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call)
	if err != nil || res.Status != LoginStatusCompleted || res.Account == nil {
		t.Fatalf("expected completion, got %v %+v", err, res)
	}
	if !res.Account.Updated || res.Account.ID != existing.ID() {
		t.Fatalf("expected updated existing account, got %+v", res.Account)
	}
	if res.Account.DisplayName != "AiWork6089" {
		t.Fatalf("display name should refresh from user/me, got %q", res.Account.DisplayName)
	}
	if res.Account.Phone != "130******89" {
		t.Fatalf("phone should refresh from user/me, got %q", res.Account.Phone)
	}
	saved := host.auths["saved:"+host.saved[0]]
	cred, _, err := credentialFromJSON(saved.JSON)
	if err != nil {
		t.Fatal(err)
	}
	if cred.Phone != "130******89" {
		t.Fatalf("stored phone missing: %+v", cred)
	}
	if cred.Auth.AccessToken != "at-login" || cred.Auth.RefreshToken != "rt-login" || cred.Auth.RouterAPIKey != "rk-login" {
		t.Fatalf("tokens were not refreshed: %+v", cred.Auth)
	}
	if cred.Note != existing.Note || cred.Priority != existing.Priority || cred.ProxyURL != existing.ProxyURL {
		t.Fatalf("host metadata was lost: %+v", cred)
	}
	if cred.DesktopBundle == nil || cred.DesktopBundle.IdentityProofSecret != "proof-secret" ||
		len(cred.DesktopBundle.ActiveLogin) == 0 || len(cred.DesktopBundle.AuthJSON) == 0 {
		t.Fatalf("desktop bundle must survive a re-login: %+v", cred.DesktopBundle)
	}
}

func TestLoginExchangeFailureStillSavesWithWarning(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC))()
	host := loginHost(t, nil, &atomic.Int32{})
	base := host.http
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/router/apikey/exchange") {
			return httpResponse{StatusCode: 502, Body: []byte(`{"success":false,"errorCode":"EXCHANGE_DOWN"}`)}
		}
		return base(req)
	}
	svc := New()
	defer svc.Close()
	start, err := svc.startLogin(context.Background(), SiteCN, "", host.call)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call); err != nil {
		t.Fatal(err)
	}
	res, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call)
	if err != nil || res.Status != LoginStatusCompleted {
		t.Fatalf("login must still complete when key exchange fails: %v %+v", err, res)
	}
	if res.Account.HasRouterKey || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "router key exchange") {
		t.Fatalf("expected router-key warning, got %+v / %v", res.Account, res.Warnings)
	}
	cred, _, err := credentialFromJSON(host.auths["saved:"+host.saved[0]].JSON)
	if err != nil {
		t.Fatal(err)
	}
	if cred.Auth.RouterAPIKey != "" || cred.Auth.AccessToken != "at-login" {
		t.Fatalf("credential should be saved without a router key: %+v", cred.Auth)
	}
}

func TestLoginFlowLimit(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC))()
	host := loginHost(t, nil, &atomic.Int32{})
	svc := New()
	defer svc.Close()
	for i := 0; i < loginMaxFlows; i++ {
		if _, err := svc.startLogin(context.Background(), SiteCN, "", host.call); err != nil {
			t.Fatalf("flow %d failed: %v", i, err)
		}
	}
	_, err := svc.startLogin(context.Background(), SiteCN, "", host.call)
	if e := asError(err); e == nil || e.Code != "too_many_login_flows" || e.HTTPStatus != 429 {
		t.Fatalf("expected 429 too_many_login_flows, got %v", err)
	}
}

func TestLoginConcurrentPollStoresOnce(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC))()
	host := loginHost(t, nil, &atomic.Int32{})
	// Token endpoint grants immediately; no pending phase.
	var tokenCalls atomic.Int32
	base := host.http
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/auth/device/token") {
			tokenCalls.Add(1)
			return httpResponse{StatusCode: 200, Body: []byte(loginGrantedBody)}
		}
		return base(req)
	}
	svc := New()
	defer svc.Close()
	start, err := svc.startLogin(context.Background(), SiteCN, "", host.call)
	if err != nil {
		t.Fatal(err)
	}
	const workers = 5
	var wg sync.WaitGroup
	results := make([]loginPollResult, workers)
	errs := make([]error, workers)
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = svc.pollLogin(context.Background(), start.FlowID, "", host.call)
		}(i)
	}
	wg.Wait()
	completed, gone := 0, 0
	for i := 0; i < workers; i++ {
		if errs[i] == nil && results[i].Status == LoginStatusCompleted {
			completed++
			continue
		}
		if errs[i] != nil && asError(errs[i]).Code == "login_flow_not_found" {
			gone++
			continue
		}
		t.Fatalf("worker %d returned unexpected result: %+v / %v", i, results[i], errs[i])
	}
	if completed != 1 || gone != workers-1 {
		t.Fatalf("expected 1 completion and %d gone, got %d/%d", workers-1, completed, gone)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("token endpoint must be polled once on a completed grant, got %d", tokenCalls.Load())
	}
	if len(host.saved) != 1 {
		t.Fatalf("credential must be stored once, got %v", host.saved)
	}
}

func TestLoginManagementRoutes(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC))()
	var requests []hostRequest
	host := loginHost(t, &requests, &atomic.Int32{})
	svc := New()
	defer svc.Close()
	base := ManagementBasePath

	res, err := svc.HandleManagement(context.Background(), "cb", host.call, http.MethodPost, base+"/login/start", nil, []byte(`{"site":"aiwork-cn"}`), "test")
	if err != nil {
		t.Fatalf("login/start route failed: %v", err)
	}
	if res.StatusCode != http.StatusOK || len(res.Headers["Cache-Control"]) == 0 || res.Headers["Cache-Control"][0] != "no-store" {
		t.Fatalf("unexpected start response: %+v", res)
	}
	var start loginStartView
	if err := json.Unmarshal(res.Body, &start); err != nil || start.FlowID == "" || start.UserCode != "ABCD-1234" {
		t.Fatalf("unexpected start body: %s (%v)", res.Body, err)
	}
	// Malformed poll body must be a 400 JSON error, never a panic or 500.
	if res, err := svc.HandleManagement(context.Background(), "cb", host.call, http.MethodPost, base+"/login/poll", nil, []byte(`{bad`), "test"); err != nil || res.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed poll body, got %+v %v", res, err)
	}
	// Unknown flow is a 404 JSON error.
	if res, err := svc.HandleManagement(context.Background(), "cb", host.call, http.MethodPost, base+"/login/poll", nil, []byte(`{"flow_id":"missing"}`), "test"); err != nil || res.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown flow, got %+v %v", res, err)
	}
	res, err = svc.HandleManagement(context.Background(), "cb", host.call, http.MethodPost, base+"/login/cancel", nil, []byte(`{"flow_id":"`+start.FlowID+`"}`), "test")
	if err != nil || res.StatusCode != http.StatusOK || !strings.Contains(string(res.Body), `"cancelled"`) {
		t.Fatalf("unexpected cancel response: %+v %v", res, err)
	}
}

func TestLoginRouterKeyVerificationFailureWarnsButStillSaves(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC))()
	host := loginHost(t, nil, &atomic.Int32{})
	base := host.http
	var modelsCalls atomic.Int32
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/v1/models") {
			modelsCalls.Add(1)
			return httpResponse{StatusCode: 502, Body: []byte(`{"error":"down"}`)}
		}
		return base(req)
	}
	svc := New()
	defer svc.Close()
	start, err := svc.startLogin(context.Background(), SiteCN, "", host.call)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call); err != nil {
		t.Fatal(err)
	}
	res, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call)
	if err != nil || res.Status != LoginStatusCompleted {
		t.Fatalf("verification failure must not discard a valid login: %v %+v", err, res)
	}
	// One retry after a fresh key exchange, then a warning; the account is pooled.
	if modelsCalls.Load() != 2 {
		t.Fatalf("expected one re-exchange retry of /models, got %d calls", modelsCalls.Load())
	}
	if res.Account.RouterKeyOK || !res.Account.Verified || !res.Account.Pooled {
		t.Fatalf("unexpected verification flags: %+v", res.Account)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "router key verification failed") {
		t.Fatalf("expected router key verification warning, got %v", res.Warnings)
	}
	cred, _, err := credentialFromJSON(host.auths["saved:"+host.saved[0]].JSON)
	if err != nil {
		t.Fatal(err)
	}
	if cred.Auth.RouterAPIKey != "rk-login" || len(cred.ModelSnapshot) != 0 {
		t.Fatalf("unexpected stored credential after verification failure: %+v snapshot=%v", cred.Auth, cred.ModelSnapshot)
	}
}

func TestLoginPoolAdmissionFailureRetriesWithoutReauthorizing(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC))()
	var tokenCalls atomic.Int32
	host := loginHost(t, nil, &tokenCalls)
	// Simulate a host that accepts host.auth.save but does not expose the file
	// in host.auth.list yet: the first completion must fail honestly.
	var hidePool atomic.Bool
	hidePool.Store(true)
	host.callOverride = func(method string, raw []byte) ([]byte, bool) {
		if method == "host.auth.list" && hidePool.Load() {
			reply, _ := okReply(map[string]any{"files": []any{}})
			return reply, true
		}
		return nil, false
	}
	svc := New()
	defer svc.Close()
	start, err := svc.startLogin(context.Background(), SiteCN, "", host.call)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call); err != nil {
		t.Fatal(err)
	}
	_, err = svc.pollLogin(context.Background(), start.FlowID, "", host.call)
	if e := asError(err); e == nil || e.Code != "pool_admission_failed" || e.HTTPStatus != 502 {
		t.Fatalf("expected pool_admission_failed, got %v", err)
	}
	// Retry must reuse the granted grant and now confirm pool admission.
	hidePool.Store(false)
	before := tokenCalls.Load()
	res, err := svc.pollLogin(context.Background(), start.FlowID, "", host.call)
	if err != nil || res.Status != LoginStatusCompleted || res.Account == nil || !res.Account.Pooled {
		t.Fatalf("retry after pool failure should complete: %v %+v", err, res)
	}
	if tokenCalls.Load() != before {
		t.Fatalf("retry must not re-poll the device token endpoint: %d -> %d", before, tokenCalls.Load())
	}
}

func TestResolveLoginURLCanonicalizesDevicePage(t *testing.T) {
	cnSite, _ := SelectSite(SiteCN)
	overseasSite, _ := SelectSite(SiteOverseas)
	cases := []struct {
		name string
		raw  string
		site Site
		want string
	}{
		{
			name: "overseas relative path gains account prefix",
			raw:  "/auth/device?user_code=34BB-77B5&type=AiWorkGUI",
			site: overseasSite,
			want: "https://aiwork.dtagi.ai/account/auth/device?user_code=34BB-77B5&type=AiWorkGUI",
		},
		{
			name: "overseas relative short path gains account prefix",
			raw:  "/auth/device?type=AiWorkGUI",
			site: overseasSite,
			want: "https://aiwork.dtagi.ai/account/auth/device?type=AiWorkGUI",
		},
		{
			name: "overseas absolute path without account is repaired",
			raw:  "https://aiwork.dtagi.ai/auth/device?user_code=34BB-77B5&type=AiWorkGUI",
			site: overseasSite,
			want: "https://aiwork.dtagi.ai/account/auth/device?user_code=34BB-77B5&type=AiWorkGUI",
		},
		{
			name: "cn absolute link is untouched",
			raw:  "https://aiwork.dtagi.cn/account/auth/device?user_code=ABCD-1234&type=AiWorkGUI",
			site: cnSite,
			want: "https://aiwork.dtagi.cn/account/auth/device?user_code=ABCD-1234&type=AiWorkGUI",
		},
		{
			name: "overseas already-correct path is untouched",
			raw:  "/account/auth/device?user_code=ABCD-1234&type=AiWorkGUI",
			site: overseasSite,
			want: "https://aiwork.dtagi.ai/account/auth/device?user_code=ABCD-1234&type=AiWorkGUI",
		},
	}
	for _, tc := range cases {
		if got := resolveLoginURL(tc.raw, tc.site); got != tc.want {
			t.Fatalf("%s: resolveLoginURL(%q) = %q, want %q", tc.name, tc.raw, got, tc.want)
		}
	}
}
