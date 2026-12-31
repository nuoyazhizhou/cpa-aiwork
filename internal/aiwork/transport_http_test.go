package aiwork

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func httpJSONResp(status int, body string) httpResponse {
	return httpResponse{
		StatusCode: status,
		Headers:    map[string][]string{"Content-Type": {"application/json"}},
		Body:       []byte(body),
	}
}

const availableSignedSAMPLE = `{
  "success": true,
  "data": {
    "activities": [
      {
        "bizId": "ACT-INVITE_FRIEND-2609161730499729-CN",
        "bizType": "INVITE_FRIEND",
        "activityName": "邀请注册",
        "status": "FULL",
        "displayConfig": {"tui": {"hasSigned": true}}
      },
      {
        "bizId": "ACT-SIGNIN-2610122120439955-CN",
        "bizType": "SIGNIN_CREDITS",
        "activityName": "签到领 Credits",
        "status": "FULL",
        "displayConfig": {"tui": {"hasSigned": true, "title": "每日签到领 100 Credits"}, "gui": {"hasSigned": true}}
      }
    ]
  },
  "traceId": "t-1"
}`

const availableUnsignedSAMPLE = `{
  "success": true,
  "data": {
    "activities": [
      {
        "bizId": "ACT-SIGNIN-2610122120439955-CN",
        "bizType": "SIGNIN_CREDITS",
        "activityName": "签到领 Credits",
        "status": "FULL",
        "displayConfig": {"tui": {"hasSigned": false}, "gui": {"hasSigned": false}}
      }
    ]
  }
}`

const usageSummarySAMPLE = `{
  "success": true,
  "data": {
    "planName": "体验版",
    "remainingCredits": 3.92,
    "totalCredits": 500.00,
    "usedCredits": 496.08,
    "usedPercent": 99.22,
    "todayCredits": 495.58,
    "todayRequests": 456,
    "benefit": {
      "totalCredits": 500.00,
      "usedCredits": 496.08,
      "remainingCredits": 3.92,
      "items": [
        {"seatType": "sign_in", "totalCredits": 100.00, "usedCredits": 96.08, "remainingCredits": 3.92}
      ]
    }
  }
}`

func TestHTTPTransportStatusParsesSignedActivity(t *testing.T) {
	host := newFakeHost()
	var seen hostRequest
	host.http = func(req hostRequest) httpResponse {
		seen = req
		return httpJSONResp(200, availableSignedSAMPLE)
	}
	ctx := withHostCall(context.Background(), host.call)
	status, err := httpCheckinTransport{}.Status(ctx, testCredential())
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	if !status.CheckedIn {
		t.Fatal("expected CheckedIn=true from SIGNIN_CREDITS displayConfig.tui.hasSigned")
	}
	mustContain(t, status.Message, "签到")
	if seen.Method != http.MethodGet {
		t.Fatalf("expected GET, got %s", seen.Method)
	}
	if seen.URL != "https://aiwork.dtagi.cn/api/v1/activity/available" {
		t.Fatalf("unexpected URL: %s", seen.URL)
	}
	if got := firstHeader(seen.Headers, "Authorization"); got != "Bearer at-old" {
		t.Fatalf("unexpected Authorization header: %q", got)
	}
	if got := firstHeader(seen.Headers, "Accept-Language"); got != "zh-CN" {
		t.Fatalf("unexpected Accept-Language: %q", got)
	}

	host.http = func(req hostRequest) httpResponse { return httpJSONResp(200, availableUnsignedSAMPLE) }
	status, err = httpCheckinTransport{}.Status(ctx, testCredential())
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	if status.CheckedIn {
		t.Fatal("expected CheckedIn=false")
	}
}

func TestHTTPTransportStatusIgnoresEndedActivity(t *testing.T) {
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		return httpJSONResp(200, `{"success":true,"data":{"activities":[{"bizType":"SIGNIN_CREDITS","activityName":"old","status":"END","displayConfig":{"tui":{"hasSigned":true}}}]}}`)
	}
	status, err := httpCheckinTransport{}.Status(withHostCall(context.Background(), host.call), testCredential())
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	if status.CheckedIn {
		t.Fatal("an ended activity must not count as an active check-in")
	}
	mustContain(t, status.Message, "no active sign-in activity")
}

func TestHTTPTransportClaimOutcomes(t *testing.T) {
	cases := []struct {
		name        string
		body        string
		wantErr     string
		wantAward   float64
		wantAlready bool
		wantStatus  int
	}{
		{name: "success", body: `{"signSuccess":true,"signCode":"SUCCESS","signMessage":"签到成功，奖励已到账","awardedCredits":100}`, wantAward: 100},
		{name: "already", body: `{"signSuccess":false,"signCode":"ALREADY_SIGNED","signMessage":"今日已签到","awardedCredits":null}`, wantAlready: true},
		{name: "rate limited", body: `{"signSuccess":false,"signCode":"RATE_LIMITED","signMessage":"too many requests"}`, wantErr: "checkin_rate_limited", wantStatus: 429},
		{name: "definitive failure", body: `{"signSuccess":false,"signCode":"ACTIVITY_CLOSED","signMessage":"活动已结束"}`, wantErr: "checkin_failed", wantStatus: 422},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := newFakeHost()
			var seen hostRequest
			host.http = func(req hostRequest) httpResponse {
				seen = req
				return httpJSONResp(200, tc.body)
			}
			res, err := httpCheckinTransport{}.Claim(withHostCall(context.Background(), host.call), testCredential())
			if seen.Method != http.MethodPost || seen.URL != "https://aiwork.dtagi.cn/api/v1/activity/signin" {
				t.Fatalf("unexpected request: %s %s", seen.Method, seen.URL)
			}
			if strings.TrimSpace(string(seen.Body)) != "{}" {
				t.Fatalf("signin must send an empty JSON object, got %q", seen.Body)
			}
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error %s", tc.wantErr)
				}
				detail := asError(err)
				if detail == nil || detail.Code != tc.wantErr || detail.HTTPStatus != tc.wantStatus {
					t.Fatalf("unexpected error: %+v", detail)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if res.AlreadyCheckedIn != tc.wantAlready {
				t.Fatalf("already=%v want %v", res.AlreadyCheckedIn, tc.wantAlready)
			}
			if res.Awarded != tc.wantAward {
				t.Fatalf("awarded=%v want %v", res.Awarded, tc.wantAward)
			}
		})
	}
}

func TestHTTPTransportServerErrorIsUncertain(t *testing.T) {
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse { return httpJSONResp(502, `{"error":"bad gateway"}`) }
	_, err := httpCheckinTransport{}.Claim(withHostCall(context.Background(), host.call), testCredential())
	if err == nil {
		t.Fatal("expected error")
	}
	if !uncertainError(err) {
		t.Fatalf("a 5xx from signin must be treated as an uncertain submission: %+v", asError(err))
	}

	host.http = func(req hostRequest) httpResponse {
		return httpResponse{StatusCode: 429, Headers: map[string][]string{"Retry-After": {"30"}}, Body: []byte(`{}`)}
	}
	_, err = httpCheckinTransport{}.Claim(withHostCall(context.Background(), host.call), testCredential())
	detail := asError(err)
	if detail == nil || detail.Code != "rate_limited" || detail.HTTPStatus != 429 || detail.RetryAfter != "30" {
		t.Fatalf("unexpected 429 mapping: %+v", detail)
	}
}

func TestHTTPTransportUnauthorizedMapsToReauth(t *testing.T) {
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		return httpJSONResp(401, `{"success":false,"code":401,"errorCode":"UNAUTHORIZED","errorMessage":"Invalid or expired token: token_invalid"}`)
	}
	_, err := httpCheckinTransport{}.Status(withHostCall(context.Background(), host.call), testCredential())
	detail := asError(err)
	if detail == nil || detail.Code != "reauth_required" || detail.HTTPStatus != 401 {
		t.Fatalf("unexpected unauthorized mapping: %+v", detail)
	}

	host.http = func(req hostRequest) httpResponse {
		return httpJSONResp(200, `{"success":false,"errorCode":"TOKEN_INVALID","errorMessage":"expired"}`)
	}
	_, err = httpCheckinTransport{}.Status(withHostCall(context.Background(), host.call), testCredential())
	detail = asError(err)
	if detail == nil || detail.Code != "reauth_required" {
		t.Fatalf("envelope-level token error must map to reauth_required: %+v", detail)
	}
}

func TestHTTPTransportSnapshotParsesUsageSummary(t *testing.T) {
	host := newFakeHost()
	var seen hostRequest
	host.http = func(req hostRequest) httpResponse {
		seen = req
		return httpJSONResp(200, usageSummarySAMPLE)
	}
	restore := fixedNow(time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC))
	defer restore()
	snap, err := httpCheckinTransport{}.Snapshot(withHostCall(context.Background(), host.call), testCredential())
	if err != nil {
		t.Fatalf("snapshot failed: %v", err)
	}
	if seen.URL != "https://aiwork.dtagi.cn/api/v1/user/usage-summary" || seen.Method != http.MethodGet {
		t.Fatalf("unexpected request: %s %s", seen.Method, seen.URL)
	}
	if snap.Total != 500 || snap.Used != 496.08 || snap.Remaining != 3.92 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if snap.FetchedAt.IsZero() {
		t.Fatal("FetchedAt must be set")
	}

	host.http = func(req hostRequest) httpResponse {
		return httpJSONResp(200, `{"success":true,"data":{"planName":"x"}}`)
	}
	if _, err := (httpCheckinTransport{}).Snapshot(withHostCall(context.Background(), host.call), testCredential()); err == nil {
		t.Fatal("usage summary without credit fields must fail")
	}
}

func TestHTTPTransportRequiresHostCall(t *testing.T) {
	_, err := httpCheckinTransport{}.Status(context.Background(), testCredential())
	detail := asError(err)
	if detail == nil || detail.Code != "host_callback_unavailable" {
		t.Fatalf("unexpected error: %+v", detail)
	}
}

func TestHTTPTransportValidatesSiteAndToken(t *testing.T) {
	host := newFakeHost()
	cred := testCredential()
	cred.BaseURL = "https://evil.example.com"
	if _, err := (httpCheckinTransport{}).Status(withHostCall(context.Background(), host.call), cred); err == nil {
		t.Fatal("unknown site must be rejected before any request")
	}

	cred = testCredential()
	cred.Auth.AccessToken = ""
	_, err := httpCheckinTransport{}.Status(withHostCall(context.Background(), host.call), cred)
	detail := asError(err)
	if detail == nil || detail.Code != "reauth_required" {
		t.Fatalf("missing access token must map to reauth_required: %+v", detail)
	}
	if host.httpCalls != 0 {
		t.Fatalf("no HTTP request may be issued when validation fails, got %d", host.httpCalls)
	}
}

// TestSubmitCheckinUsesHTTPTransport end-to-end: the scheduler path resolves the
// default (http) transport, performs available -> signin -> usage-summary.
func TestSubmitCheckinUsesHTTPTransport(t *testing.T) {
	host := newFakeHost()
	var urls []string
	host.http = func(req hostRequest) httpResponse {
		urls = append(urls, req.Method+" "+req.URL)
		switch {
		case strings.HasSuffix(req.URL, "/api/v1/activity/available"):
			return httpJSONResp(200, availableUnsignedSAMPLE)
		case strings.HasSuffix(req.URL, "/api/v1/activity/signin"):
			return httpJSONResp(200, `{"signSuccess":true,"signCode":"SUCCESS","signMessage":"签到成功，奖励已到账","awardedCredits":100}`)
		case strings.HasSuffix(req.URL, "/api/v1/user/usage-summary"):
			return httpJSONResp(200, usageSummarySAMPLE)
		default:
			return httpJSONResp(404, `{}`)
		}
	}
	svc := New()
	defer svc.Close()
	day := "2026-12-30"
	now := shanghaiTime(t, 2026, 12, 30, 9, 0)
	rec := svc.submitCheckin(withHostCall(context.Background(), host.call), testCredential(), day, now)
	if rec.Result != "done" || rec.SubmissionDay != day {
		t.Fatalf("unexpected record: %+v", rec)
	}
	if len(urls) != 3 || !strings.Contains(urls[0], "available") || !strings.Contains(urls[1], "signin") || !strings.Contains(urls[2], "usage-summary") {
		t.Fatalf("unexpected HTTP call sequence: %v", urls)
	}
}

// Ensure the JSON fixtures used above stay valid JSON.
func TestHTTPTransportFixturesAreValidJSON(t *testing.T) {
	for name, raw := range map[string]string{
		"availableSigned":   availableSignedSAMPLE,
		"availableUnsigned": availableUnsignedSAMPLE,
		"usageSummary":      usageSummarySAMPLE,
	} {
		var v any
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			t.Fatalf("%s fixture is invalid JSON: %v", name, err)
		}
	}
}

// The Overseas deployment has no check-in feature: its activity endpoint
// answers HTTP 500 INTERNAL_ERROR (verified 2026-12-30). The transport must
// short-circuit with a checkin_unsupported error and never touch the network.
func TestHTTPTransportRejectsUnsupportedSite(t *testing.T) {
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		return httpJSONResp(500, `{"success":false,"errorCode":"INTERNAL_ERROR"}`)
	}
	cred := testCredential()
	cred.Site = SiteOverseas
	cred.BaseURL = "https://aiwork.dtagi.ai"
	cred.Auth.AccessToken = "tok"

	if _, err := (httpCheckinTransport{}).Status(withHostCall(context.Background(), host.call), cred); err == nil {
		t.Fatal("overseas Status must fail")
	} else if detail := asError(err); detail == nil || detail.Code != "checkin_unsupported" {
		t.Fatalf("expected checkin_unsupported, got %+v", detail)
	}
	if _, err := (httpCheckinTransport{}).Claim(withHostCall(context.Background(), host.call), cred); err == nil {
		t.Fatal("overseas Claim must fail")
	} else if detail := asError(err); detail == nil || detail.Code != "checkin_unsupported" {
		t.Fatalf("expected checkin_unsupported, got %+v", detail)
	}
	if host.httpCalls != 0 {
		t.Fatalf("unsupported site must not issue HTTP calls, got %d", host.httpCalls)
	}
}
