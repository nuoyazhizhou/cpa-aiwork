package aiwork

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// Verified AiWork HTTP endpoints (T0-2).
//
// All three live on the site's account origin (Site.AuthBaseURL, already on the
// outbound allowlist) and authenticate with the account's OAuth access token as
// a Bearer credential. They were verified against the live service on
// 2026-12-30:
//
//	GET  /api/v1/activity/available  -> {"success":true,"data":{"activities":[...]}}
//	POST /api/v1/activity/signin     -> {"signSuccess":bool,"signCode":"...","awardedCredits":n,"signMessage":"..."}
//	GET  /api/v1/user/usage-summary  -> {"success":true,"data":{"remainingCredits":n,"totalCredits":n,"usedCredits":n,...}}
//
// The signin endpoint accepts an empty JSON object; the server resolves the
// current account's SIGNIN_CREDITS activity itself.
const (
	activityAvailablePath = "/api/v1/activity/available"
	activitySigninPath    = "/api/v1/activity/signin"
	usageSummaryPath      = "/api/v1/user/usage-summary"
)

// hostCallFunc issues one CPA host callback (host.http.do, host.auth.*, ...).
type hostCallFunc func(method string, request []byte) ([]byte, error)

type hostCallContextKey struct{}

// withHostCall binds the CPA host callback to ctx so transports can perform
// outbound requests without widening the CheckinTransport interface.
func withHostCall(ctx context.Context, call func(string, []byte) ([]byte, error)) context.Context {
	if call == nil {
		return ctx
	}
	return context.WithValue(ctx, hostCallContextKey{}, hostCallFunc(call))
}

func hostCallFromContext(ctx context.Context) (hostCallFunc, error) {
	call, ok := ctx.Value(hostCallContextKey{}).(hostCallFunc)
	if !ok || call == nil {
		return nil, failure("host_callback_unavailable", "CPA host callback is not available for the HTTP transport", 500)
	}
	return call, nil
}

// httpTransport is Channel B: headless HTTP calls to the AiWork account API.
type httpCheckinTransport struct{}

func httpTransport() CheckinTransport { return httpCheckinTransport{} }

func (httpCheckinTransport) Name() string { return TransportHTTP }

func siteOfCredential(cred Credential) (Site, error) {
	site, ok := SelectSite(cred.Site)
	if !ok {
		return Site{}, failure("invalid_credentials", "unknown AiWork site", 400)
	}
	return site, nil
}

func activityRequestHeaders(site Site, accessToken string, withBody bool) map[string][]string {
	headers := map[string][]string{
		"Accept":          {"application/json"},
		"Accept-Language": {site.AcceptLanguage},
		"Authorization":   {"Bearer " + accessToken},
		"User-Agent":      {"cpa-aiwork/" + Version()},
	}
	if withBody {
		headers["Content-Type"] = []string{"application/json"}
	}
	return headers
}

func (t httpCheckinTransport) request(ctx context.Context, cred Credential, method, path string, body []byte) (httpResponse, error) {
	call, err := hostCallFromContext(ctx)
	if err != nil {
		return httpResponse{}, err
	}
	if err := cred.Validate(); err != nil {
		return httpResponse{}, err
	}
	site, err := siteOfCredential(cred)
	if err != nil {
		return httpResponse{}, err
	}
	token := strings.TrimSpace(cred.Auth.AccessToken)
	if token == "" {
		return httpResponse{}, failure("reauth_required", "AiWork access token is missing; refresh or re-capture the account", 401)
	}
	req := hostRequest{
		Method:  method,
		URL:     site.AuthBaseURL + path,
		Headers: activityRequestHeaders(site, token, body != nil),
		Body:    body,
	}
	resp, err := doHostHTTP(ctx, call, req)
	if err != nil {
		return httpResponse{}, err
	}
	if err := classifyActivityHTTP(resp); err != nil {
		return httpResponse{}, err
	}
	return resp, nil
}

func classifyActivityHTTP(resp httpResponse) error {
	code := resp.StatusCode
	switch {
	case code >= 200 && code < 300:
		return nil
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return failure("reauth_required", "AiWork rejected the access token; refresh or re-capture the account", 401)
	case code == http.StatusTooManyRequests:
		e := failure("rate_limited", "AiWork rate limited the request", 429)
		if retry := firstHeader(resp.Headers, "Retry-After"); retry != "" {
			e.RetryAfter = retry
		} else {
			e.RetryAfter = "60"
		}
		return e
	case code == http.StatusRequestTimeout || code >= 500:
		e := failure("upstream_error", "AiWork upstream is unavailable", 502)
		e.UpstreamCode = "http_" + strconv.Itoa(code)
		return e
	default:
		e := failure("upstream_error", "AiWork returned an unexpected HTTP status", 502)
		e.UpstreamCode = "http_" + strconv.Itoa(code)
		return e
	}
}

// upstreamEnvelope is the shared {"success":bool,...} account API wrapper.
type upstreamEnvelope struct {
	Success      bool            `json:"success"`
	ErrorCode    string          `json:"errorCode"`
	ErrorMessage string          `json:"errorMessage"`
	Data         json.RawMessage `json:"data"`
}

func decodeUpstreamEnvelope(body []byte) (upstreamEnvelope, error) {
	var env upstreamEnvelope
	if len(bytes.TrimSpace(body)) == 0 {
		return env, failure("invalid_upstream", "AiWork returned an empty response", 502)
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return env, failure("invalid_upstream", "AiWork returned an invalid JSON response", 502)
	}
	if env.Success {
		return env, nil
	}
	code := strings.TrimSpace(env.ErrorCode)
	up := strings.ToUpper(code)
	switch {
	case up == "UNAUTHORIZED" || up == "AUTH_FAILED" || up == "TOKEN_INVALID":
		return env, failure("reauth_required", "AiWork rejected the access token; refresh or re-capture the account", 401)
	case strings.Contains(up, "RATE") || strings.Contains(up, "LIMIT"):
		e := failure("rate_limited", upstreamMessage(env.ErrorMessage, "AiWork rate limited the request"), 429)
		e.UpstreamCode = code
		return env, e
	default:
		e := failure("upstream_error", upstreamMessage(env.ErrorMessage, "AiWork rejected the request"), 422)
		e.UpstreamCode = code
		return env, e
	}
}

func upstreamMessage(message, fallback string) string {
	if strings.TrimSpace(message) != "" {
		return strings.TrimSpace(message)
	}
	return fallback
}

type activitySignedFlag struct {
	HasSigned bool `json:"hasSigned"`
}

type activityRecord struct {
	BizID         string `json:"bizId"`
	BizType       string `json:"bizType"`
	ActivityName  string `json:"activityName"`
	Status        string `json:"status"`
	DisplayConfig struct {
		TUI *activitySignedFlag `json:"tui"`
		GUI *activitySignedFlag `json:"gui"`
	} `json:"displayConfig"`
}

type activityAvailableData struct {
	Activities []activityRecord `json:"activities"`
}

func isSigninActivity(a activityRecord) bool {
	bt := strings.ToUpper(strings.TrimSpace(a.BizType))
	return bt == "SIGNIN_CREDITS" || strings.Contains(bt, "SIGNIN") || strings.Contains(bt, "SIGN_IN") || strings.Contains(bt, "CHECKIN")
}

func (t httpCheckinTransport) Status(ctx context.Context, cred Credential) (CheckinStatus, error) {
	if !CheckinSupported(cred.Site) {
		return CheckinStatus{}, checkinUnsupportedError()
	}
	resp, err := t.request(ctx, cred, http.MethodGet, activityAvailablePath, nil)
	if err != nil {
		return CheckinStatus{}, err
	}
	env, err := decodeUpstreamEnvelope(resp.Body)
	if err != nil {
		return CheckinStatus{}, err
	}
	var data activityAvailableData
	if len(env.Data) > 0 && !bytes.Equal(bytes.TrimSpace(env.Data), []byte("null")) {
		if err := json.Unmarshal(env.Data, &data); err != nil {
			return CheckinStatus{}, failure("invalid_upstream", "AiWork activity list is invalid", 502)
		}
	}
	var signin *activityRecord
	for i := range data.Activities {
		rec := &data.Activities[i]
		if !isSigninActivity(*rec) {
			continue
		}
		if status := strings.ToUpper(strings.TrimSpace(rec.Status)); status != "" && status != "FULL" {
			continue
		}
		signin = rec
		break
	}
	if signin == nil {
		return CheckinStatus{Message: "no active sign-in activity"}, nil
	}
	signed := false
	if signin.DisplayConfig.TUI != nil && signin.DisplayConfig.TUI.HasSigned {
		signed = true
	}
	if signin.DisplayConfig.GUI != nil && signin.DisplayConfig.GUI.HasSigned {
		signed = true
	}
	return CheckinStatus{CheckedIn: signed, Message: upstreamMessage(signin.ActivityName, "sign-in activity")}, nil
}

// activitySigninBody is the signin endpoint's flat response document.
type activitySigninBody struct {
	SignSuccess    bool      `json:"signSuccess"`
	SignCode       string    `json:"signCode"`
	SignMessage    string    `json:"signMessage"`
	AwardedCredits flexFloat `json:"awardedCredits"`
}

func (t httpCheckinTransport) Claim(ctx context.Context, cred Credential) (CheckinResult, error) {
	if !CheckinSupported(cred.Site) {
		return CheckinResult{}, checkinUnsupportedError()
	}
	// The server resolves the current SIGNIN_CREDITS activity from the session;
	// an empty JSON object is the verified request shape.
	resp, err := t.request(ctx, cred, http.MethodPost, activitySigninPath, []byte("{}"))
	if err != nil {
		return CheckinResult{}, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(resp.Body, &fields); err != nil {
		return CheckinResult{}, failure("invalid_upstream", "AiWork sign-in response is not a JSON object", 502)
	}
	if _, ok := fields["signSuccess"]; !ok {
		// Not a signin document: surface it through the shared envelope errors.
		if _, envErr := decodeUpstreamEnvelope(resp.Body); envErr != nil {
			return CheckinResult{}, envErr
		}
		return CheckinResult{}, failure("invalid_upstream", "AiWork sign-in response is missing signSuccess", 502)
	}
	var body activitySigninBody
	if err := json.Unmarshal(resp.Body, &body); err != nil {
		return CheckinResult{}, failure("invalid_upstream", "AiWork sign-in response is invalid", 502)
	}
	code := strings.TrimSpace(body.SignCode)
	upper := strings.ToUpper(code)
	message := upstreamMessage(body.SignMessage, "")
	switch {
	case body.SignSuccess:
		if message == "" {
			message = "check-in succeeded"
		}
		return CheckinResult{Awarded: float64(body.AwardedCredits), Message: message}, nil
	case upper == "ALREADY_SIGNED" || strings.Contains(upper, "ALREADY") || strings.Contains(upper, "SIGNED_TODAY"):
		if message == "" {
			message = "already checked in today"
		}
		return CheckinResult{AlreadyCheckedIn: true, Message: message}, nil
	case strings.Contains(upper, "RATE") || strings.Contains(upper, "LIMIT") || upper == "9074":
		e := failure("checkin_rate_limited", upstreamMessage(message, "AiWork rejected the check-in due to rate limiting"), 429)
		e.UpstreamCode = code
		return CheckinResult{}, e
	default:
		e := failure("checkin_failed", upstreamMessage(message, "AiWork check-in failed"), 422)
		e.UpstreamCode = code
		return CheckinResult{}, e
	}
}

type usageSummaryData struct {
	PlanName         string    `json:"planName"`
	TotalCredits     flexFloat `json:"totalCredits"`
	UsedCredits      flexFloat `json:"usedCredits"`
	RemainingCredits flexFloat `json:"remainingCredits"`
	UsedPercent      flexFloat `json:"usedPercent"`
	TodayCredits     flexFloat `json:"todayCredits"`
	TodayRequests    flexFloat `json:"todayRequests"`
}

func (t httpCheckinTransport) Snapshot(ctx context.Context, cred Credential) (QuotaSnapshot, error) {
	resp, err := t.request(ctx, cred, http.MethodGet, usageSummaryPath, nil)
	if err != nil {
		return QuotaSnapshot{}, err
	}
	env, err := decodeUpstreamEnvelope(resp.Body)
	if err != nil {
		return QuotaSnapshot{}, err
	}
	if len(env.Data) == 0 || bytes.Equal(bytes.TrimSpace(env.Data), []byte("null")) {
		return QuotaSnapshot{}, failure("invalid_upstream", "AiWork usage summary has no data", 502)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(env.Data, &fields); err != nil {
		return QuotaSnapshot{}, failure("invalid_upstream", "AiWork usage summary data is invalid", 502)
	}
	_, hasRemaining := fields["remainingCredits"]
	_, hasTotal := fields["totalCredits"]
	if !hasRemaining && !hasTotal {
		return QuotaSnapshot{}, failure("invalid_upstream", "AiWork usage summary contains no credit fields", 502)
	}
	var data usageSummaryData
	if err := json.Unmarshal(env.Data, &data); err != nil {
		return QuotaSnapshot{}, failure("invalid_upstream", "AiWork usage summary contains invalid credit fields", 502)
	}
	return QuotaSnapshot{
		Total:     float64(data.TotalCredits),
		Used:      float64(data.UsedCredits),
		Remaining: float64(data.RemainingCredits),
		FetchedAt: timeNow().UTC(),
	}, nil
}
