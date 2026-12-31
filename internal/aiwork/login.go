package aiwork

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// loginClientID identifies the plugin as the device-flow client. The desktop
	// app registers its external login with the same client id, so tokens issued
	// here are interchangeable with captured desktop credentials.
	loginClientID = "AiWorkGUI"

	loginDefaultExpiresIn = 180 * time.Second
	loginMaxExpiresIn     = 900 * time.Second
	loginDefaultInterval  = 5 * time.Second
	loginMinInterval      = 2 * time.Second
	loginMaxInterval      = 60 * time.Second
	loginMaxFlows         = 5
)

// LoginFlowStatuses returned by /login/poll.
const (
	LoginStatusPending   = "pending"
	LoginStatusCompleted = "completed"
	LoginStatusExpired   = "expired"
)

// loginFlow is one in-flight device authorization. The deviceCode never leaves
// the plugin: the panel only ever sees flowID/userCode/verification link.
type loginFlow struct {
	flowID                  string
	site                    Site
	clientID                string
	deviceCode              string
	userCode                string
	verificationURI         string
	verificationURIComplete string
	expiresAt               time.Time
	interval                time.Duration
	gate                    chan struct{}

	// granted / identity cache progress across poll retries so a transient
	// failure after the device code was consumed (user/me or host save) does
	// not force the user to authorize again.
	granted  *tokenRefreshResponse
	identity *loginIdentity
}

type loginIdentity struct {
	UID         string
	DisplayName string
	Email       string
	Phone       string
	AccountType string
	Status      string
}

type loginAuthorizeEnvelope struct {
	Success      bool       `json:"success"`
	Code         flexInt64  `json:"code"`
	ErrorCode    string     `json:"errorCode"`
	ErrorMessage string     `json:"errorMessage"`
	Data         *loginAuth `json:"data"`
}

type loginAuth struct {
	DeviceCode              string    `json:"deviceCode"`
	UserCode                string    `json:"userCode"`
	VerificationURI         string    `json:"verificationUri"`
	VerificationURIComplete string    `json:"verificationUriComplete"`
	ExpiresIn               flexInt64 `json:"expiresIn"`
	Interval                flexInt64 `json:"interval"`
}

type loginUserMeEnvelope struct {
	Success      bool      `json:"success"`
	Code         flexInt64 `json:"code"`
	ErrorCode    string    `json:"errorCode"`
	ErrorMessage string    `json:"errorMessage"`
	Data         *struct {
		AccountID   string `json:"accountId"`
		AccountType string `json:"accountType"`
		Phone       string `json:"phone"`
		Nickname    string `json:"nickname"`
		Email       string `json:"email"`
		Status      string `json:"status"`
	} `json:"data"`
}

type loginStartView struct {
	FlowID                  string `json:"flow_id"`
	Site                    string `json:"site"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresAt               string `json:"expires_at"`
	IntervalSeconds         int    `json:"interval_seconds"`
	Status                  string `json:"status"`
}

type loginAccountView struct {
	ID           string `json:"id"`
	Site         string `json:"site"`
	UID          string `json:"uid"`
	DisplayName  string `json:"display_name,omitempty"`
	Email        string `json:"email,omitempty"`
	Phone        string `json:"phone,omitempty"`
	ExpiresAt    string `json:"expires_at"`
	HasRouterKey bool   `json:"has_router_api_key"`
	Updated      bool   `json:"updated"`
	// Verified reports that the freshly issued tokens were validated against
	// the live account API (user/me) and the router key answered a /models
	// request. Pooled reports that the saved credential is visible in the
	// gateway auth pool (host.auth.list) after host.auth.save.
	Verified     bool           `json:"verified"`
	RouterKeyOK  bool           `json:"router_key_ok"`
	Pooled       bool           `json:"pooled"`
	ModelCount   int            `json:"model_count"`
	Quota        *QuotaSnapshot `json:"quota,omitempty"`
	QuotaSummary string         `json:"quota_summary,omitempty"`
}

type loginPollResult struct {
	Status          string            `json:"status"`
	FlowID          string            `json:"flow_id"`
	ExpiresAt       string            `json:"expires_at,omitempty"`
	IntervalSeconds int               `json:"interval_seconds,omitempty"`
	Account         *loginAccountView `json:"account,omitempty"`
	Warnings        []string          `json:"warnings,omitempty"`
}

func randomFlowID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

// resolveLoginURL turns a verification link into an absolute URL. The CN
// deployment returns an absolute link while the Overseas deployment returns a
// site-relative path such as "/auth/device?user_code=...".
func resolveLoginURL(raw string, site Site) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") {
		origin := strings.TrimRight(firstNonEmpty(site.WebURL, site.AuthBaseURL), "/")
		raw = origin + raw
	}
	return canonicalVerificationURL(raw)
}

// canonicalVerificationURL repairs the device verification page path. The
// Overseas deployment returns the site-relative path "/auth/device?..." (also
// reachable as an absolute "/auth/device" URL) which the backend rejects with
// 401 UNAUTHORIZED {"data":{"loginUrl":".../account"}}; the actual SPA page is
// "/account/auth/device?..." — the same path the CN deployment returns.
func canonicalVerificationURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if strings.TrimRight(u.Path, "/") == "/auth/device" {
		u.Path = "/account/auth/device"
		return u.String()
	}
	return raw
}

// loginURLTrusted accepts only verification links on the site's own origin so a
// tampered upstream response can never turn the panel into a phishing redirect.
func loginURLTrusted(raw string, site Site) bool {
	if !Allowed(raw) {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	base, err := url.Parse(site.AuthBaseURL)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Hostname(), base.Hostname())
}

func loginHeaders(site Site, extra map[string]string) map[string][]string {
	merged := map[string]string{
		"Accept-Language": site.AcceptLanguage,
		"User-Agent":      "cpa-aiwork/" + Version(),
	}
	for k, v := range extra {
		merged[k] = v
	}
	return jsonRequestHeaders(merged)
}

// startLogin calls the device authorization endpoint and records one pending
// flow. It never touches any stored credential.
func (s *Service) startLogin(ctx context.Context, siteID, callbackID string, call func(string, []byte) ([]byte, error)) (loginStartView, error) {
	site, ok := SelectSite(siteID)
	if !ok {
		return loginStartView{}, failure("invalid_site", "site must be aiwork-cn or aiwork-overseas", 400)
	}
	now := timeNow()
	s.loginMu.Lock()
	if s.loginFlows == nil {
		s.loginFlows = make(map[string]*loginFlow)
	}
	for id, flow := range s.loginFlows {
		if !now.Before(flow.expiresAt) {
			delete(s.loginFlows, id)
		}
	}
	if len(s.loginFlows) >= loginMaxFlows {
		s.loginMu.Unlock()
		return loginStartView{}, failure("too_many_login_flows", "too many pending login flows; finish or cancel one first", 429)
	}
	s.loginMu.Unlock()

	body, err := json.Marshal(map[string]string{"clientId": loginClientID})
	if err != nil {
		return loginStartView{}, failure("internal_error", "cannot encode device authorization request", 500)
	}
	resp, err := doHostHTTP(ctx, call, hostRequest{
		Method:         http.MethodPost,
		URL:            strings.TrimRight(site.AuthBaseURL, "/") + "/api/v1/auth/device/authorize",
		Headers:        loginHeaders(site, nil),
		Body:           body,
		HostCallbackID: callbackID,
	})
	if err != nil {
		return loginStartView{}, err
	}
	var env loginAuthorizeEnvelope
	_ = json.Unmarshal(resp.Body, &env)
	upstream := firstNonEmpty(strings.TrimSpace(env.ErrorCode), fmt.Sprintf("http_%d", resp.StatusCode))
	if resp.StatusCode != http.StatusOK || !env.Success || env.Data == nil {
		e := failure("login_start_failed", "AiWork refused to start a browser login", 502)
		e.UpstreamCode = upstream
		return loginStartView{}, e
	}
	data := env.Data
	deviceCode := strings.TrimSpace(data.DeviceCode)
	userCode := strings.TrimSpace(data.UserCode)
	complete := resolveLoginURL(data.VerificationURIComplete, site)
	short := resolveLoginURL(data.VerificationURI, site)
	if complete == "" {
		complete = short
	}
	if short == "" {
		short = complete
	}
	if deviceCode == "" || userCode == "" || complete == "" {
		e := failure("invalid_upstream", "AiWork returned an incomplete device authorization", 502)
		e.UpstreamCode = "incomplete_authorize"
		return loginStartView{}, e
	}
	if !loginURLTrusted(complete, site) || (short != "" && !loginURLTrusted(short, site)) {
		return loginStartView{}, failure("untrusted_login_url", "AiWork returned a verification URL outside the site origin", 502)
	}

	expiresIn := time.Duration(int64(data.ExpiresIn)) * time.Second
	if expiresIn <= 0 {
		expiresIn = loginDefaultExpiresIn
	}
	if expiresIn > loginMaxExpiresIn {
		expiresIn = loginMaxExpiresIn
	}
	interval := time.Duration(int64(data.Interval)) * time.Second
	if interval <= 0 {
		interval = loginDefaultInterval
	}
	if interval < loginMinInterval {
		interval = loginMinInterval
	}
	if interval > loginMaxInterval {
		interval = loginMaxInterval
	}

	flowID, err := randomFlowID()
	if err != nil {
		return loginStartView{}, failure("internal_error", "cannot allocate a login flow id", 500)
	}
	flow := &loginFlow{
		flowID:                  flowID,
		site:                    site,
		clientID:                loginClientID,
		deviceCode:              deviceCode,
		userCode:                userCode,
		verificationURI:         short,
		verificationURIComplete: complete,
		expiresAt:               now.Add(expiresIn),
		interval:                interval,
		gate:                    make(chan struct{}, 1),
	}
	s.loginMu.Lock()
	s.loginFlows[flowID] = flow
	s.loginMu.Unlock()

	return loginStartView{
		FlowID:                  flow.flowID,
		Site:                    site.ID,
		UserCode:                flow.userCode,
		VerificationURI:         flow.verificationURI,
		VerificationURIComplete: flow.verificationURIComplete,
		ExpiresAt:               FormatExpiresAt(flow.expiresAt),
		IntervalSeconds:         int(interval / time.Second),
		Status:                  LoginStatusPending,
	}, nil
}

// pollLogin advances one pending flow by exactly one device-token poll. One
// flow serializes concurrent polls through its gate, so a completed grant is
// consumed and stored exactly once.
func (s *Service) pollLogin(ctx context.Context, flowID, callbackID string, call func(string, []byte) ([]byte, error)) (loginPollResult, error) {
	flowID = strings.TrimSpace(flowID)
	if flowID == "" {
		return loginPollResult{}, failure("invalid_request", "flow_id is required", 400)
	}
	flow, ok := s.lookupLoginFlow(flowID)
	if !ok {
		return loginPollResult{}, failure("login_flow_not_found", "login flow was not found or already finished", 404)
	}
	release, err := s.acquireGate(ctx, flow.gate)
	if err != nil {
		return loginPollResult{}, err
	}
	defer release()

	// Re-check after waiting on the gate: another poll may have completed it.
	flow, ok = s.lookupLoginFlow(flowID)
	if !ok {
		return loginPollResult{}, failure("login_flow_not_found", "login flow was not found or already finished", 404)
	}
	now := timeNow()
	if !now.Before(flow.expiresAt) {
		s.removeLoginFlow(flowID)
		s.cancelLoginUpstream(ctx, flow, callbackID, call)
		return loginPollResult{Status: LoginStatusExpired, FlowID: flowID, ExpiresAt: FormatExpiresAt(flow.expiresAt)}, nil
	}

	if flow.granted == nil {
		granted, pending, err := s.pollDeviceToken(ctx, flow, callbackID, call)
		if err != nil {
			return loginPollResult{}, err
		}
		if pending {
			return loginPollResult{
				Status:          LoginStatusPending,
				FlowID:          flowID,
				ExpiresAt:       FormatExpiresAt(flow.expiresAt),
				IntervalSeconds: int(flow.interval / time.Second),
			}, nil
		}
		flow.granted = granted
	}

	if flow.identity == nil {
		identity, err := s.fetchLoginIdentity(ctx, flow, flow.granted.AccessToken, callbackID, call)
		if err != nil {
			return loginPollResult{}, err
		}
		flow.identity = identity
	}

	view, warnings, err := s.storeLoginCredential(ctx, flow, callbackID, call)
	if err != nil {
		return loginPollResult{}, err
	}
	s.removeLoginFlow(flowID)
	return loginPollResult{
		Status:   LoginStatusCompleted,
		FlowID:   flowID,
		Account:  view,
		Warnings: warnings,
	}, nil
}

// cancelLogin removes a pending flow and best-effort cancels it upstream.
func (s *Service) cancelLogin(ctx context.Context, flowID, callbackID string, call func(string, []byte) ([]byte, error)) (map[string]any, error) {
	flowID = strings.TrimSpace(flowID)
	if flowID == "" {
		return nil, failure("invalid_request", "flow_id is required", 400)
	}
	flow, ok := s.removeLoginFlow(flowID)
	if !ok {
		return nil, failure("login_flow_not_found", "login flow was not found or already finished", 404)
	}
	s.cancelLoginUpstream(ctx, flow, callbackID, call)
	return map[string]any{"status": "cancelled", "flow_id": flowID}, nil
}

func (s *Service) lookupLoginFlow(flowID string) (*loginFlow, bool) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	flow, ok := s.loginFlows[flowID]
	return flow, ok
}

func (s *Service) removeLoginFlow(flowID string) (*loginFlow, bool) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	flow, ok := s.loginFlows[flowID]
	if ok {
		delete(s.loginFlows, flowID)
	}
	return flow, ok
}

func (s *Service) cancelLoginUpstream(ctx context.Context, flow *loginFlow, callbackID string, call func(string, []byte) ([]byte, error)) {
	if flow == nil || strings.TrimSpace(flow.deviceCode) == "" {
		return
	}
	body, err := json.Marshal(map[string]string{"deviceCode": flow.deviceCode})
	if err != nil {
		return
	}
	// Best effort: a cancel failure never affects the caller.
	_, _ = doHostHTTP(ctx, call, hostRequest{
		Method:         http.MethodPost,
		URL:            strings.TrimRight(flow.site.AuthBaseURL, "/") + "/api/v1/auth/device/cancel",
		Headers:        loginHeaders(flow.site, nil),
		Body:           body,
		HostCallbackID: callbackID,
	})
}

// pollDeviceToken performs one poll of /api/v1/auth/device/token. pending=true
// means the user has not finished authorizing yet.
func (s *Service) pollDeviceToken(ctx context.Context, flow *loginFlow, callbackID string, call func(string, []byte) ([]byte, error)) (*tokenRefreshResponse, bool, error) {
	body, err := json.Marshal(map[string]string{"deviceCode": flow.deviceCode})
	if err != nil {
		return nil, false, failure("internal_error", "cannot encode device token request", 500)
	}
	resp, err := doHostHTTP(ctx, call, hostRequest{
		Method:         http.MethodPost,
		URL:            strings.TrimRight(flow.site.AuthBaseURL, "/") + "/api/v1/auth/device/token",
		Headers:        loginHeaders(flow.site, nil),
		Body:           body,
		HostCallbackID: callbackID,
	})
	if err != nil {
		return nil, false, err
	}
	var env tokenRefreshEnvelope
	_ = json.Unmarshal(resp.Body, &env)
	code := strings.TrimSpace(env.ErrorCode)
	upstream := firstNonEmpty(code, fmt.Sprintf("http_%d", resp.StatusCode))

	switch {
	case resp.StatusCode == http.StatusOK && env.Success && env.Data != nil && strings.TrimSpace(env.Data.AccessToken) != "":
		data := *env.Data
		if data.RefreshToken == "" {
			e := failure("invalid_upstream", "device login returned no refresh token", 502)
			e.UpstreamCode = "missing_refresh_token"
			return nil, false, e
		}
		return &data, false, nil
	case resp.StatusCode == http.StatusTooManyRequests:
		// slow_down: stay pending, the client will poll again later.
		return nil, true, nil
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusGone || isLoginDeadCode(code):
		s.removeLoginFlow(flow.flowID)
		s.cancelLoginUpstream(ctx, flow, callbackID, call)
		return nil, false, failure("login_expired", "the browser authorization expired or was declined; start a new login", 410)
	case resp.StatusCode == http.StatusOK && env.Success:
		// data.accessToken is null while the user is still authorizing.
		return nil, true, nil
	default:
		e := failure("login_transient", "AiWork device login poll failed transiently; try again", 502)
		e.UpstreamCode = upstream
		return nil, false, e
	}
}

// isLoginDeadCode reports whether the device flow error code means the flow
// cannot ever complete (expired, declined, unknown device code).
func isLoginDeadCode(code string) bool {
	lower := strings.ToLower(strings.TrimSpace(code))
	if lower == "" {
		return false
	}
	for _, marker := range []string{"expired", "invalid", "denied", "declined", "cancel", "consumed", "used", "not_found", "notfound"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// fetchUserMe reads GET /api/v1/user/me with an access token and returns the
// identity block: account id, nickname, email and the masked phone hint. 401 /
// 403 / UNAUTHORIZED are surfaced as reauth_required so callers can refresh and
// retry once.
func fetchUserMe(ctx context.Context, site Site, accessToken, callbackID string, call func(string, []byte) ([]byte, error)) (*loginIdentity, error) {
	if strings.TrimSpace(accessToken) == "" {
		return nil, failure("reauth_required", "AiWork access token is missing; refresh or re-capture the account", 401)
	}
	resp, err := doHostHTTP(ctx, call, hostRequest{
		Method:         http.MethodGet,
		URL:            strings.TrimRight(site.AuthBaseURL, "/") + "/api/v1/user/me",
		Headers:        loginHeaders(site, map[string]string{"Authorization": "Bearer " + accessToken}),
		HostCallbackID: callbackID,
	})
	if err != nil {
		return nil, err
	}
	var env loginUserMeEnvelope
	_ = json.Unmarshal(resp.Body, &env)
	upstream := firstNonEmpty(strings.TrimSpace(env.ErrorCode), fmt.Sprintf("http_%d", resp.StatusCode))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		strings.EqualFold(strings.TrimSpace(env.ErrorCode), "UNAUTHORIZED") ||
		strings.EqualFold(strings.TrimSpace(env.ErrorCode), "TOKEN_INVALID") {
		e := failure("reauth_required", "AiWork rejected the access token; refresh or re-capture the account", 401)
		e.UpstreamCode = upstream
		return nil, e
	}
	if resp.StatusCode != http.StatusOK || !env.Success || env.Data == nil || strings.TrimSpace(env.Data.AccountID) == "" {
		e := failure("login_identity_failed", "AiWork did not return the account identity for the new login", 502)
		e.UpstreamCode = upstream
		return nil, e
	}
	data := env.Data
	return &loginIdentity{
		UID:         strings.TrimSpace(data.AccountID),
		DisplayName: strings.TrimSpace(data.Nickname),
		Email:       strings.TrimSpace(data.Email),
		Phone:       strings.TrimSpace(data.Phone),
		AccountType: strings.TrimSpace(data.AccountType),
		Status:      strings.TrimSpace(data.Status),
	}, nil
}

// fetchLoginIdentity reads /api/v1/user/me with the freshly issued access token
// to learn the account id (and nickname) the new credential belongs to.
func (s *Service) fetchLoginIdentity(ctx context.Context, flow *loginFlow, accessToken, callbackID string, call func(string, []byte) ([]byte, error)) (*loginIdentity, error) {
	identity, err := fetchUserMe(ctx, flow.site, accessToken, callbackID, call)
	if err != nil {
		detail := asError(err)
		if detail.Code == "reauth_required" {
			e := failure("login_identity_failed", "AiWork did not return the account identity for the new login", 502)
			e.UpstreamCode = detail.UpstreamCode
			return nil, e
		}
		return nil, err
	}
	if status := strings.TrimSpace(identity.Status); status != "" && !strings.EqualFold(status, "ACTIVE") {
		e := failure("login_account_inactive", "the AiWork account is not active", 403)
		e.UpstreamCode = status
		return nil, e
	}
	return identity, nil
}

// storeLoginCredential exchanges the router key, builds the cpa-aiwork
// credential and persists it through the host, merging onto an existing
// account when the same identity logs in again.
func (s *Service) storeLoginCredential(ctx context.Context, flow *loginFlow, callbackID string, call func(string, []byte) ([]byte, error)) (*loginAccountView, []string, error) {
	granted, identity := flow.granted, flow.identity
	site := flow.site
	warnings := []string{}

	expiresIn := int64(granted.ExpiresIn)
	if expiresIn <= 0 {
		expiresIn = int64((2 * time.Hour) / time.Second)
	}
	expiresAt := timeNow().UTC().Add(time.Duration(expiresIn) * time.Second)

	cred := Credential{
		Schema:              SchemaV1,
		Provider:            Provider,
		Type:                Provider,
		CredentialType:      Provider,
		Version:             1,
		Site:                site.ID,
		ProductDistribution: site.Distribution,
		UID:                 identity.UID,
		DisplayName:         identity.DisplayName,
		Email:               identity.Email,
		Phone:               identity.Phone,
		BaseURL:             site.AuthBaseURL,
		WebURL:              site.WebURL,
		RouterBaseURL:       site.RouterBaseURL,
		ExchangeURL:         strings.TrimRight(site.AuthBaseURL, "/") + "/api/v1/router/apikey/exchange",
		Auth: CredentialAuth{
			ClientID:     flow.clientID,
			AccessToken:  strings.TrimSpace(granted.AccessToken),
			RefreshToken: strings.TrimSpace(granted.RefreshToken),
			ExpiresIn:    expiresIn,
			ExpiresAt:    FormatExpiresAt(expiresAt),
		},
		// A panel login creates the plugin's OWN session at the provider.
		// Measured 2026-12-31: AiWork keeps earlier sessions alive, so the
		// desktop client is unaffected and the pair must never be pushed onto
		// it (that would hijack the desktop's own session).
		DesktopShared: boolPtr(false),
	}

	// Router key exchange is required for forwarding; a failure is reported as
	// a warning rather than discarding a valid OAuth login (the next renew
	// retries the exchange when the key is missing).
	routerVerified := false
	routerKey, routerBase, exErr := s.exchangeRouterKey(ctx, cred, callbackID, call)
	if exErr != nil {
		warnings = append(warnings, "router key exchange failed; renew this account to retry: "+errorResult(exErr).Message)
	} else {
		cred.Auth.RouterAPIKey = routerKey
		if routerBase != "" {
			cred.RouterBaseURL = routerBase
		}
		// Verify the router key with a real /models request. A rejected or
		// broken key is re-exchanged once before being reported as a warning.
		ids, verifyErr := s.verifyLoginRouterKey(ctx, cred, callbackID, call)
		if verifyErr != nil {
			if key2, base2, ex2 := s.exchangeRouterKey(ctx, cred, callbackID, call); ex2 == nil && strings.TrimSpace(key2) != "" {
				cred.Auth.RouterAPIKey = key2
				if base2 != "" {
					cred.RouterBaseURL = base2
				}
				ids, verifyErr = s.verifyLoginRouterKey(ctx, cred, callbackID, call)
			}
		}
		if verifyErr != nil {
			warnings = append(warnings, "router key verification failed; renew this account to retry: "+errorResult(verifyErr).Message)
		} else {
			routerVerified = true
			cred.ModelSnapshot = ids
			s.cacheModelList(cred.ID(), ids)
		}
	}

	// Verify the access token against the quota API as well and warm the
	// quota cache so the dashboard shows credits immediately after login. A
	// failure here is not fatal: user/me already proved the token works.
	var snapshot *QuotaSnapshot
	if snap, snapErr := s.transportFor().Snapshot(withHostCall(ctx, call), cred); snapErr == nil {
		s.cacheQuotaSnapshot(cred.ID(), snap)
		snapshot = &snap
	}

	cred.SyncMeta()
	if err := cred.Validate(); err != nil {
		return nil, warnings, err
	}

	existing, err := s.existingCredentials(call)
	if err != nil {
		return nil, warnings, err
	}
	base, exists := existing[cred.ID()]
	merged := cred
	if exists {
		merged = mergeImportedCredential(base, cred)
	}
	if err := merged.Validate(); err != nil {
		return nil, warnings, err
	}
	if err := saveCredentialToHost(call, merged, base); err != nil {
		return nil, warnings, err
	}
	// Pool admission check: the credential is only considered "入池" once the
	// gateway's auth list actually exposes it. If the host has not picked the
	// file up yet the poll fails (keeping the granted token cached) so the
	// next poll retries the save instead of telling the user login succeeded.
	pooled, poolErr := s.confirmCredentialPooled(call, merged.ID())
	if poolErr != nil {
		return nil, warnings, poolErr
	}
	if !pooled {
		return nil, warnings, failure("pool_admission_failed", "credential was saved but not yet visible in the gateway auth pool; retry the login poll", 502)
	}
	view := &loginAccountView{
		ID:           merged.ID(),
		Site:         merged.Site,
		UID:          merged.UID,
		DisplayName:  merged.DisplayName,
		Email:        MaskEmail(merged.Email),
		Phone:        MaskPhone(merged.Phone),
		ExpiresAt:    merged.Auth.ExpiresAt,
		HasRouterKey: strings.TrimSpace(merged.Auth.RouterAPIKey) != "",
		Updated:      exists,
		Verified:     true,
		RouterKeyOK:  routerVerified,
		Pooled:       pooled,
		ModelCount:   len(merged.ModelSnapshot),
		Quota:        snapshot,
	}
	if snapshot != nil {
		view.QuotaSummary = snapshotSummaryText(*snapshot)
	}
	return view, warnings, nil
}

// verifyLoginRouterKey validates a freshly exchanged router key by listing the
// router's model catalog, which is the same call forwarding and model
// discovery rely on.
func (s *Service) verifyLoginRouterKey(ctx context.Context, cred Credential, callbackID string, call func(string, []byte) ([]byte, error)) ([]string, error) {
	if strings.TrimSpace(cred.Auth.RouterAPIKey) == "" {
		return nil, failure("missing_router_key", "router API key is missing", 400)
	}
	ids, err := fetchRouterModels(ctx, cred, callbackID, call)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, failure("models_unavailable", "router returned an empty model catalog", 502)
	}
	return ids, nil
}

// confirmCredentialPooled checks host.auth.list (a few short retries absorb a
// slightly asynchronous host save) for the given credential identity.
func (s *Service) confirmCredentialPooled(call func(string, []byte) ([]byte, error), id string) (bool, error) {
	const attempts = 3
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		entries, err := hostAuthList(call)
		if err != nil {
			lastErr = err
		} else {
			for _, entry := range entries {
				if entry.ID == id {
					return true, nil
				}
				cred, loadErr := hostAuthLoad(call, entry.AuthIndex)
				if loadErr != nil {
					continue
				}
				if cred.ID() == id {
					return true, nil
				}
			}
		}
		if attempt < attempts-1 {
			time.Sleep(120 * time.Millisecond)
		}
	}
	if lastErr != nil {
		return false, lastErr
	}
	return false, nil
}

// --- management route handlers ------------------------------------------------

func (s *Service) handleLoginStart(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), body []byte) (ManagementResult, error) {
	var req struct {
		Site string `json:"site"`
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			return ManagementResult{}, failure("invalid_request", "login start request is not valid JSON", 400)
		}
	}
	if strings.TrimSpace(req.Site) == "" {
		req.Site = SiteCN
	}
	view, err := s.startLogin(ctx, req.Site, callbackID, call)
	if err != nil {
		return ManagementResult{}, err
	}
	return jsonManagementResult(http.StatusOK, view)
}

func (s *Service) handleLoginPoll(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), body []byte) (ManagementResult, error) {
	var req struct {
		FlowID string `json:"flow_id"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return ManagementResult{}, failure("invalid_request", "login poll request is not valid JSON", 400)
	}
	result, err := s.pollLogin(ctx, req.FlowID, callbackID, call)
	if err != nil {
		return ManagementResult{}, err
	}
	return jsonManagementResult(http.StatusOK, result)
}

func (s *Service) handleLoginCancel(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), body []byte) (ManagementResult, error) {
	var req struct {
		FlowID string `json:"flow_id"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return ManagementResult{}, failure("invalid_request", "login cancel request is not valid JSON", 400)
	}
	result, err := s.cancelLogin(ctx, req.FlowID, callbackID, call)
	if err != nil {
		return ManagementResult{}, err
	}
	return jsonManagementResult(http.StatusOK, result)
}
