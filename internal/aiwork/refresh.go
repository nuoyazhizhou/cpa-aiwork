package aiwork

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	refreshLead           = 5 * time.Minute
	refreshResultLifetime = time.Minute
	refreshTransientRetry = 5 * time.Minute
)

// timeNow is swappable in tests.
var timeNow = time.Now

type refreshRequest struct {
	AuthID         string
	AuthProvider   string
	StorageJSON    []byte
	Metadata       map[string]any
	HostCallbackID string `json:"host_callback_id"`
}

// RefreshResponse follows CPA's auth.refresh response contract.
type RefreshResponse struct {
	Auth             AuthData
	NextRefreshAfter time.Time
}

type rotationKey struct {
	refresh    string
	generation string
}

type tokenRotation struct {
	sourceAccess string
	next         Credential
	at           time.Time
}

type refreshAccount struct {
	gate    chan struct{}
	results map[rotationKey]*tokenRotation
}

// tokenRefreshResponse is the data payload of the AiWork token refresh
// endpoint. Field names were verified against the local desktop build
// (crates/daemon/src/external_auth_refresh.rs, RefreshResponse with
// accessToken/refreshToken/expiresIn) and by probing the endpoint:
//
//	POST {base_url}/api/v1/token/refresh
//	{"refreshToken":"<refresh_token>"}
//
//	200 {"success":true,"data":{"accessToken":"...","refreshToken":"...","expiresIn":7200}}
//	401 {"success":false,"data":null,"code":401,"errorCode":"REFRESH_TOKEN_INVALID","errorMessage":"Invalid refresh token"}
type tokenRefreshResponse struct {
	AccessToken  string    `json:"accessToken"`
	RefreshToken string    `json:"refreshToken"`
	ExpiresIn    flexInt64 `json:"expiresIn"`
}

// tokenRefreshEnvelope is the {success,data,code,errorCode,errorMessage}
// wrapper shared by the AiWork public API.
type tokenRefreshEnvelope struct {
	Success      bool                  `json:"success"`
	Code         flexInt64             `json:"code"`
	ErrorCode    string                `json:"errorCode"`
	ErrorMessage string                `json:"errorMessage"`
	Data         *tokenRefreshResponse `json:"data"`
}

// authRefresh implements the auth.refresh RPC.
//
// Concurrency contract: per-account single-flight gate + 1 minute rotation
// result cache. Ten concurrent refreshes of the same rotating refresh_token
// produce exactly one upstream request; the rest reuse the cached result.
func (s *Service) authRefresh(ctx context.Context, raw []byte, call func(string, []byte) ([]byte, error)) (any, error) {
	var req refreshRequest
	if err := decodeObject(raw, &req); err != nil {
		return nil, err
	}
	if req.AuthProvider != "" && req.AuthProvider != Provider {
		return nil, failure("invalid_credentials", "auth.refresh requires AiWork credentials", 400)
	}
	cred, handled, err := credentialFromJSON(req.StorageJSON)
	if err != nil {
		return nil, err
	}
	if !handled {
		return nil, failure("invalid_credentials", "auth.refresh requires cpa-aiwork-account/v1 credentials", 400)
	}
	if err := cred.Validate(); err != nil {
		return nil, err
	}
	if site, ok := cred.SiteConfig(); ok && s.desktopOwnsCredential(cred, site) {
		// The desktop owns this login's refresh rotation. Return the credential
		// unchanged and postpone the host's next refresh attempt.
		auth, err := authFromCredential(cred, "", "")
		if err != nil {
			return nil, err
		}
		return RefreshResponse{Auth: auth, NextRefreshAfter: timeNow().Add(24 * time.Hour)}, nil
	}
	if req.AuthID != "" && req.AuthID != cred.ID() {
		return nil, failure("identity_mismatch", "credential scope does not match the selected account", 400)
	}
	next, err := s.refreshCredential(ctx, cred, req.HostCallbackID, call, false)
	if err != nil {
		return nil, err
	}
	auth, err := authFromCredential(next, "", "")
	if err != nil {
		return nil, err
	}
	nextRefresh := time.Time{}
	if exp := next.ExpiresAt(); !exp.IsZero() {
		nextRefresh = exp.Add(-refreshLead)
	}
	return RefreshResponse{Auth: auth, NextRefreshAfter: nextRefresh}, nil
}

// refreshCredential rotates the OAuth tokens (and the router key when missing
// or forced) for one credential. Host-owned metadata is preserved because only
// the auth block is replaced.
//
// The rotation is convergence-aware: several local holders (desktop client,
// this plugin, later Cockpit Tools) share one login and each invalidates the
// previous refresh_token when it rotates.
//
//   - Phase A (absorb): before any network call, read the external holders; a
//     strictly newer pair is adopted — outright when its access token is still
//     valid (no network call at all), otherwise its refresh token is preferred
//     for the rotation because our stored one was almost certainly invalidated.
//   - Phase B (race recovery): when the upstream rejects our refresh token,
//     the sources are re-read once; a genuinely different token is retried
//     before declaring reauth_required.
//   - Finalize: the winning pair is written back to the other holders so they
//     stay logged in (desktop .env + reload generation bump).
//
// Phases A/B and the write-back apply ONLY to desktop-shared credentials
// (captured from or previously switched onto the desktop). A panel-login
// session is the plugin's own grant: AiWork keeps other sessions alive, so
// there is nothing to absorb and pushing the pair onto the desktop would
// hijack the desktop's own login (measured 2026-12-31).
func (s *Service) refreshCredential(ctx context.Context, cred Credential, callbackID string, call func(string, []byte) ([]byte, error), forceKeyExchange bool) (Credential, error) {
	site, ok := cred.SiteConfig()
	if !ok {
		return Credential{}, failure("invalid_credentials", "unknown AiWork site", 400)
	}
	if s.desktopOwnsCredential(cred, site) {
		return cred, nil
	}
	account := s.refreshAccountFor(cred.ID())
	release, err := s.acquireGate(ctx, account.gate)
	if err != nil {
		return Credential{}, err
	}
	defer release()

	key := rotationKey{refresh: cred.Auth.RefreshToken, generation: cred.Auth.AccessToken}
	if cached := account.results[key]; cached != nil && timeNow().Sub(cached.at) < refreshResultLifetime {
		return cached.next, nil
	}

	if strings.TrimSpace(cred.Auth.RefreshToken) == "" {
		return Credential{}, failure("reauth_required", "no refresh_token is stored; capture the local login again", 401)
	}

	shared := cred.SharesLoginWithDesktop()

	// Phase A — absorb newer external pairs before touching the network.
	active := cred
	if shared {
		if cand, ok := s.absorbExternalTokens(cred, site); ok {
			if cand.accessUsable(timeNow().Add(refreshLead)) {
				// The absorbed pair is still fresh: adopt it without a network
				// rotation. Finalize keeps the other holders consistent (the
				// desktop write-back becomes a no-op for the winning holder).
				next := cred
				next.Auth.AccessToken = cand.AccessToken
				next.Auth.RefreshToken = cand.RefreshToken
				next.Auth.ExpiresIn = int64(cand.ExpiresAt.Sub(timeNow()).Seconds())
				next.Auth.ExpiresAt = FormatExpiresAt(cand.ExpiresAt)
				return s.finalizeRotation(ctx, cred, next, account, key, callbackID, call, site, forceKeyExchange)
			}
			// The external holder rotated more recently than we did; the stored
			// refresh token was almost certainly invalidated in that rotation.
			// Prefer the holder's token for the network refresh.
			active.Auth.RefreshToken = cand.RefreshToken
		}
	}

	resp, err := s.postTokenRefresh(ctx, site, active, callbackID, call)
	if err != nil {
		// Phase B — rotation race. Another holder may have rotated the pair
		// between our capture and this request; the server then rejects our
		// refresh token while a newer one sits in the external holder. Re-read
		// the sources once and retry with a genuinely different token instead
		// of declaring the login dead.
		if shared {
			var detail *Error
			if errors.As(err, &detail) && detail.HTTPStatus == 401 {
				if cand, ok := s.absorbExternalTokens(cred, site); ok && cand.RefreshToken != active.Auth.RefreshToken {
					retried := active
					retried.Auth.RefreshToken = cand.RefreshToken
					if resp2, err2 := s.postTokenRefresh(ctx, site, retried, callbackID, call); err2 == nil {
						resp, err, active = resp2, nil, retried
					}
				}
			}
		}
		if err != nil {
			return Credential{}, err
		}
	}

	next := active
	next.Auth.AccessToken = resp.AccessToken
	if strings.TrimSpace(resp.RefreshToken) != "" {
		next.Auth.RefreshToken = resp.RefreshToken
	}
	if resp.ExpiresIn > 0 {
		next.Auth.ExpiresIn = int64(resp.ExpiresIn)
		next.Auth.ExpiresAt = FormatExpiresAt(timeNow().UTC().Add(time.Duration(resp.ExpiresIn) * time.Second))
	} else {
		// No expiry advertised: assume the default 2h window.
		next.Auth.ExpiresAt = FormatExpiresAt(timeNow().UTC().Add(2 * time.Hour))
	}

	return s.finalizeRotation(ctx, cred, next, account, key, callbackID, call, site, forceKeyExchange)
}

// finalizeRotation completes a rotation regardless of its origin (network
// refresh or external absorption): re-exchanges the router key when required
// or forced, writes the new pair back to the other local holders and caches
// the rotation result. source is the credential the rotation started from.
func (s *Service) finalizeRotation(ctx context.Context, source Credential, next Credential, account *refreshAccount, key rotationKey, callbackID string, call func(string, []byte) ([]byte, error), site Site, forceKeyExchange bool) (Credential, error) {
	var exchangeErr error
	if strings.TrimSpace(next.Auth.RouterAPIKey) == "" || forceKeyExchange {
		exchanged, exchangedBase, exErr := s.exchangeRouterKey(ctx, next, callbackID, call)
		if exErr != nil {
			// The OAuth rotation already succeeded; do not lose it. Report the
			// key-exchange failure only when the key is still missing.
			exchangeErr = exErr
		} else {
			next.Auth.RouterAPIKey = exchanged
			if exchangedBase != "" {
				next.RouterBaseURL = exchangedBase
			}
		}
	}

	// The provider invalidates the old refresh_token once it is exchanged, so
	// the local desktop client (which shares this login) must receive the new
	// pair; otherwise it is silently logged out the next time it refreshes.
	// Panel-login sessions are the plugin's own grant — the desktop holds a
	// different session and must not be overwritten. Best-effort either way.
	if source.SharesLoginWithDesktop() {
		s.syncDesktopTokens(next, site)
	}

	next.SyncMeta()
	s.storeRotation(account, key, source.Auth.AccessToken, next)
	if exchangeErr != nil && strings.TrimSpace(next.Auth.RouterAPIKey) == "" {
		return Credential{}, exchangeErr
	}
	return next, nil
}

func (s *Service) storeRotation(account *refreshAccount, key rotationKey, sourceAccess string, next Credential) {
	account.results[key] = &tokenRotation{sourceAccess: sourceAccess, next: next, at: timeNow()}
}

func (s *Service) refreshAccountFor(id string) *refreshAccount {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	if s.refreshAccounts == nil {
		s.refreshAccounts = make(map[string]*refreshAccount)
	}
	acct, ok := s.refreshAccounts[id]
	if !ok {
		acct = &refreshAccount{gate: make(chan struct{}, 1), results: make(map[rotationKey]*tokenRotation)}
		s.refreshAccounts[id] = acct
	}
	return acct
}

func (s *Service) acquireGate(ctx context.Context, gate chan struct{}) (func(), error) {
	select {
	case gate <- struct{}{}:
		return func() { <-gate }, nil
	case <-ctx.Done():
		return nil, failure("refresh_cancelled", "token refresh was cancelled or timed out", 408)
	}
}

// isRefreshAuthCode reports whether an AiWork errorCode means the refresh
// credential itself is dead (re-login required) rather than a transient fault.
func isRefreshAuthCode(code string) bool {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "refresh_token_invalid", "refresh_token_expired", "refresh_token_revoked",
		"invalid_refresh_token", "invalid_grant", "revoked", "token_invalid", "unauthorized":
		return true
	}
	return false
}

// postTokenRefresh exchanges the stored refresh token for a new pair through
// the same endpoint the local AiWork daemon uses (POST /api/v1/token/refresh).
func (s *Service) postTokenRefresh(ctx context.Context, site Site, cred Credential, callbackID string, call func(string, []byte) ([]byte, error)) (tokenRefreshResponse, error) {
	body, err := json.Marshal(map[string]string{"refreshToken": cred.Auth.RefreshToken})
	if err != nil {
		return tokenRefreshResponse{}, failure("internal_error", "cannot encode token refresh request", 500)
	}
	headers := jsonRequestHeaders(map[string]string{
		"Accept-Language": site.AcceptLanguage,
		"User-Agent":      "cpa-aiwork/" + Version(),
	})
	resp, err := doHostHTTP(ctx, call, hostRequest{
		Method:         http.MethodPost,
		URL:            strings.TrimRight(cred.BaseURL, "/") + "/api/v1/token/refresh",
		Headers:        headers,
		Body:           body,
		HostCallbackID: callbackID,
	})
	if err != nil {
		return tokenRefreshResponse{}, err
	}

	var env tokenRefreshEnvelope
	_ = json.Unmarshal(resp.Body, &env)
	code := strings.TrimSpace(env.ErrorCode)
	upstream := firstNonEmpty(code, fmt.Sprintf("http_%d", resp.StatusCode))

	switch {
	case resp.StatusCode == http.StatusOK && env.Success && env.Data != nil && strings.TrimSpace(env.Data.AccessToken) != "":
		return *env.Data, nil
	case resp.StatusCode == http.StatusTooManyRequests:
		e := failure("rate_limited", "AiWork token refresh is rate limited; keeping the current credential", 429)
		if retry := firstHeader(resp.Headers, "Retry-After"); retry != "" {
			e.RetryAfter = retry
		}
		return tokenRefreshResponse{}, e
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden ||
		env.Code == 401 || env.Code == 403 || isRefreshAuthCode(code):
		e := failure("reauth_required", "AiWork rejected the refresh token; capture the local login again", 401)
		e.UpstreamCode = upstream
		return tokenRefreshResponse{}, e
	case resp.StatusCode == http.StatusOK && env.Success:
		// Envelope said success but carried no usable access token.
		e := failure("invalid_upstream", "token refresh returned no access token", 502)
		e.UpstreamCode = firstNonEmpty(code, "empty_access_token")
		return tokenRefreshResponse{}, e
	default:
		e := failure("refresh_transient", "AiWork token refresh failed transiently; the current credential was kept", 502)
		e.UpstreamCode = upstream
		return tokenRefreshResponse{}, e
	}
}

// routerExchangeEnvelope is the verified response shape of
// aiwork.router_auth.exchange_url (T0-1, measured 2026-12-30 on CN):
//
//	POST https://aiwork.dtagi.cn/api/v1/router/apikey/exchange
//	Authorization: Bearer <access_token>
//
//	200 {"success":true,"data":{"memberId":"...","tokenId":N,"tokenName":"dtcoder-default",
//	      "sk":"<router api key>","status":"ACTIVE","routerBaseUrl":"https://aiwork-api.dtagi.cn",
//	      "availableModels":[...],"models":[...],"marketingNotice":null},
//	      "code":null,"errorCode":null,"errorMessage":null,"traceId":"..."}
//	401 {"success":false,"data":null,"code":401,"errorCode":"token_invalid|UNAUTHORIZED",
//	      "errorMessage":"...","traceId":"..."}
//
// The server ignores the request body (the key is derived from the bearer
// token) and is idempotent: it returns the account's existing active key.
type routerExchangeEnvelope struct {
	Success      bool   `json:"success"`
	ErrorCode    string `json:"errorCode"`
	ErrorMessage string `json:"errorMessage"`
	Data         *struct {
		APIKey        string `json:"sk"`
		RouterBaseURL string `json:"routerBaseUrl"`
		Status        string `json:"status"`
	} `json:"data"`
}

// exchangeRouterKey swaps the OAuth access token for a router API key using
// aiwork.router_auth.exchange_url. It returns the key and the normalized
// Router OpenAI base URL advertised by the response (empty when absent or
// outside the outbound allowlist).
func (s *Service) exchangeRouterKey(ctx context.Context, cred Credential, callbackID string, call func(string, []byte) ([]byte, error)) (string, string, error) {
	exchangeURL := strings.TrimSpace(cred.ExchangeURL)
	if exchangeURL == "" || !Allowed(exchangeURL) {
		return "", "", failure("key_exchange_unverified", "router key exchange is required but no verified exchange_url is stored", 409)
	}
	resp, err := doHostHTTP(ctx, call, hostRequest{
		Method: http.MethodPost,
		URL:    exchangeURL,
		Headers: jsonRequestHeaders(map[string]string{
			"Authorization": "Bearer " + cred.Auth.AccessToken,
			"User-Agent":    "cpa-aiwork/" + Version(),
		}),
		Body:           []byte("{}"),
		HostCallbackID: callbackID,
	})
	if err != nil {
		return "", "", err
	}
	var env routerExchangeEnvelope
	_ = json.Unmarshal(resp.Body, &env)
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || isExchangeAuthCode(env.ErrorCode) {
		e := failure("reauth_required", "AiWork rejected the access token during router key exchange", 401)
		e.UpstreamCode = firstNonEmpty(env.ErrorCode, fmt.Sprintf("http_%d", resp.StatusCode))
		return "", "", e
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		e := failure("key_exchange_failed", "AiWork router key exchange failed", 502)
		e.UpstreamCode = firstNonEmpty(env.ErrorCode, fmt.Sprintf("http_%d", resp.StatusCode))
		return "", "", e
	}
	if !env.Success || env.Data == nil || strings.TrimSpace(env.Data.APIKey) == "" {
		e := failure("key_exchange_failed", "AiWork router key exchange returned no router API key", 502)
		e.UpstreamCode = firstNonEmpty(env.ErrorCode, "missing_sk")
		return "", "", e
	}
	return strings.TrimSpace(env.Data.APIKey), normalizedRouterBaseURL(env.Data.RouterBaseURL), nil
}

func isExchangeAuthCode(code string) bool {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "token_invalid", "unauthorized", "invalid_token", "token_expired":
		return true
	}
	return false
}

// normalizedRouterBaseURL turns the exchange's routerBaseUrl (a service root
// without /v1, e.g. https://aiwork-api.dtagi.cn) into the OpenAI API base used
// by the executor. Values outside the outbound allowlist yield "".
func normalizedRouterBaseURL(raw string) string {
	base := strings.TrimRight(strings.TrimSpace(raw), "/")
	if base == "" {
		return ""
	}
	candidate := base
	if !strings.HasSuffix(candidate, "/v1") {
		candidate += "/v1"
	}
	if !Allowed(candidate) {
		return ""
	}
	return candidate
}

// refreshErrorRetryAfter maps refresh errors to the next retry time used by
// CPA: auth errors stop automatic refresh; transient ones retry in 5 minutes.
func refreshErrorRetryAfter(err error) (time.Time, bool) {
	var detail *Error
	if !errors.As(err, &detail) {
		return time.Now().Add(refreshTransientRetry), true
	}
	switch detail.HTTPStatus {
	case 401, 403:
		return time.Time{}, false
	default:
		return time.Now().Add(refreshTransientRetry), true
	}
}
