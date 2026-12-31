package aiwork

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Check-in transports. http is the headless public-API implementation
// (transport_http.go, verified in T0-2); acp bridges the local AiWork CLI and
// is still unverified.
const (
	TransportACP  = "acp"
	TransportHTTP = "http"
)

// flexInt64 decodes a JSON number that may be quoted ("0"), empty, or null.
type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		*f = 0
		return nil
	}
	trimmed = bytes.Trim(trimmed, `"`)
	if len(trimmed) == 0 {
		*f = 0
		return nil
	}
	n, err := strconv.ParseInt(string(trimmed), 10, 64)
	if err != nil {
		fl, ferr := strconv.ParseFloat(string(trimmed), 64)
		if ferr != nil {
			return err
		}
		n = int64(fl)
	}
	*f = flexInt64(n)
	return nil
}

// flexFloat decodes a JSON number that may be quoted or empty.
type flexFloat float64

func (f *flexFloat) UnmarshalJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		*f = 0
		return nil
	}
	trimmed = bytes.Trim(trimmed, `"`)
	value, err := strconv.ParseFloat(string(trimmed), 64)
	if err != nil {
		return err
	}
	*f = flexFloat(value)
	return nil
}

// checkinUnsupportedMessage is shown in the panel for accounts whose site has
// no check-in activity (currently the Overseas deployment).
const checkinUnsupportedMessage = "海外站点暂无签到功能"

// checkinUnsupportedError is returned by transports when asked to probe or
// claim for a site that has no sign-in activity.
func checkinUnsupportedError() error {
	return failure("checkin_unsupported", checkinUnsupportedMessage, 409)
}

// CheckinStatus is the pre-claim status probe.
type CheckinStatus struct {
	CheckedIn   bool
	TodayPoints float64
	Message     string
}

// CheckinResult is the outcome of one Claim attempt.
type CheckinResult struct {
	AlreadyCheckedIn bool
	// Uncertain is true when the submission could have reached the server but
	// the outcome is unknown (timeout, 5xx, broken connection, invalid JSON).
	// Such a result must never be retried automatically on the same day.
	Uncertain bool
	Awarded   float64
	Message   string
}

// QuotaSnapshot is the normalized account credit snapshot.
type QuotaSnapshot struct {
	Total     float64   `json:"total"`
	Used      float64   `json:"used"`
	Remaining float64   `json:"remaining"`
	Awarded   float64   `json:"awarded,omitempty"`
	Estimated float64   `json:"estimated,omitempty"`
	IDEQuota  string    `json:"ide_quota_status,omitempty"`
	FetchedAt time.Time `json:"fetched_at"`
}

func (q QuotaSnapshot) fresh(ttl time.Duration) bool {
	return !q.FetchedAt.IsZero() && timeNow().Sub(q.FetchedAt) < ttl
}

// CheckinTransport abstracts how status/claim/snapshot reach AiWork.
type CheckinTransport interface {
	Name() string
	Status(ctx context.Context, cred Credential) (CheckinStatus, error)
	Claim(ctx context.Context, cred Credential) (CheckinResult, error)
	Snapshot(ctx context.Context, cred Credential) (QuotaSnapshot, error)
}

// unverifiedTransport is the honest placeholder for channels whose wire
// contract is not yet confirmed by traffic capture (design T0-2). It never
// fabricates success.
type unverifiedTransport struct {
	name string
	code string
	msg  string
}

func (t unverifiedTransport) Name() string { return t.name }
func (t unverifiedTransport) err() error   { return failure(t.code, t.msg, 501) }

func (t unverifiedTransport) Status(context.Context, Credential) (CheckinStatus, error) {
	return CheckinStatus{}, t.err()
}

func (t unverifiedTransport) Claim(context.Context, Credential) (CheckinResult, error) {
	return CheckinResult{}, t.err()
}

func (t unverifiedTransport) Snapshot(context.Context, Credential) (QuotaSnapshot, error) {
	return QuotaSnapshot{}, t.err()
}

// acpTransport is Channel A: bridge the locally installed AiWork CLI to invoke
// _agentix/v2/dtcoder/activity/signin and _agentix/v2/account/snapshot.
//
// Status: NOT YET VERIFIED (design T0-2). The two wire method names exist in
// the desktop binary, but ACP's stdio adapter only exposes the standard ACP
// methods (they answer -32601 Method not found), and the CLI only carries the
// desktop's currently logged-in account (so it cannot serve a pooled
// multi-account CPA at all). Use the http transport instead.
func acpTransport() CheckinTransport {
	return unverifiedTransport{
		name: TransportACP,
		code: "transport_unverified",
		msg:  "ACP check-in transport is not verified yet (design T0-2); use checkin_transport=http",
	}
}

// parseCheckinStatusJSON decodes a status probe payload. Accepted keys follow
// the design draft and tolerate both snake_case and camelCase spellings.
func parseCheckinStatusJSON(body []byte) (CheckinStatus, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return CheckinStatus{}, failure("invalid_upstream", "check-in status response is not a JSON object", 502)
	}
	if data, ok := doc["data"]; ok && len(bytes.TrimSpace(data)) > 0 && bytes.TrimSpace(data)[0] == '{' {
		if err := json.Unmarshal(data, &doc); err != nil {
			return CheckinStatus{}, failure("invalid_upstream", "check-in status data is invalid", 502)
		}
	}
	status := CheckinStatus{}
	for _, key := range []string{"checked_in", "checkedIn", "signed_in", "signedIn", "today_signed", "already_checked_in"} {
		if raw, ok := doc[key]; ok {
			var b bool
			if json.Unmarshal(raw, &b) == nil {
				status.CheckedIn = b
				break
			}
		}
	}
	for _, key := range []string{"today_points", "todayPoints", "today_credits", "awarded_credits", "reward"} {
		if raw, ok := doc[key]; ok {
			var f flexFloat
			if json.Unmarshal(raw, &f) == nil {
				status.TodayPoints = float64(f)
				break
			}
		}
	}
	if raw, ok := doc["message"]; ok {
		_ = json.Unmarshal(raw, &status.Message)
	}
	return status, nil
}

// classifyCheckinCode maps business codes to outcomes.
//
// Codes are carried as strings or numbers, hence flexInt64. The exact AiWork
// code table is part of T0-2; this function centralises the mapping so only one
// place needs updating after capture. Currently:
//
//	0            -> success
//	alreadyCode  -> idempotent done (already checked in today)
//	rateLimit    -> explicit error, never treated as success
//	other        -> error carrying the upstream code
const (
	checkinAlreadyCode = 0 // placeholder mapping is driven by the status probe
	checkinRateLimit   = 9074
)

func classifyCheckinCode(code int64) (already bool, err error) {
	if code == 0 {
		return false, nil
	}
	if code == checkinRateLimit {
		return false, failure("checkin_rate_limited", "AiWork rejected the check-in due to device-level rate limiting", 429)
	}
	e := failure("checkin_failed", "AiWork check-in failed", 502)
	e.UpstreamCode = strconv.FormatInt(code, 10)
	return false, e
}

// parseQuotaSnapshotJSON accepts the account snapshot payload and normalizes
// the credit fields.
func parseQuotaSnapshotJSON(body []byte) (QuotaSnapshot, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return QuotaSnapshot{}, failure("invalid_upstream", "quota snapshot is not a JSON object", 502)
	}
	if data, ok := doc["data"]; ok && len(bytes.TrimSpace(data)) > 0 && bytes.TrimSpace(data)[0] == '{' {
		if err := json.Unmarshal(data, &doc); err != nil {
			return QuotaSnapshot{}, failure("invalid_upstream", "quota snapshot data is invalid", 502)
		}
	}
	snap := QuotaSnapshot{FetchedAt: timeNow().UTC()}
	pick := func(keys ...string) (float64, bool) {
		for _, key := range keys {
			raw, ok := doc[key]
			if !ok {
				continue
			}
			var f flexFloat
			if json.Unmarshal(raw, &f) == nil {
				return float64(f), true
			}
		}
		return 0, false
	}
	if v, ok := pick("total_credits", "totalCredits", "total"); ok {
		snap.Total = v
	}
	if v, ok := pick("used_credits", "usedCredits", "used"); ok {
		snap.Used = v
	}
	if v, ok := pick("remaining_credits", "remainingCredits", "remaining"); ok {
		snap.Remaining = v
	}
	if v, ok := pick("awarded_credits", "awardedCredits"); ok {
		snap.Awarded = v
	}
	if v, ok := pick("estimated_credits", "estimatedCredits"); ok {
		snap.Estimated = v
	}
	if raw, ok := doc["ide_quota_status"]; ok {
		_ = json.Unmarshal(raw, &snap.IDEQuota)
	}
	if _, ok := doc["remaining_credits"]; !ok {
		if _, ok := doc["remainingCredits"]; !ok {
			if _, ok := doc["remaining"]; !ok && snap.Total > 0 {
				snap.Remaining = snap.Total - snap.Used
			}
		}
	}
	if strings.TrimSpace(snap.IDEQuota) == "" && snap.Total == 0 && snap.Remaining == 0 && snap.Used == 0 {
		return QuotaSnapshot{}, failure("invalid_upstream", "quota snapshot contains no recognisable credit fields", 502)
	}
	return snap, nil
}
