package aiwork

import (
	"context"
	"strconv"
	"time"
)

// QuotaDescribeResponse is the quota.describe result.
type QuotaDescribeResponse struct {
	SupportedProviders []string `json:"supported_providers,omitempty"`
	DisplayName        string   `json:"display_name,omitempty"`
	SupportsReset      bool     `json:"supports_reset,omitempty"`
}

// QuotaFetchRequest is the quota.fetch RPC request.
type QuotaFetchRequest struct {
	AuthIndex      string            `json:"auth_index"`
	AuthID         string            `json:"auth_id"`
	Provider       string            `json:"provider"`
	StorageJSON    []byte            `json:"storage_json,omitempty"`
	Metadata       map[string]any    `json:"metadata,omitempty"`
	Attributes     map[string]string `json:"attributes,omitempty"`
	HostCallbackID string            `json:"host_callback_id,omitempty"`
}

// QuotaMetric is one CPA quota summary line.
type QuotaMetric struct {
	Key      string  `json:"key"`
	Label    string  `json:"label"`
	Value    float64 `json:"value"`
	Unit     string  `json:"unit,omitempty"`
	Format   string  `json:"format,omitempty"`
	Currency string  `json:"currency,omitempty"`
}

// QuotaFetchResponse is the quota.fetch result.
type QuotaFetchResponse struct {
	Summary []QuotaMetric `json:"summary,omitempty"`
}

type cachedQuota struct {
	snapshot QuotaSnapshot
	// err records the last fetch failure so the guard fails open quickly
	// instead of retrying an unavailable transport on every request.
	err error
	at  time.Time
}

// quotaIdentifier answers quota.identifier.
func quotaIdentifier() any {
	return map[string]string{"identifier": Provider}
}

// quotaDescribe answers quota.describe.
func quotaDescribe() any {
	return QuotaDescribeResponse{SupportedProviders: []string{Provider}, DisplayName: "AiWork", SupportsReset: false}
}

// quotaFetch implements quota.fetch for one credential.
func (s *Service) quotaFetch(ctx context.Context, raw []byte, call func(string, []byte) ([]byte, error)) (any, error) {
	var req QuotaFetchRequest
	if err := decodeObject(raw, &req); err != nil {
		return nil, err
	}
	if req.Provider != "" && req.Provider != Provider {
		return nil, failure("invalid_credentials", "quota.fetch requires AiWork credentials", 400)
	}
	cred, handled, err := credentialFromJSON(req.StorageJSON)
	if err != nil {
		return nil, err
	}
	if !handled {
		return nil, failure("invalid_credentials", "quota.fetch requires cpa-aiwork-account/v1 credentials", 400)
	}
	if err := cred.Validate(); err != nil {
		return nil, err
	}
	snap, err := s.snapshot(ctx, cred, req.HostCallbackID, call)
	if err != nil {
		return nil, err
	}
	return QuotaFetchResponse{
		Summary: []QuotaMetric{
			{Key: "remaining", Label: "剩余积分", Value: snap.Remaining, Unit: "credits", Format: "number"},
			{Key: "total", Label: "总积分", Value: snap.Total, Unit: "credits", Format: "number"},
			{Key: "used", Label: "已用积分", Value: snap.Used, Unit: "credits", Format: "number"},
		},
	}, nil
}

// transportFor selects the configured check-in transport.
func (s *Service) transportFor() CheckinTransport {
	if s.newTransport != nil {
		return s.newTransport
	}
	if s.Config().CheckinTransport == TransportHTTP {
		return httpTransport()
	}
	return acpTransport()
}

// cacheQuotaSnapshot stores a fresh snapshot in the shared quota cache.
func (s *Service) cacheQuotaSnapshot(id string, snap QuotaSnapshot) {
	if id == "" {
		return
	}
	s.guardMu.Lock()
	if s.quotaCache == nil {
		s.quotaCache = make(map[string]*cachedQuota)
	}
	s.quotaCache[id] = &cachedQuota{snapshot: snap, at: timeNow()}
	s.guardMu.Unlock()
}

// refreshSnapshot bypasses the TTL cache and queries the transport directly,
// updating the cache on success. Used by the panel's manual refresh actions.
func (s *Service) refreshSnapshot(ctx context.Context, cred Credential, call func(string, []byte) ([]byte, error)) (QuotaSnapshot, error) {
	snap, err := s.transportFor().Snapshot(withHostCall(ctx, call), cred)
	if err != nil {
		return QuotaSnapshot{}, err
	}
	s.cacheQuotaSnapshot(cred.ID(), snap)
	return snap, nil
}

func (s *Service) cachedQuotaSnapshot(id string) (QuotaSnapshot, bool) {
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	entry := s.quotaCache[id]
	if entry == nil || entry.err != nil {
		return QuotaSnapshot{}, false
	}
	return entry.snapshot, true
}

// snapshot returns a cached-or-fresh quota snapshot for cred. Failures are
// cached for the guard TTL so an unavailable transport cannot stall requests.
func (s *Service) snapshot(ctx context.Context, cred Credential, callbackID string, call func(string, []byte) ([]byte, error)) (QuotaSnapshot, error) {
	_ = callbackID
	_ = call
	id := cred.ID()
	ttl := time.Duration(s.Config().QuotaGuardTTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = time.Duration(DefaultQuotaGuardTTLSeconds) * time.Second
	}
	s.guardMu.Lock()
	if s.quotaCache != nil {
		if entry := s.quotaCache[id]; entry != nil && timeNow().Sub(entry.at) < ttl {
			s.guardMu.Unlock()
			if entry.err != nil {
				return QuotaSnapshot{}, entry.err
			}
			return entry.snapshot, nil
		}
	}
	s.guardMu.Unlock()

	snap, err := s.transportFor().Snapshot(withHostCall(ctx, call), cred)
	if err != nil {
		s.guardMu.Lock()
		if s.quotaCache == nil {
			s.quotaCache = make(map[string]*cachedQuota)
		}
		s.quotaCache[id] = &cachedQuota{err: err, at: timeNow()}
		s.guardMu.Unlock()
		return QuotaSnapshot{}, err
	}
	s.guardMu.Lock()
	if s.quotaCache == nil {
		s.quotaCache = make(map[string]*cachedQuota)
	}
	s.quotaCache[id] = &cachedQuota{snapshot: snap, at: timeNow()}
	s.guardMu.Unlock()
	return snap, nil
}

// checkCreditGuard enforces min_credit_threshold.
//
// Fail-open on purpose: the snapshot depends on a check-in transport that is
// still unverified (T0-2). A guard that blocked traffic whenever the snapshot
// is unavailable would take the entire gateway down with it, so an unusable
// snapshot only disables the guard for this request.
func (s *Service) checkCreditGuard(ctx context.Context, cred Credential, callbackID string, call func(string, []byte) ([]byte, error)) error {
	threshold := s.Config().MinCreditThreshold
	if threshold <= 0 {
		return nil
	}
	snap, err := s.snapshot(ctx, cred, callbackID, call)
	if err != nil {
		return nil // fail-open (see doc comment)
	}
	if snap.Remaining < threshold {
		guarded := failure("credit_below_threshold", "AiWork account remaining credits are below min_credit_threshold", 429)
		guarded.RetryAfter = "60"
		guarded.CredentialScoped = true
		return guarded
	}
	return nil
}

// snapshotSummaryText renders a short dashboard line.
func snapshotSummaryText(snap QuotaSnapshot) string {
	if snap.Total == 0 && snap.Remaining == 0 && snap.Used == 0 {
		return "n/a"
	}
	return "remaining=" + formatFloat(snap.Remaining) + " used=" + formatFloat(snap.Used) + " total=" + formatFloat(snap.Total)
}

func formatFloat(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}
