package aiwork

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

//go:embed assets/panel.html
var panelHTML []byte

// PluginID is the plugin identity used for registry, config, and mount paths
// (plugins.configs.cpa-aiwork, /v0/{management,resource}/plugins/cpa-aiwork).
// It is distinct from Provider ("aiwork"), which is the auth/model provider key.
const PluginID = "cpa-aiwork"

// ManagementBasePath is the prefix for every plugin management route.
const ManagementBasePath = "/v0/management/plugins/" + PluginID

// ManagementResourceBasePath is the prefix for plugin-served static resources.
const ManagementResourceBasePath = "/v0/resource/plugins/" + PluginID

// ManagementResult is returned by HandleManagement for plugin-owned routes.
type ManagementResult struct {
	StatusCode int
	Headers    map[string][]string
	Body       []byte
}

// PanelResourcePath is the relative resource route registered with CPA.
const PanelResourcePath = "/panel"

func jsonManagementResult(status int, payload any) (ManagementResult, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return ManagementResult{}, failure("internal_error", "cannot encode management response", 500)
	}
	return ManagementResult{
		StatusCode: status,
		Headers: map[string][]string{
			"Content-Type":  {"application/json; charset=utf-8"},
			"Cache-Control": {"no-store"},
		},
		Body: raw,
	}, nil
}

func errManagementResult(err error) (ManagementResult, error) {
	detail := errorResult(err)
	body, _ := json.Marshal(map[string]any{"error": map[string]any{"code": detail.Code, "message": detail.Message}})
	return ManagementResult{
		StatusCode: detail.HTTPStatus,
		Headers: map[string][]string{
			"Content-Type":  {"application/json; charset=utf-8"},
			"Cache-Control": {"no-store"},
		},
		Body: body,
	}, nil
}

// HandleManagement dispatches plugin-owned management and resource routes.
// CPA authenticates the /v0/management prefix with the management key before
// forwarding here; management responses always carry Cache-Control: no-store.
func (s *Service) HandleManagement(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), method, path string, query url.Values, body []byte, pluginVersion string) (ManagementResult, error) {
	base := ManagementBasePath
	resBase := ManagementResourceBasePath
	result, err := s.dispatchManagement(ctx, callbackID, call, method, path, base, resBase, query, body, pluginVersion)
	if err != nil {
		return errManagementResult(err)
	}
	return result, nil
}

func queryBool(query url.Values, key string) bool {
	if query == nil {
		return false
	}
	v := strings.TrimSpace(query.Get(key))
	return v == "1" || strings.EqualFold(v, "true")
}

func (s *Service) dispatchManagement(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), method, path, base, resBase string, query url.Values, body []byte, pluginVersion string) (ManagementResult, error) {
	switch {
	case method == http.MethodGet && (path == resBase+PanelResourcePath || path == PanelResourcePath):
		return ManagementResult{
			StatusCode: http.StatusOK,
			Headers: map[string][]string{
				"Content-Type":  {"text/html; charset=utf-8"},
				"Cache-Control": {"no-store"},
			},
			Body: panelHTML,
		}, nil

	case method == http.MethodGet && path == base+"/status":
		return jsonManagementResult(http.StatusOK, s.statusPayload(pluginVersion))

	case method == http.MethodGet && path == base+"/dashboard":
		resp, err := s.buildDashboard(ctx, callbackID, call, queryBool(query, "refresh"), pluginVersion)
		if err != nil {
			return ManagementResult{}, err
		}
		return jsonManagementResult(http.StatusOK, resp)

	case method == http.MethodGet && path == base+"/usage":
		resp, err := s.buildUsage(ctx, callbackID, call, queryBool(query, "refresh"), pluginVersion)
		if err != nil {
			return ManagementResult{}, err
		}
		return jsonManagementResult(http.StatusOK, resp)

	case method == http.MethodPost && path == base+"/capture-local":
		return s.handleCaptureLocal(call, body)

	case method == http.MethodPost && path == base+"/renew":
		return s.handleRenew(ctx, callbackID, call, body)

	case method == http.MethodPost && path == base+"/credits":
		return s.handleCredits(ctx, callbackID, call, body)

	case method == http.MethodPost && path == base+"/checkin":
		return s.handleManualCheckin(ctx, call, body)

	case method == http.MethodGet && path == base+"/models":
		return s.handleModels(ctx, callbackID, call, query)

	case method == http.MethodGet && path == base+"/settings":
		return jsonManagementResult(http.StatusOK, map[string]any{
			"config":    s.Config(),
			"fields":    ConfigFields(),
			"scheduler": s.schedulerView(s.loadSchedulerState(), timeNow()),
		})

	case method == http.MethodPut && path == base+"/settings":
		next, err := s.UpdateConfig(body)
		if err != nil {
			return ManagementResult{}, err
		}
		s.wakeScheduler()
		return jsonManagementResult(http.StatusOK, map[string]any{"config": next})

	case method == http.MethodPost && path == base+"/transfer/preview":
		resp, err := s.previewTransfer(ctx, body, call)
		if err != nil {
			return ManagementResult{}, err
		}
		return jsonManagementResult(http.StatusOK, resp)

	case method == http.MethodPost && path == base+"/transfer/export":
		env, err := s.transferExport(ctx, body, call)
		if err != nil {
			return ManagementResult{}, err
		}
		return jsonManagementResult(http.StatusOK, map[string]any{
			"schema":      TransferSchema,
			"accounts":    env.Accounts,
			"exported_at": env.ExportedAt,
			"count":       len(env.Accounts),
		})

	case method == http.MethodPost && path == base+"/transfer/import":
		resp, err := s.transferImport(ctx, body, call)
		if err != nil {
			return ManagementResult{}, err
		}
		return jsonManagementResult(http.StatusOK, resp)

	case method == http.MethodPost && path == base+"/switch-desktop":
		return s.handleDesktopSwitch(ctx, callbackID, call, body)

	case method == http.MethodPost && path == base+"/login/start":
		return s.handleLoginStart(ctx, callbackID, call, body)

	case method == http.MethodPost && path == base+"/login/poll":
		return s.handleLoginPoll(ctx, callbackID, call, body)

	case method == http.MethodPost && path == base+"/login/cancel":
		return s.handleLoginCancel(ctx, callbackID, call, body)

	default:
		return ManagementResult{}, failure("not_found", "unknown cpa-aiwork management route", 404)
	}
}

// accountView is the masked dashboard representation of one account.
type accountView struct {
	AuthIndex        string             `json:"auth_index,omitempty"`
	ID               string             `json:"id"`
	Site             string             `json:"site"`
	DisplayName      string             `json:"display_name"`
	Email            string             `json:"email"`
	Phone            string             `json:"phone"`
	UID              string             `json:"uid"`
	ExpiresAt        string             `json:"expires_at"`
	Expired          bool               `json:"expired"`
	Disabled         bool               `json:"disabled"`
	HasRouterKey     bool               `json:"has_router_api_key"`
	RouterKeyMask    string             `json:"router_api_key"`
	HasDesktopData   bool               `json:"has_desktop_bundle"`
	DesktopShared    bool               `json:"desktop_shared"`
	Note             string             `json:"note"`
	Priority         int                `json:"priority"`
	FileName         string             `json:"file_name"`
	ModelCount       int                `json:"model_count"`
	ModelSnapshot    []string           `json:"model_snapshot,omitempty"`
	Quota            *QuotaSnapshot     `json:"quota,omitempty"`
	QuotaSummary     string             `json:"quota_summary,omitempty"`
	Checkin          any                `json:"checkin,omitempty"`
	CheckinSupported bool               `json:"checkin_supported"`
	DailyStatus      dailyCheckinStatus `json:"daily_status"`
	Error            string             `json:"error,omitempty"`
	DesktopSync      map[string]any     `json:"desktop_token_sync,omitempty"`
}

type loadedAccount struct {
	entry hostAuthEntry
	cred  Credential
}

// loadAccounts reads every AiWork credential currently known to the host.
func (s *Service) loadAccounts(call func(string, []byte) ([]byte, error)) ([]loadedAccount, error) {
	entries, err := hostAuthList(call)
	if err != nil {
		return nil, err
	}
	out := make([]loadedAccount, 0, len(entries))
	for _, entry := range entries {
		cred, loadErr := hostAuthLoad(call, entry.AuthIndex)
		if loadErr != nil {
			continue
		}
		out = append(out, loadedAccount{entry: entry, cred: cred})
	}
	return out, nil
}

// refreshAccountData live-probes quota and today's check-in status for every
// enabled account (bounded concurrency). It returns snapshot error messages
// keyed by account id; status probe failures are non-fatal.
func (s *Service) refreshAccountData(ctx context.Context, call func(string, []byte) ([]byte, error), accounts []loadedAccount, day string, now time.Time) map[string]string {
	errs := make(map[string]string)
	var mu sync.Mutex
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i := range accounts {
		la := accounts[i]
		if la.entry.Disabled || la.cred.Disabled {
			continue
		}
		wg.Add(1)
		go func(idx int, la loadedAccount) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			id := la.cred.ID()
			cred := la.cred
			// Backfill nickname / email / phone for accounts that have no
			// human-readable identity yet so the panel can tell them apart.
			// Expired access tokens are rotated once on the way (persisted
			// together with the profile, keeping the existing auth file name).
			if profileMissing(cred) {
				if updated, changed, enrichErr := s.enrichCredentialProfile(ctx, cred, "", call); enrichErr == nil && changed {
					if saveErr := saveCredentialToHostAs(call, updated, la.entry.Name); saveErr == nil {
						cred = updated
						accounts[idx].cred = updated
					}
				}
			}
			if _, err := s.refreshSnapshot(ctx, cred, call); err != nil {
				mu.Lock()
				errs[id] = errorResult(err).Message
				mu.Unlock()
			}
			// Only sites with a check-in feature are probed; the Overseas
			// deployment has no sign-in activity (its endpoint returns 500).
			if CheckinSupported(cred.Site) {
				if status, err := s.transportFor().Status(withHostCall(ctx, call), cred); err == nil {
					s.recordProbeStatus(id, day, status.CheckedIn, status.Message, now)
				}
			}
		}(i, la)
	}
	wg.Wait()
	return errs
}

func (s *Service) accountViewFor(la loadedAccount, st *schedulerState, day string, now time.Time, refreshErr string) accountView {
	cred := la.cred
	fileName, _ := cred.FileName()
	checkinSupported := CheckinSupported(cred.Site)
	expired := credentialExpired(cred, now)
	daily := s.resolveDailyStatus(cred.ID(), st, day, now)
	if !checkinSupported {
		daily = unsupportedDailyStatus(day, now)
	} else if expired && !dailyStatusCompleted(daily.Outcome) {
		// A dead token can never complete today's check-in: surface it as
		// failed instead of a misleading "pending".
		daily = dailyCheckinStatus{Day: day, Outcome: "failed", Message: "访问令牌已过期，无法签到；请续期或重新登录", At: now.UTC().Format(time.RFC3339)}
	} else if expired {
		// Keep the factual "already/done" outcome but flag the dead token.
		daily.Message = strings.TrimSpace("令牌已过期；" + daily.Message)
	}
	view := accountView{
		AuthIndex:        la.entry.AuthIndex,
		ID:               cred.ID(),
		Site:             cred.Site,
		DisplayName:      cred.DisplayName,
		Email:            MaskEmail(cred.Email),
		Phone:            MaskPhone(cred.Phone),
		UID:              cred.UID,
		ExpiresAt:        cred.Auth.ExpiresAt,
		Expired:          expired,
		Disabled:         cred.Disabled || la.entry.Disabled,
		HasRouterKey:     strings.TrimSpace(cred.Auth.RouterAPIKey) != "",
		RouterKeyMask:    MaskSecret(cred.Auth.RouterAPIKey),
		HasDesktopData:   bundleHasContent(cred.DesktopBundle),
		DesktopShared:    cred.SharesLoginWithDesktop(),
		Note:             cred.Note,
		Priority:         cred.Priority,
		FileName:         fileName,
		ModelCount:       len(cred.ModelSnapshot),
		ModelSnapshot:    append([]string(nil), cred.ModelSnapshot...),
		CheckinSupported: checkinSupported,
		DailyStatus:      daily,
		Error:            refreshErr,
	}
	if cached, ok := s.cachedQuotaSnapshot(cred.ID()); ok {
		snap := cached
		view.Quota = &snap
		view.QuotaSummary = snapshotSummaryText(snap)
	}
	if st != nil && checkinSupported {
		if rec, ok := st.Handled[cred.ID()]; ok && (rec.WindowDay == day || rec.SubmissionDay == day) {
			view.Checkin = rec
		}
	}
	return view
}

func (s *Service) buildDashboard(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), refresh bool, pluginVersion string) (map[string]any, error) {
	accounts, err := s.loadAccounts(call)
	if err != nil {
		return nil, err
	}
	loc := shanghaiLocation()
	now := timeNow()
	day := businessDay(now, loc)
	st := s.loadSchedulerState()
	st.resetIfNewDay(day)
	var refreshErrs map[string]string
	if refresh {
		refreshErrs = s.refreshAccountData(ctx, call, accounts, day, now)
	}
	views := make([]accountView, 0, len(accounts))
	for _, la := range accounts {
		views = append(views, s.accountViewFor(la, st, day, now, refreshErrs[la.cred.ID()]))
	}
	return map[string]any{
		"name":               Provider,
		"version":            pluginVersion,
		"day":                day,
		"config":             s.Config(),
		"fields":             ConfigFields(),
		"scheduler":          s.schedulerView(st, now),
		"desktop_switch":     s.desktopSwitchStatusView(),
		"desktop_token_sync": s.desktopSyncStatusView(),
		"accounts":           views,
		"count":              len(views),
	}, nil
}

type usageSite struct {
	Site      string  `json:"site"`
	Accounts  int     `json:"accounts"`
	Total     float64 `json:"total"`
	Used      float64 `json:"used"`
	Remaining float64 `json:"remaining"`
}

type usageAccount struct {
	ID               string             `json:"id"`
	Site             string             `json:"site"`
	DisplayName      string             `json:"display_name"`
	Email            string             `json:"email"`
	Phone            string             `json:"phone"`
	UID              string             `json:"uid"`
	Disabled         bool               `json:"disabled"`
	Expired          bool               `json:"expired"`
	HasRouterKey     bool               `json:"has_router_api_key"`
	Note             string             `json:"note"`
	Priority         int                `json:"priority"`
	ModelCount       int                `json:"model_count"`
	Quota            *QuotaSnapshot     `json:"quota,omitempty"`
	QuotaSummary     string             `json:"quota_summary,omitempty"`
	CheckinSupported bool               `json:"checkin_supported"`
	DailyStatus      dailyCheckinStatus `json:"daily_status"`
	ExpiresAt        string             `json:"expires_at"`
	Error            string             `json:"error,omitempty"`
}

type usageCheckinRecord struct {
	ID          string `json:"id"`
	Site        string `json:"site"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email,omitempty"`
	Phone       string `json:"phone,omitempty"`
	Outcome     string `json:"outcome"`
	Message     string `json:"message,omitempty"`
	At          string `json:"at,omitempty"`
	Uncertain   bool   `json:"uncertain,omitempty"`
}

type usageModelAccount struct {
	ID          string   `json:"id"`
	Site        string   `json:"site"`
	DisplayName string   `json:"display_name"`
	Email       string   `json:"email,omitempty"`
	Phone       string   `json:"phone,omitempty"`
	Count       int      `json:"count"`
	Models      []string `json:"models"`
}

// buildUsage aggregates credit, check-in and model-catalog data for the
// "用量与积分统计" tab. With refresh=true it live-probes quota and today's
// check-in status first.
func (s *Service) buildUsage(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), refresh bool, pluginVersion string) (map[string]any, error) {
	accounts, err := s.loadAccounts(call)
	if err != nil {
		return nil, err
	}
	loc := shanghaiLocation()
	now := timeNow()
	day := businessDay(now, loc)
	st := s.loadSchedulerState()
	st.resetIfNewDay(day)
	var refreshErrs map[string]string
	if refresh {
		refreshErrs = s.refreshAccountData(ctx, call, accounts, day, now)
	}

	totals := map[string]any{
		"total_accounts":    0,
		"active_accounts":   0,
		"cn_accounts":       0,
		"overseas_accounts": 0,
		"total_credits":     0.0,
		"used_credits":      0.0,
		"remaining_credits": 0.0,
		"usage_percent":     0.0,
		"today_checked_in":  0,
		"today_pending":     0,
		"today_failed":      0,
		"today_uncertain":   0,
		"today_unsupported": 0,
		"unique_models":     0,
		"cn_models":         0,
		"overseas_models":   0,
	}
	var totalCredits, usedCredits, remainingCredits float64
	siteAgg := map[string]*usageSite{
		SiteCN:       {Site: SiteCN},
		SiteOverseas: {Site: SiteOverseas},
	}
	usageAccounts := make([]usageAccount, 0, len(accounts))
	records := make([]usageCheckinRecord, 0, len(accounts))
	modelAccounts := make([]usageModelAccount, 0, len(accounts))
	uniqueModels := map[string]struct{}{}
	siteModels := map[string]map[string]struct{}{SiteCN: {}, SiteOverseas: {}}
	var cnCount, overseasCount, activeCount int
	var checkedIn, pendingCount, failedCount, uncertainCount, unsupportedCount, checkinTotal int

	for _, la := range accounts {
		cred := la.cred
		view := s.accountViewFor(la, st, day, now, refreshErrs[cred.ID()])
		ua := usageAccount{
			ID:               view.ID,
			Site:             view.Site,
			DisplayName:      view.DisplayName,
			Email:            view.Email,
			Phone:            view.Phone,
			UID:              view.UID,
			Disabled:         view.Disabled,
			Expired:          view.Expired,
			HasRouterKey:     view.HasRouterKey,
			Note:             view.Note,
			Priority:         view.Priority,
			ModelCount:       view.ModelCount,
			Quota:            view.Quota,
			QuotaSummary:     view.QuotaSummary,
			CheckinSupported: view.CheckinSupported,
			DailyStatus:      view.DailyStatus,
			ExpiresAt:        view.ExpiresAt,
			Error:            view.Error,
		}
		usageAccounts = append(usageAccounts, ua)

		site := siteAgg[view.Site]
		if site == nil {
			site = &usageSite{Site: view.Site}
			siteAgg[view.Site] = site
		}
		site.Accounts++
		if view.Site == SiteCN {
			cnCount++
		} else if view.Site == SiteOverseas {
			overseasCount++
		}
		if !view.Disabled {
			activeCount++
		}
		if view.Quota != nil {
			totalCredits += view.Quota.Total
			usedCredits += view.Quota.Used
			remainingCredits += view.Quota.Remaining
			site.Total += view.Quota.Total
			site.Used += view.Quota.Used
			site.Remaining += view.Quota.Remaining
		}

		outcome := view.DailyStatus.Outcome
		if !view.CheckinSupported || outcome == "unsupported" {
			// Sites without a check-in feature are tracked separately and never
			// counted as pending/failed.
			unsupportedCount++
		} else {
			checkinTotal++
			switch {
			case dailyStatusCompleted(outcome):
				checkedIn++
			case outcome == "failed" || outcome == "rate_limited":
				failedCount++
			case outcome == "uncertain":
				uncertainCount++
			default:
				pendingCount++
			}
			if outcome != "" {
				records = append(records, usageCheckinRecord{
					ID:          view.ID,
					Site:        view.Site,
					DisplayName: view.DisplayName,
					Email:       view.Email,
					Phone:       view.Phone,
					Outcome:     outcome,
					Message:     view.DailyStatus.Message,
					At:          view.DailyStatus.At,
					Uncertain:   view.DailyStatus.Uncertain,
				})
			}
		}

		models := append([]string(nil), cred.ModelSnapshot...)
		ma := usageModelAccount{ID: view.ID, Site: view.Site, DisplayName: view.DisplayName, Email: view.Email, Phone: view.Phone, Count: len(models), Models: models}
		modelAccounts = append(modelAccounts, ma)
		for _, m := range models {
			uniqueModels[m] = struct{}{}
			if siteModels[view.Site] != nil {
				siteModels[view.Site][m] = struct{}{}
			}
		}
	}

	totals["total_accounts"] = len(usageAccounts)
	totals["active_accounts"] = activeCount
	totals["cn_accounts"] = cnCount
	totals["overseas_accounts"] = overseasCount
	totals["total_credits"] = totalCredits
	totals["used_credits"] = usedCredits
	totals["remaining_credits"] = remainingCredits
	if totalCredits > 0 {
		totals["usage_percent"] = (usedCredits / totalCredits) * 100
	}
	totals["today_checked_in"] = checkedIn
	totals["today_pending"] = pendingCount
	totals["today_failed"] = failedCount
	totals["today_uncertain"] = uncertainCount
	totals["today_unsupported"] = unsupportedCount
	totals["unique_models"] = len(uniqueModels)
	totals["cn_models"] = len(siteModels[SiteCN])
	totals["overseas_models"] = len(siteModels[SiteOverseas])

	sites := make([]usageSite, 0, len(siteAgg))
	for _, id := range []string{SiteCN, SiteOverseas} {
		if agg := siteAgg[id]; agg != nil && agg.Accounts > 0 {
			sites = append(sites, *agg)
		}
	}

	return map[string]any{
		"generated_at": now.UTC().Format(time.RFC3339),
		"version":      pluginVersion,
		"day":          day,
		"overview":     totals,
		"sites":        sites,
		"accounts":     usageAccounts,
		"checkin": map[string]any{
			"day":         day,
			"done":        checkedIn,
			"failed":      failedCount,
			"uncertain":   uncertainCount,
			"pending":     pendingCount,
			"unsupported": unsupportedCount,
			"total":       checkinTotal,
			"records":     records,
		},
		"models": map[string]any{
			"unique":        len(uniqueModels),
			"cn":            len(siteModels[SiteCN]),
			"overseas":      len(siteModels[SiteOverseas]),
			"accounts":      modelAccounts,
			"unique_models": sortedKeys(uniqueModels),
		},
	}, nil
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	// insertion sort keeps the helper dependency-free and stable for small N
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func (s *Service) handleCaptureLocal(call func(string, []byte) ([]byte, error), body []byte) (ManagementResult, error) {
	var req struct {
		Site       string `json:"site"`
		DryRun     bool   `json:"dry_run"`
		HomeDir    string `json:"home_dir,omitempty"`
		AppDataDir string `json:"app_data_dir,omitempty"`
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			return ManagementResult{}, failure("invalid_request", "capture-local request is not valid JSON", 400)
		}
	}
	if strings.TrimSpace(req.Site) == "" {
		req.Site = SiteCN
	}
	captured, err := CaptureLocal(req.Site, CaptureOptions{HomeDir: req.HomeDir, AppDataDir: req.AppDataDir})
	if err != nil {
		return ManagementResult{}, err
	}
	cred := captured.Credential
	summary := map[string]any{
		"site":         cred.Site,
		"uid":          cred.UID,
		"id":           cred.ID(),
		"display_name": cred.DisplayName,
		"email":        MaskEmail(cred.Email),
		"phone":        MaskPhone(cred.Phone),
		"expires_at":   cred.Auth.ExpiresAt,
		"file_name":    captured.FileName,
		"warnings":     captured.Warnings,
		"dry_run":      req.DryRun,
	}
	if req.DryRun {
		return jsonManagementResult(http.StatusOK, summary)
	}
	if err := saveCredentialToHost(call, cred, Credential{}); err != nil {
		return ManagementResult{}, err
	}
	summary["saved"] = true
	return jsonManagementResult(http.StatusOK, summary)
}

// resolveTargets loads the selected credentials (or all when empty).
func (s *Service) resolveTargets(call func(string, []byte) ([]byte, error), authIDs []string) ([]Credential, error) {
	entries, err := hostAuthList(call)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, id := range authIDs {
		if strings.TrimSpace(id) != "" {
			want[id] = true
		}
	}
	out := make([]Credential, 0, len(entries))
	for _, entry := range entries {
		cred, loadErr := hostAuthLoad(call, entry.AuthIndex)
		if loadErr != nil {
			continue
		}
		if len(want) == 0 || want[cred.ID()] {
			out = append(out, cred)
		}
	}
	if len(want) > 0 && len(out) != len(want) {
		return out, failure("auth_not_found", "one or more selected accounts were not found", 404)
	}
	return out, nil
}

func (s *Service) handleRenew(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), body []byte) (ManagementResult, error) {
	var req struct {
		AuthIDs          []string `json:"auth_ids"`
		ForceKeyExchange bool     `json:"force_key_exchange"`
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			return ManagementResult{}, failure("invalid_request", "renew request is not valid JSON", 400)
		}
	}
	targets, err := s.resolveTargets(call, req.AuthIDs)
	if err != nil {
		return ManagementResult{}, err
	}
	results := make([]map[string]any, 0, len(targets))
	for _, cred := range targets {
		next, refreshErr := s.refreshCredential(ctx, cred, callbackID, call, req.ForceKeyExchange)
		if refreshErr != nil {
			detail := errorResult(refreshErr)
			results = append(results, map[string]any{"id": cred.ID(), "ok": false, "code": detail.Code, "message": detail.Message})
			continue
		}
		// Best-effort: use the fresh token to backfill nickname / email / phone
		// so the panel can show who this account is.
		if updated, changed, enrichErr := s.enrichCredentialProfile(ctx, next, callbackID, call); enrichErr == nil && changed {
			next = updated
		}
		if saveErr := saveCredentialToHost(call, next, cred); saveErr != nil {
			detail := errorResult(saveErr)
			results = append(results, map[string]any{"id": cred.ID(), "ok": false, "code": detail.Code, "message": detail.Message})
			continue
		}
		results = append(results, map[string]any{"id": cred.ID(), "ok": true, "expires_at": next.Auth.ExpiresAt, "display_name": next.DisplayName, "email": MaskEmail(next.Email), "phone": MaskPhone(next.Phone)})
	}
	return jsonManagementResult(http.StatusOK, map[string]any{"results": results})
}

func (s *Service) handleCredits(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), body []byte) (ManagementResult, error) {
	var req struct {
		AuthIDs []string `json:"auth_ids"`
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			return ManagementResult{}, failure("invalid_request", "credits request is not valid JSON", 400)
		}
	}
	targets, err := s.resolveTargets(call, req.AuthIDs)
	if err != nil {
		return ManagementResult{}, err
	}
	results := make([]map[string]any, 0, len(targets))
	for _, cred := range targets {
		snap, snapErr := s.refreshSnapshot(ctx, cred, call)
		if snapErr != nil {
			detail := errorResult(snapErr)
			results = append(results, map[string]any{"id": cred.ID(), "ok": false, "code": detail.Code, "message": detail.Message})
			continue
		}
		if CheckinSupported(cred.Site) {
			if status, statusErr := s.transportFor().Status(withHostCall(ctx, call), cred); statusErr == nil {
				s.recordProbeStatus(cred.ID(), businessDay(timeNow(), shanghaiLocation()), status.CheckedIn, status.Message, timeNow())
			}
		}
		results = append(results, map[string]any{"id": cred.ID(), "ok": true, "snapshot": snap, "summary": snapshotSummaryText(snap)})
	}
	return jsonManagementResult(http.StatusOK, map[string]any{"results": results})
}

func (s *Service) handleManualCheckin(ctx context.Context, call func(string, []byte) ([]byte, error), body []byte) (ManagementResult, error) {
	var req struct {
		AuthIDs []string `json:"auth_ids"`
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			return ManagementResult{}, failure("invalid_request", "checkin request is not valid JSON", 400)
		}
	}
	targets, err := s.resolveTargets(call, req.AuthIDs)
	if err != nil {
		return ManagementResult{}, err
	}
	loc := shanghaiLocation()
	now := timeNow()
	day := businessDay(now, loc)
	ctx = withHostCall(ctx, call)
	state := s.loadSchedulerState()
	state.resetIfNewDay(day)
	results := make([]map[string]any, 0, len(targets))
	for _, cred := range targets {
		if !CheckinSupported(cred.Site) {
			results = append(results, map[string]any{
				"id":     cred.ID(),
				"result": "unsupported",
				"record": checkinRecord{WindowDay: day, Result: "unsupported", Message: checkinUnsupportedMessage, At: now.UTC().Format(time.RFC3339)},
			})
			continue
		}
		if state.handledOn(cred.ID(), day) {
			results = append(results, map[string]any{"id": cred.ID(), "result": "already_handled_today", "record": state.Handled[cred.ID()]})
			continue
		}
		rec := s.submitCheckin(ctx, cred, day, now)
		if rec.SubmissionDay != "" {
			state.Handled[cred.ID()] = rec
		}
		results = append(results, map[string]any{"id": cred.ID(), "record": rec})
	}
	if err := s.saveSchedulerState(state); err != nil {
		return ManagementResult{}, failure("state_write_failed", "cannot persist scheduler state", 500)
	}
	return jsonManagementResult(http.StatusOK, map[string]any{"day": day, "results": results})
}

func (s *Service) handleModels(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), query url.Values) (ManagementResult, error) {
	authID := ""
	if query != nil {
		authID = strings.TrimSpace(query.Get("auth_id"))
		if authID == "" {
			authID = strings.TrimSpace(query.Get("id"))
		}
	}
	var ids []string
	if authID != "" {
		ids = []string{authID}
	}
	targets, err := s.resolveTargets(call, ids)
	if err != nil {
		return ManagementResult{}, err
	}
	cfg := s.Config()
	accounts := make([]map[string]any, 0, len(targets))
	for _, cred := range targets {
		prefix := ""
		if site, ok := cred.SiteConfig(); ok {
			switch site.ID {
			case SiteCN:
				if cfg.CNModelPrefix {
					prefix = site.ModelPrefix
				}
			case SiteOverseas:
				if cfg.IntlModelPrefix {
					prefix = site.ModelPrefix
				}
			}
		}
		rawCred, err := marshalCredential(cred)
		if err != nil {
			continue
		}
		reqRaw, _ := json.Marshal(map[string]any{
			"AuthID":           cred.ID(),
			"AuthProvider":     Provider,
			"StorageJSON":      rawCred,
			"host_callback_id": callbackID,
		})
		resp, modelErr := s.models(ctx, "model.for_auth", reqRaw, call)
		if modelErr != nil {
			detail := errorResult(modelErr)
			accounts = append(accounts, map[string]any{
				"id": cred.ID(), "site": cred.Site, "display_name": cred.DisplayName,
				"email": MaskEmail(cred.Email), "phone": MaskPhone(cred.Phone), "prefix": prefix, "error": detail.Message,
			})
			continue
		}
		modelIDs := make([]string, 0, len(resp.Models))
		for _, m := range resp.Models {
			modelIDs = append(modelIDs, m.ID)
		}
		accounts = append(accounts, map[string]any{
			"id": cred.ID(), "site": cred.Site, "display_name": cred.DisplayName,
			"email": MaskEmail(cred.Email), "phone": MaskPhone(cred.Phone), "prefix": prefix,
			"models": modelIDs, "count": len(modelIDs),
		})
	}
	return jsonManagementResult(http.StatusOK, map[string]any{"accounts": accounts})
}
