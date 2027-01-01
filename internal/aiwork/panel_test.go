package aiwork

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const testVersion = "0.1.0-test"

func callManagement(t *testing.T, svc *Service, host *fakeHost, method, path string, body []byte) (ManagementResult, *Error) {
	t.Helper()
	res, err := svc.HandleManagement(context.Background(), "cb-1", host.call, method, path, url.Values{}, body, testVersion)
	if err != nil {
		return ManagementResult{}, asError(err)
	}
	return res, nil
}

func decodeManagementJSON(t *testing.T, res ManagementResult, target any) {
	t.Helper()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status %d: %s", res.StatusCode, res.Body)
	}
	if got := res.Headers["Cache-Control"]; len(got) == 0 || got[0] != "no-store" {
		t.Fatalf("management response must be no-store: %v", res.Headers)
	}
	if err := json.Unmarshal(res.Body, target); err != nil {
		t.Fatalf("invalid JSON body: %v (%s)", err, res.Body)
	}
}

func TestManagementDashboardMasksSecrets(t *testing.T) {
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	host := newFakeHost()
	cred := testCredential()
	host.addAuth("idx-1", "a.json", cred)

	res, apiErr := callManagement(t, svc, host, http.MethodGet, ManagementBasePath+"/dashboard", nil)
	if apiErr != nil {
		t.Fatalf("dashboard failed: %v", apiErr)
	}
	var body struct {
		Count    int           `json:"count"`
		Accounts []accountView `json:"accounts"`
	}
	decodeManagementJSON(t, res, &body)
	if body.Count != 1 || len(body.Accounts) != 1 {
		t.Fatalf("unexpected accounts: %+v", body)
	}
	view := body.Accounts[0]
	if view.ID != cred.ID() || view.Site != SiteCN || view.Email != "u***@example.com" {
		t.Fatalf("unexpected masked view: %+v", view)
	}
	if !view.HasRouterKey || view.RouterKeyMask != "****-old" {
		t.Fatalf("router key must be masked: %+v", view)
	}
	raw := string(res.Body)
	for _, secret := range []string{cred.Auth.AccessToken, cred.Auth.RefreshToken, cred.Auth.RouterAPIKey, cred.Email} {
		if strings.Contains(raw, secret) {
			t.Fatalf("dashboard leaked %q: %s", secret, raw)
		}
	}
}

func TestManagementSettingsReadWrite(t *testing.T) {
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	host := newFakeHost()

	res, apiErr := callManagement(t, svc, host, http.MethodPut, ManagementBasePath+"/settings", []byte(`{"auto_checkin_enabled":false,"max_concurrency":5}`))
	if apiErr != nil {
		t.Fatalf("settings update failed: %v", apiErr)
	}
	var updated struct {
		Config PluginConfig `json:"config"`
	}
	decodeManagementJSON(t, res, &updated)
	if updated.Config.AutoCheckinEnabled || updated.Config.MaxConcurrency != 5 {
		t.Fatalf("settings not applied: %+v", updated.Config)
	}

	res2, apiErr := callManagement(t, svc, host, http.MethodGet, ManagementBasePath+"/settings", nil)
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	var got struct {
		Config PluginConfig  `json:"config"`
		Fields []ConfigField `json:"fields"`
	}
	decodeManagementJSON(t, res2, &got)
	if len(got.Fields) != 10 || got.Config.MaxConcurrency != 5 {
		t.Fatalf("unexpected settings payload: %+v", got)
	}

	if res, _ := callManagement(t, svc, host, http.MethodPut, ManagementBasePath+"/settings", []byte(`{"checkin_transport":"smtp"}`)); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid settings must be rejected with 400, got %d: %s", res.StatusCode, res.Body)
	}
}

func TestManagementCaptureLocalDryRunAndSave(t *testing.T) {
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	host := newFakeHost()
	home := writeFixture(t, nil, nil)

	body, _ := json.Marshal(map[string]any{"site": SiteCN, "dry_run": true, "home_dir": home})
	res, apiErr := callManagement(t, svc, host, http.MethodPost, ManagementBasePath+"/capture-local", body)
	if apiErr != nil {
		t.Fatalf("dry run failed: %v", apiErr)
	}
	var summary struct {
		UID    string `json:"uid"`
		DryRun bool   `json:"dry_run"`
		Saved  bool   `json:"saved"`
	}
	decodeManagementJSON(t, res, &summary)
	if summary.UID != "uid-cn-1" || !summary.DryRun || summary.Saved {
		t.Fatalf("unexpected dry-run summary: %+v", summary)
	}
	if len(host.saved) != 0 {
		t.Fatalf("dry run must not save anything: %v", host.saved)
	}

	body, _ = json.Marshal(map[string]any{"site": SiteCN, "home_dir": home})
	res, apiErr = callManagement(t, svc, host, http.MethodPost, ManagementBasePath+"/capture-local", body)
	if apiErr != nil {
		t.Fatalf("capture failed: %v", apiErr)
	}
	var saved struct {
		ID       string   `json:"id"`
		Saved    bool     `json:"saved"`
		File     string   `json:"file_name"`
		Warnings []string `json:"warnings"`
	}
	decodeManagementJSON(t, res, &saved)
	if !saved.Saved || saved.File == "" {
		t.Fatalf("capture must save the credential: %+v", saved)
	}
	if _, ok := host.auths["saved:"+saved.File]; !ok {
		t.Fatalf("credential was saved as %q, host has %v", saved.File, host.saved)
	}

	// The captured account is now visible in the dashboard.
	res, apiErr = callManagement(t, svc, host, http.MethodGet, ManagementBasePath+"/dashboard", nil)
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	var dash struct {
		Count int `json:"count"`
	}
	decodeManagementJSON(t, res, &dash)
	if dash.Count != 1 {
		t.Fatalf("expected 1 account after capture, got %d", dash.Count)
	}
}

func TestManagementRenewPersistsRotatedTokens(t *testing.T) {
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	host := newFakeHost()
	cred := testCredential()
	cred.Note = "keep-note"
	cred.Priority = 4
	host.addAuth("idx-1", "a.json", cred)
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/api/v1/token/refresh") {
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-rot","refreshToken":"rt-rot","expiresIn":7200}}`)}
		}
		return httpResponse{StatusCode: 404}
	}

	res, apiErr := callManagement(t, svc, host, http.MethodPost, ManagementBasePath+"/renew", []byte(`{}`))
	if apiErr != nil {
		t.Fatalf("renew failed: %v", apiErr)
	}
	var out struct {
		Results []struct {
			ID string `json:"id"`
			OK bool   `json:"ok"`
		} `json:"results"`
	}
	decodeManagementJSON(t, res, &out)
	if len(out.Results) != 1 || !out.Results[0].OK || out.Results[0].ID != cred.ID() {
		t.Fatalf("unexpected renew result: %+v", out)
	}
	// Updates rewrite the auth file the host already tracks ("a.json") rather
	// than creating a second entry under a freshly derived name.
	if len(host.saved) != 1 || host.saved[0] != "a.json" {
		t.Fatalf("renew must keep the existing auth file name, saved=%v", host.saved)
	}
	saved, ok := host.auths["saved:a.json"]
	if !ok {
		t.Fatalf("renewed credential not persisted, saved=%v", host.saved)
	}
	cred2, handled, err := credentialFromJSON(saved.JSON)
	if err != nil || !handled {
		t.Fatalf("saved credential invalid: %v", err)
	}
	if cred2.Auth.AccessToken != "at-rot" || cred2.Auth.RefreshToken != "rt-rot" {
		t.Fatalf("rotated tokens missing: %+v", cred2.Auth)
	}
	if cred2.Note != "keep-note" || cred2.Priority != 4 || cred2.ProxyURL != cred.ProxyURL {
		t.Fatalf("host metadata must survive renew: %+v", cred2)
	}
}

func TestManagementCreditsAndCheckin(t *testing.T) {
	transport := &fakeTransport{
		status: CheckinStatus{CheckedIn: false},
		claim:  CheckinResult{Awarded: 5, Message: "ok"},
		snap:   QuotaSnapshot{Total: 20, Used: 5, Remaining: 15, FetchedAt: time.Now().UTC()},
	}
	svc := New()
	defer svc.Close()
	svc.newTransport = transport
	svc.SetConfigPath(t.TempDir() + "/config.json")
	host := newFakeHost()
	cred := testCredential()
	host.addAuth("idx-1", "a.json", cred)

	res, apiErr := callManagement(t, svc, host, http.MethodPost, ManagementBasePath+"/credits", []byte(`{}`))
	if apiErr != nil {
		t.Fatalf("credits failed: %v", apiErr)
	}
	var credits struct {
		Results []struct {
			OK      bool          `json:"ok"`
			Summary string        `json:"summary"`
			Snap    QuotaSnapshot `json:"snapshot"`
		} `json:"results"`
	}
	decodeManagementJSON(t, res, &credits)
	if len(credits.Results) != 1 || !credits.Results[0].OK || credits.Results[0].Snap.Remaining != 15 {
		t.Fatalf("unexpected credits result: %+v", credits)
	}

	res, apiErr = callManagement(t, svc, host, http.MethodPost, ManagementBasePath+"/checkin", []byte(`{}`))
	if apiErr != nil {
		t.Fatalf("checkin failed: %v", apiErr)
	}
	var first struct {
		Day     string `json:"day"`
		Results []struct {
			Record checkinRecord `json:"record"`
		} `json:"results"`
	}
	decodeManagementJSON(t, res, &first)
	if len(first.Results) != 1 || first.Results[0].Record.Result != "done" {
		t.Fatalf("unexpected checkin result: %+v", first)
	}
	if transport.claimCount() != 1 {
		t.Fatalf("expected exactly one claim, got %d", transport.claimCount())
	}

	// A second manual check-in on the same UTC+8 day must be rejected.
	res, apiErr = callManagement(t, svc, host, http.MethodPost, ManagementBasePath+"/checkin", []byte(`{}`))
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	var second struct {
		Results []struct {
			Result string `json:"result"`
		} `json:"results"`
	}
	decodeManagementJSON(t, res, &second)
	if len(second.Results) != 1 || second.Results[0].Result != "already_handled_today" {
		t.Fatalf("same-day manual retry must be blocked: %+v", second)
	}
	if transport.claimCount() != 1 {
		t.Fatalf("manual retry submitted another claim: %d", transport.claimCount())
	}
}

func TestManagementTransferEndpoints(t *testing.T) {
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	source := newFakeHost()
	cred := testCredential()
	source.addAuth("idx-1", "a.json", cred)

	res, apiErr := callManagement(t, svc, source, http.MethodPost, ManagementBasePath+"/transfer/export", []byte(`{}`))
	if apiErr != nil {
		t.Fatalf("export failed: %v", apiErr)
	}
	var exported struct {
		Schema   string       `json:"schema"`
		Count    int          `json:"count"`
		Accounts []Credential `json:"accounts"`
	}
	decodeManagementJSON(t, res, &exported)
	if exported.Schema != TransferSchema || exported.Count != 1 {
		t.Fatalf("unexpected export: %+v", exported)
	}
	rawExported, _ := json.Marshal(map[string]any{"accounts": exported.Accounts})

	res, apiErr = callManagement(t, svc, source, http.MethodPost, ManagementBasePath+"/transfer/preview", rawExported)
	if apiErr != nil {
		t.Fatalf("preview failed: %v", apiErr)
	}
	var preview transferPreviewResult
	decodeManagementJSON(t, res, &preview)
	if preview.Updated != 1 || preview.Added != 0 {
		t.Fatalf("existing account must preview as update: %+v", preview)
	}

	reqBody, _ := json.Marshal(map[string]any{"payload": json.RawMessage(rawExported)})
	target := newFakeHost()
	res, apiErr = callManagement(t, svc, target, http.MethodPost, ManagementBasePath+"/transfer/import", reqBody)
	if apiErr != nil {
		t.Fatalf("import failed: %v", apiErr)
	}
	var imported transferImportResult
	decodeManagementJSON(t, res, &imported)
	if imported.Imported != 1 {
		t.Fatalf("unexpected import result: %+v", imported)
	}
}

func TestManagementUnknownRoutesAndSwitchValidation(t *testing.T) {
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	host := newFakeHost()

	// Plugin errors surface as HTTP status codes on the management response.
	if res, _ := callManagement(t, svc, host, http.MethodGet, ManagementBasePath+"/nope", nil); res.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown route must be 404, got %d: %s", res.StatusCode, res.Body)
	}
	if res, _ := callManagement(t, svc, host, http.MethodPost, ManagementBasePath+"/switch-desktop", []byte(`{}`)); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("switch-desktop without auth_id must be 400, got %d: %s", res.StatusCode, res.Body)
	}

	res, apiErr := callManagement(t, svc, host, http.MethodGet, ManagementResourceBasePath+"/panel", nil)
	if apiErr != nil {
		t.Fatalf("panel failed: %v", apiErr)
	}
	if res.StatusCode != 200 || !strings.Contains(string(res.Body), "<html") {
		t.Fatalf("unexpected panel response: %d", res.StatusCode)
	}
	// The panel must surface a missing management key instead of leaving the
	// status section stuck on "加载中…" (the resource route is served without a
	// key, while /v0/management/* requires one).
	body := string(res.Body)
	for _, want := range []string{"未授权", "saveKey", "加载失败"} {
		if !strings.Contains(body, want) {
			t.Fatalf("panel HTML must mention %q so auth failures are visible", want)
		}
	}
}

func TestPanelHTMLUsesWorkBuddyLayoutAndAiWorkFlows(t *testing.T) {
	svc := New()
	defer svc.Close()
	host := newFakeHost()

	res, apiErr := callManagement(t, svc, host, http.MethodGet, ManagementResourceBasePath+"/panel", nil)
	if apiErr != nil {
		t.Fatalf("panel failed: %v", apiErr)
	}
	if ct := res.Headers["Content-Type"]; len(ct) == 0 || !strings.Contains(ct[0], "text/html") {
		t.Fatalf("unexpected panel content type: %v", res.Headers)
	}
	body := string(res.Body)
	for _, want := range []string{
		"AiWork 控制面板",
		`data-tab="overview"`, `data-tab="usage"`, `data-tab="config"`,
		"overview-strip", "credentialsContainer",
		"loginModal", "startBrowserLogin", "/login/start", "/login/poll",
		"/dashboard", "/usage", "/models?auth_id=",
		"/capture-local", "/renew", "/credits", "/checkin",
		"/transfer/preview", "/transfer/export", "/transfer/import",
		"/settings", "/switch-desktop",
		"cli-proxy-auth", "aiwork-cn", "aiwork-overseas",
		`id="saveKey"`,
		// account identity: nickname -> email -> phone -> id fallback + inline contact hints
		"acc.display_name || acc.email || acc.phone || acc.id",
		"function accountIdentityHints", "function appendIdentityHints",
		"邮箱", "手机", "a.phone",
		// check-in support flag: overseas site has no check-in feature
		"checkin_supported", "function isCheckinUnsupported", "case \"unsupported\"", "海外站点暂无签到功能",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("panel HTML must contain %q", want)
		}
	}
}

func callManagementQuery(t *testing.T, svc *Service, host *fakeHost, method, path string, query url.Values, body []byte) (ManagementResult, *Error) {
	t.Helper()
	res, err := svc.HandleManagement(context.Background(), "cb-1", host.call, method, path, query, body, testVersion)
	if err != nil {
		return ManagementResult{}, asError(err)
	}
	return res, nil
}

func TestManagementDashboardRefreshIncludesQuotaDailyAndScheduler(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 1, 30, 0, 0, time.UTC))() // 09:30 Asia/Shanghai
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	svc.newTransport = &fakeTransport{
		status: CheckinStatus{CheckedIn: true, Message: "sign-in"},
		snap:   QuotaSnapshot{Total: 100, Used: 40, Remaining: 60, FetchedAt: time.Date(2026, 12, 30, 1, 30, 0, 0, time.UTC)},
	}
	host := newFakeHost()
	cred := testCredential()
	cred.ModelSnapshot = []string{"glm-5.3", "kimi-k3"}
	host.addAuth("idx-1", "a.json", cred)

	res, apiErr := callManagementQuery(t, svc, host, http.MethodGet, ManagementBasePath+"/dashboard", url.Values{"refresh": {"1"}}, nil)
	if apiErr != nil {
		t.Fatalf("dashboard failed: %v", apiErr)
	}
	var body struct {
		Version  string         `json:"version"`
		Day      string         `json:"day"`
		Config   PluginConfig   `json:"config"`
		Fields   []ConfigField  `json:"fields"`
		Sched    map[string]any `json:"scheduler"`
		Count    int            `json:"count"`
		Accounts []accountView  `json:"accounts"`
	}
	decodeManagementJSON(t, res, &body)
	if body.Count != 1 || len(body.Accounts) != 1 || body.Day != "2026-12-30" || len(body.Fields) != 10 {
		t.Fatalf("unexpected dashboard envelope: %+v", body)
	}
	acc := body.Accounts[0]
	if acc.AuthIndex != "idx-1" || acc.ModelCount != 2 || acc.Quota == nil || acc.Quota.Remaining != 60 || acc.QuotaSummary == "" {
		t.Fatalf("dashboard account must include quota and model count: %+v", acc)
	}
	if acc.DailyStatus.Outcome != "already" || acc.DailyStatus.Day != "2026-12-30" {
		t.Fatalf("dashboard account must include daily status: %+v", acc.DailyStatus)
	}
	if body.Sched["anchor"] != "09:00" || body.Sched["enabled"] != true || body.Sched["day"] != "2026-12-30" ||
		body.Sched["window_start"] == "" || body.Sched["window_end"] == "" || body.Sched["in_window"] != true {
		t.Fatalf("unexpected scheduler view: %+v", body.Sched)
	}
	raw := string(res.Body)
	for _, secret := range []string{cred.Auth.AccessToken, cred.Auth.RefreshToken, cred.Auth.RouterAPIKey, cred.Email} {
		if strings.Contains(raw, secret) {
			t.Fatalf("dashboard leaked %q", secret)
		}
	}
}

func TestManagementUsageAggregates(t *testing.T) {
	defer fixedNow(time.Date(2026, 12, 30, 1, 30, 0, 0, time.UTC))()
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	transport := &fakeTransport{
		status: CheckinStatus{CheckedIn: true},
		snap:   QuotaSnapshot{Total: 100, Used: 40, Remaining: 60, FetchedAt: time.Date(2026, 12, 30, 1, 30, 0, 0, time.UTC)},
	}
	svc.newTransport = transport
	host := newFakeHost()
	cn := testCredential()
	cn.ModelSnapshot = []string{"glm-5.3", "kimi-k3"}
	host.addAuth("idx-cn", "cn.json", cn)
	ov := testCredential()
	ov.Site = SiteOverseas
	ov.UID = "uid-overseas"
	ov.BaseURL = "https://aiwork.dtagi.ai"
	ov.WebURL = "https://aiwork.dtagi.ai"
	ov.RouterBaseURL = "https://aiwork-api.dtagi.ai/v1"
	ov.Auth.RouterAPIKey = "rk-ov"
	ov.ModelSnapshot = []string{"glm-5.3"}
	ov.SyncMeta()
	host.addAuth("idx-ov", "ov.json", ov)

	res, apiErr := callManagementQuery(t, svc, host, http.MethodGet, ManagementBasePath+"/usage", url.Values{"refresh": {"1"}}, nil)
	if apiErr != nil {
		t.Fatalf("usage failed: %v", apiErr)
	}
	var body struct {
		Day      string `json:"day"`
		Overview struct {
			TotalAccounts    int     `json:"total_accounts"`
			ActiveAccounts   int     `json:"active_accounts"`
			CNAccounts       int     `json:"cn_accounts"`
			OverseasAccounts int     `json:"overseas_accounts"`
			TotalCredits     float64 `json:"total_credits"`
			UsedCredits      float64 `json:"used_credits"`
			RemainingCredits float64 `json:"remaining_credits"`
			TodayCheckedIn   int     `json:"today_checked_in"`
			TodayUnsupported int     `json:"today_unsupported"`
			UniqueModels     int     `json:"unique_models"`
			CNModels         int     `json:"cn_models"`
			OverseasModels   int     `json:"overseas_models"`
		} `json:"overview"`
		Sites    []usageSite    `json:"sites"`
		Accounts []usageAccount `json:"accounts"`
		Checkin  struct {
			Day         string               `json:"day"`
			Done        int                  `json:"done"`
			Total       int                  `json:"total"`
			Unsupported int                  `json:"unsupported"`
			Records     []usageCheckinRecord `json:"records"`
		} `json:"checkin"`
		Models struct {
			Unique   int                 `json:"unique"`
			CN       int                 `json:"cn"`
			Overseas int                 `json:"overseas"`
			Accounts []usageModelAccount `json:"accounts"`
		} `json:"models"`
	}
	decodeManagementJSON(t, res, &body)
	ov2 := body.Overview
	// Overseas has no check-in feature: only the CN account counts as supported.
	if ov2.TotalAccounts != 2 || ov2.ActiveAccounts != 2 || ov2.CNAccounts != 1 || ov2.OverseasAccounts != 1 ||
		ov2.TotalCredits != 200 || ov2.UsedCredits != 80 || ov2.RemainingCredits != 120 ||
		ov2.TodayCheckedIn != 1 || ov2.TodayUnsupported != 1 || ov2.UniqueModels != 2 || ov2.CNModels != 2 || ov2.OverseasModels != 1 {
		t.Fatalf("unexpected usage overview: %+v", ov2)
	}
	// host.auth.list iterates a map, so account order is nondeterministic —
	// look accounts up by site instead of position.
	bySite := map[string]usageAccount{}
	for _, a := range body.Accounts {
		bySite[a.Site] = a
	}
	cnAcc, okCN := bySite[SiteCN]
	ovAcc, okOV := bySite[SiteOverseas]
	if len(body.Sites) != 2 || len(body.Accounts) != 2 || !okCN || !okOV ||
		cnAcc.Quota == nil || cnAcc.DailyStatus.Outcome != "already" || !cnAcc.CheckinSupported {
		t.Fatalf("unexpected usage detail: %+v", body)
	}
	if ovAcc.CheckinSupported || ovAcc.DailyStatus.Outcome != "unsupported" {
		t.Fatalf("overseas account must be marked unsupported: %+v", ovAcc)
	}
	if body.Checkin.Total != 1 || body.Checkin.Done != 1 || body.Checkin.Unsupported != 1 || len(body.Checkin.Records) != 1 {
		t.Fatalf("unexpected checkin section: %+v", body.Checkin)
	}
	if got := transport.statusCount(); got != 1 {
		t.Fatalf("only check-in capable sites are probed, got %d status calls", got)
	}
	cnModels := -1
	for _, acc := range body.Models.Accounts {
		if acc.Site == SiteCN {
			cnModels = acc.Count
		}
	}
	if body.Models.Unique != 2 || len(body.Models.Accounts) != 2 || cnModels != 2 {
		t.Fatalf("unexpected models section: %+v", body.Models)
	}
	if body.Day != "2026-12-30" {
		t.Fatalf("unexpected business day: %s", body.Day)
	}
}

func TestManagementModelsFiltersByAuthID(t *testing.T) {
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	host := newFakeHost()
	cred := testCredential()
	host.addAuth("idx-1", "a.json", cred)
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/v1/models") {
			if firstHeader(req.Headers, "Authorization") != "Bearer rk-old" {
				return httpResponse{StatusCode: 401}
			}
			return httpResponse{StatusCode: 200, Body: []byte(`{"data":[{"id":"glm-5.3"},{"id":"kimi-k3"}]}`)}
		}
		return httpResponse{StatusCode: 404}
	}
	res, apiErr := callManagementQuery(t, svc, host, http.MethodGet, ManagementBasePath+"/models", url.Values{"auth_id": {cred.ID()}}, nil)
	if apiErr != nil {
		t.Fatalf("models failed: %v", apiErr)
	}
	var body struct {
		Accounts []struct {
			ID          string   `json:"id"`
			Site        string   `json:"site"`
			DisplayName string   `json:"display_name"`
			Prefix      string   `json:"prefix"`
			Count       int      `json:"count"`
			Models      []string `json:"models"`
			Error       string   `json:"error"`
		} `json:"accounts"`
	}
	decodeManagementJSON(t, res, &body)
	if len(body.Accounts) != 1 || body.Accounts[0].ID != cred.ID() || body.Accounts[0].Error != "" {
		t.Fatalf("unexpected models response: %+v", body)
	}
	if body.Accounts[0].DisplayName != cred.DisplayName || body.Accounts[0].Prefix != "aw-cn/" || body.Accounts[0].Count != 2 {
		t.Fatalf("unexpected models account metadata: %+v", body.Accounts[0])
	}
	if len(body.Accounts[0].Models) != 2 || body.Accounts[0].Models[0] != "aw-cn/glm-5.3" {
		t.Fatalf("unexpected prefixed models: %v", body.Accounts[0].Models)
	}
	if res, _ := callManagementQuery(t, svc, host, http.MethodGet, ManagementBasePath+"/models", url.Values{"auth_id": {"aiwork-missing"}}, nil); res.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown auth_id must be 404, got %d: %s", res.StatusCode, res.Body)
	}
}

func TestManagementTransferImportIndexesSelectSubset(t *testing.T) {
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(t.TempDir() + "/config.json")
	first := testCredential()
	second := testCredential()
	second.UID = "uid-second"
	second.DisplayName = "Second"
	raw, _ := json.Marshal(map[string]any{"accounts": []Credential{first, second}})

	target := newFakeHost()
	previewRes, apiErr := callManagement(t, svc, target, http.MethodPost, ManagementBasePath+"/transfer/preview", raw)
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	var preview transferPreviewResult
	decodeManagementJSON(t, previewRes, &preview)
	if len(preview.Items) != 2 || preview.Added != 2 {
		t.Fatalf("unexpected preview: %+v", preview)
	}

	reqBody, _ := json.Marshal(map[string]any{"payload": json.RawMessage(raw), "indexes": []int{1}})
	impRes, apiErr := callManagement(t, svc, target, http.MethodPost, ManagementBasePath+"/transfer/import", reqBody)
	if apiErr != nil {
		t.Fatalf("import failed: %v", apiErr)
	}
	var imported transferImportResult
	decodeManagementJSON(t, impRes, &imported)
	if imported.Imported != 1 || len(target.saved) != 1 {
		t.Fatalf("expected exactly one imported account, got %+v saved=%v", imported, target.saved)
	}
	saved, ok := target.auths["saved:"+target.saved[0]]
	if !ok {
		t.Fatalf("saved credential missing: %v", target.saved)
	}
	cred, _, err := credentialFromJSON(saved.JSON)
	if err != nil || cred.UID != "uid-second" {
		t.Fatalf("expected second account to be imported, got %+v err=%v", cred, err)
	}
}

// Expired credentials must not masquerade as "pending": without a completed
// record today the daily status becomes failed; a factual done/already record
// survives but the message flags the dead token.
func TestExpiredAccountDailyStatus(t *testing.T) {
	svc := New()
	defer svc.Close()
	now := time.Date(2026, 12, 31, 2, 0, 0, 0, time.UTC)
	day := "2026-12-31"

	cred := testCredential()
	cred.Auth.ExpiresAt = now.Add(-time.Hour).UTC().Format(time.RFC3339)
	la := loadedAccount{entry: hostAuthEntry{AuthIndex: "idx-1", Name: "a.json"}, cred: cred}

	view := svc.accountViewFor(la, nil, day, now, "")
	if !view.Expired {
		t.Fatal("credential must be reported as expired")
	}
	if view.DailyStatus.Outcome != "failed" || !strings.Contains(view.DailyStatus.Message, "过期") {
		t.Fatalf("expired account without a completed record must be failed: %+v", view.DailyStatus)
	}

	st := &schedulerState{
		Handled: map[string]checkinRecord{
			cred.ID(): {WindowDay: day, SubmissionDay: day, Result: "already", Message: "already checked in today"},
		},
	}
	view = svc.accountViewFor(la, st, day, now, "")
	if view.DailyStatus.Outcome != "already" {
		t.Fatalf("factual already record must survive expiry: %+v", view.DailyStatus)
	}
	if !strings.Contains(view.DailyStatus.Message, "令牌已过期") {
		t.Fatalf("already record must flag the expired token: %+v", view.DailyStatus)
	}
}
