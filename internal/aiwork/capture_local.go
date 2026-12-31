package aiwork

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var envRefPattern = regexp.MustCompile(`\$\{([A-Z0-9_]+)\}`)

// CaptureOptions tunes local state capture.
type CaptureOptions struct {
	HomeDir string // overrides os.UserHomeDir (tests)
	// AppDataDir overrides %APPDATA% (reserved for desktop switching).
	AppDataDir string
}

// CapturedAccount is the result of reading one local AiWork state directory.
type CapturedAccount struct {
	Credential Credential `json:"credential"`
	FileName   string     `json:"file_name"`
	StateDir   string     `json:"state_dir"`
	Warnings   []string   `json:"warnings,omitempty"`
}

// CaptureLocal reads the currently logged-in AiWork account for site from
// %USERPROFILE%\.agentix (CN) or %USERPROFILE%\.agentix-global (Overseas): the
// config.json + .env + auth.json triad. It never mutates anything on disk.
func CaptureLocal(siteID string, opts CaptureOptions) (CapturedAccount, error) {
	site, ok := SelectSite(siteID)
	if !ok {
		return CapturedAccount{}, failure("invalid_site", "site must be aiwork-cn or aiwork-overseas", 400)
	}
	home := strings.TrimSpace(opts.HomeDir)
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return CapturedAccount{}, failure("home_unavailable", "cannot resolve the user home directory", 500)
		}
	}
	stateDir := filepath.Join(home, site.StateDirName)
	if info, err := os.Stat(stateDir); err != nil || !info.IsDir() {
		return CapturedAccount{}, failure("state_dir_missing", fmt.Sprintf("%s was not found; log in to %s first", site.StateDirName, site.Name), 404)
	}

	configRaw, err := os.ReadFile(filepath.Join(stateDir, "config.json"))
	if err != nil {
		return CapturedAccount{}, failure("config_unreadable", "cannot read config.json from the AiWork state directory", 404)
	}
	envRaw, _ := os.ReadFile(filepath.Join(stateDir, ".env")) // .env is optional when tokens are inline
	env := parseDotEnv(envRaw)

	var cfg map[string]any
	if err := json.Unmarshal(configRaw, &cfg); err != nil {
		return CapturedAccount{}, failure("invalid_config", "config.json in the AiWork state directory is not valid JSON", 400)
	}

	aiworkSection, _ := cfg["aiwork"].(map[string]any)
	externalAuth, _ := aiworkSection["external_auth"].(map[string]any)
	routerAuth, _ := aiworkSection["router_auth"].(map[string]any)
	activeLogin, _ := aiworkSection["active_login"].(map[string]any)
	routerUsage, _ := aiworkSection["router_usage"].(map[string]any)
	diagnostics, _ := cfg["diagnostics"].(map[string]any)
	identity, _ := diagnostics["identity"].(map[string]any)
	if len(externalAuth) == 0 {
		return CapturedAccount{}, failure("not_logged_in", "aiwork.external_auth is missing; log in to the desktop app first", 404)
	}

	resolve := func(field string, m map[string]any) (string, error) {
		raw, _ := m[field].(string)
		return resolveEnvRefs(raw, env, field)
	}

	clientID, err := resolve("client_id", externalAuth)
	if err != nil {
		return CapturedAccount{}, err
	}
	accessToken, err := resolve("access_token", externalAuth)
	if err != nil {
		return CapturedAccount{}, err
	}
	refreshToken, err := resolve("refresh_token", externalAuth)
	if err != nil {
		return CapturedAccount{}, err
	}
	expiresAtRaw, err := resolve("expires_at", externalAuth)
	if err != nil {
		return CapturedAccount{}, err
	}
	if strings.TrimSpace(expiresAtRaw) == "" {
		// The desktop stamps the expiry as a JSON number (unix seconds) in
		// config.json and writes NO EXPIRES_AT key into .env (measured
		// 2026-12-31); resolveEnvRefs only handles strings.
		switch v := externalAuth["expires_at"].(type) {
		case json.Number:
			expiresAtRaw = v.String()
		case float64:
			expiresAtRaw = strconv.FormatInt(int64(v), 10)
		}
	}
	baseURL := firstNonEmpty(stringField(externalAuth, "base_url"), site.AuthBaseURL)

	// A captured state directory must belong to the requested site: a CN base
	// URL must never be stored under aiwork-overseas.
	resolvedSite, ok := siteForAuthBaseURL(baseURL)
	if !ok || resolvedSite.ID != site.ID {
		return CapturedAccount{}, failure("site_mismatch", fmt.Sprintf("the %s state directory holds an account for a different site", site.StateDirName), 409)
	}

	warnings := []string{}
	expiresAt := parseExpiresAt(expiresAtRaw)
	if expiresAt.IsZero() {
		if secs := intField(externalAuth, "expires_in"); secs > 0 {
			expiresAt = timeNow().UTC().Add(time.Duration(secs) * time.Second)
		} else {
			warnings = append(warnings, "expires_at could not be resolved; refresh will be attempted on first use")
		}
	}
	if _, present := externalAuth["client_id"]; present && clientID == "" {
		return CapturedAccount{}, failure("missing_env", "client_id resolves to an empty value", 400)
	}
	if strings.TrimSpace(refreshToken) == "" && strings.TrimSpace(accessToken) == "" {
		return CapturedAccount{}, failure("not_logged_in", "no access_token or refresh_token is available in the AiWork state directory", 404)
	}

	// Router API key: referenced as ${VAR} from models.aiwork-router.api_key.
	routerKeyRef := ""
	if modelsSection, ok := cfg["models"].(map[string]any); ok {
		if routerModel, ok := modelsSection["aiwork-router"].(map[string]any); ok {
			routerKeyRef = stringField(routerModel, "api_key")
		}
	}
	routerAPIKey, err := resolveEnvRefs(routerKeyRef, env, "models.aiwork-router.api_key")
	if err != nil {
		return CapturedAccount{}, err
	}
	if routerAPIKey == "" {
		routerAPIKey = strings.TrimSpace(env["AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY"])
	}
	if routerAPIKey == "" {
		return CapturedAccount{}, failure("missing_env", "AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY is missing; cannot capture the router API key", 400)
	}

	routerBase := site.RouterBaseURL
	if svc := strings.TrimRight(strings.TrimSpace(stringField(routerAuth, "service_base_url")), "/"); svc != "" {
		candidate := svc + "/v1"
		if Allowed(candidate) {
			routerBase = candidate
		} else {
			warnings = append(warnings, "router_auth.service_base_url is not an allowed endpoint; using the site default")
		}
	}

	uid := stringField(identity, "user_id")
	if uid == "" {
		// auth.json entries also carry user_id.
		if authRaw, err := os.ReadFile(filepath.Join(stateDir, "auth.json")); err == nil {
			uid = uidFromAuthJSON(authRaw)
		}
	}
	if uid == "" {
		return CapturedAccount{}, failure("identity_missing", "diagnostics.identity.user_id is missing; cannot derive an account id", 422)
	}

	bundle := &DesktopBundle{
		ActiveLogin:     cloneMap(activeLogin),
		LoginProvenance: cloneMap(identityField(identity, "login_provenance")),
		Identity:        cloneMap(identity),
	}
	proofRef := credentialRef(bundle.LoginProvenance)
	if proofRef != "" {
		secret := strings.TrimSpace(env[proofRef])
		if secret == "" {
			warnings = append(warnings, "identity proof secret is referenced but missing from .env; desktop switching will not work until it is captured")
		}
		bundle.IdentityProofSecret = secret
	}
	if authRaw, err := os.ReadFile(filepath.Join(stateDir, "auth.json")); err == nil && json.Valid(authRaw) {
		bundle.AuthJSON = append([]byte(nil), authRaw...)
	} else {
		warnings = append(warnings, "auth.json is missing or invalid; desktop switching will not work until it is repaired")
	}
	// Capture never silently drops the bundle: keep it only when it has content.
	if len(bundle.ActiveLogin) == 0 && len(bundle.LoginProvenance) == 0 && len(bundle.IdentityProofSecret) == 0 && len(bundle.AuthJSON) == 0 {
		bundle = nil
	}

	cred := Credential{
		Schema:              SchemaV1,
		Provider:            Provider,
		Type:                Provider,
		CredentialType:      Provider,
		Version:             1,
		Site:                site.ID,
		ProductDistribution: site.Distribution,
		UID:                 uid,
		DisplayName:         firstNonEmpty(stringField(identity, "nick_name"), stringField(identity, "user_name")),
		Email:               stringField(identity, "email"),
		Phone:               firstNonEmpty(stringField(identity, "phone"), stringField(identity, "mobile")),
		BaseURL:             baseURL,
		WebURL:              firstNonEmpty(stringField(externalAuth, "web_url"), site.WebURL),
		RouterBaseURL:       routerBase,
		ExchangeURL:         allowedOrEmpty(stringField(routerAuth, "exchange_url")),
		Auth: CredentialAuth{
			ClientID:     clientID,
			AccessToken:  accessToken,
			RefreshToken: refreshToken,
			ExpiresIn:    intField(externalAuth, "expires_in"),
			ExpiresAt:    FormatExpiresAt(expiresAt),
			RouterAPIKey: routerAPIKey,
		},
		// The pair was read out of the desktop's live login: the desktop keeps
		// holding and rotating it, so convergence (absorb + write-back) applies.
		DesktopShared: boolPtr(true),
		DesktopBundle: bundle,
		ModelSnapshot: stringSlice(routerUsage["models"]),
	}
	cred.SyncMeta()
	if err := cred.Validate(); err != nil {
		return CapturedAccount{}, err
	}
	fileName, err := cred.FileName()
	if err != nil {
		return CapturedAccount{}, err
	}
	return CapturedAccount{Credential: cred, FileName: fileName, StateDir: stateDir, Warnings: warnings}, nil
}

func stringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}

func intField(m map[string]any, key string) int64 {
	if m == nil {
		return 0
	}
	switch v := m[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// allowedOrEmpty keeps a URL only when it is on the AiWork allowlist, so an
// unexpected value from a tampered config.json can never become an outbound target.
func allowedOrEmpty(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || !Allowed(v) {
		return ""
	}
	return v
}

func cloneMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func identityField(identity map[string]any, key string) map[string]any {
	if identity == nil {
		return nil
	}
	v, _ := identity[key].(map[string]any)
	return v
}

func credentialRef(provenance map[string]any) string {
	if provenance == nil {
		return ""
	}
	for _, key := range []string{"credential_ref", "credential_ref_id"} {
		switch v := provenance[key].(type) {
		case string:
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		case map[string]any:
			// Real desktop state stores {"source":"env","id":"AGENTIX_...","kind":"login_proof_secret"}.
			for _, field := range []string{"id", "name", "key"} {
				if trimmed := stringField(v, field); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}

func uidFromAuthJSON(raw []byte) string {
	var doc struct {
		Entries []map[string]any `json:"entries"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return ""
	}
	for _, e := range doc.Entries {
		if uid := strings.TrimSpace(stringField(e, "user_id")); uid != "" {
			return uid
		}
	}
	return ""
}

func stringSlice(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// parseDotEnv parses a KEY=VALUE .env file. It intentionally does not expand
// nested references; only the flat map is returned.
func parseDotEnv(raw []byte) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
			value = value[1 : len(value)-1]
		}
		if key != "" {
			out[key] = value
		}
	}
	return out
}

// resolveEnvRefs expands ${VAR} references using env. Missing variables are an
// error naming the variable (never a value).
func resolveEnvRefs(value string, env map[string]string, field string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	var missing []string
	out := envRefPattern.ReplaceAllStringFunc(value, func(match string) string {
		name := envRefPattern.FindStringSubmatch(match)[1]
		if resolved, ok := env[name]; ok {
			return resolved
		}
		missing = append(missing, name)
		return ""
	})
	if len(missing) > 0 {
		return "", failure("missing_env", fmt.Sprintf("%s references missing .env variable(s): %s", field, strings.Join(missing, ", ")), 422)
	}
	return out, nil
}
