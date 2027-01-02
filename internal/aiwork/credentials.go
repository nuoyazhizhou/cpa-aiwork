package aiwork

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// SchemaV1 is the account JSON schema exchanged by capture-local, transfer and
// the CPA auth files.
const SchemaV1 = "cpa-aiwork-account/v1"

// CredentialAuth is the token bundle for one AiWork account.
type CredentialAuth struct {
	ClientID     string `json:"client_id"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"` // RFC3339 UTC
	RouterAPIKey string `json:"router_api_key"`
}

// DesktopBundle carries the extra state required to switch a local AiWork
// desktop install onto this account. It is optional: CPA-only accounts do not
// need it.
type DesktopBundle struct {
	ActiveLogin         map[string]any  `json:"active_login,omitempty"`
	LoginProvenance     map[string]any  `json:"login_provenance,omitempty"`
	Identity            map[string]any  `json:"identity,omitempty"`
	IdentityProofSecret string          `json:"identity_proof_secret,omitempty"`
	AuthJSON            json.RawMessage `json:"auth_json,omitempty"`
}

// CredentialMeta mirrors the host-owned credential metadata in the schema.
type CredentialMeta struct {
	Note       string `json:"note,omitempty"`
	Priority   int    `json:"priority,omitempty"`
	Disabled   bool   `json:"disabled,omitempty"`
	ExportedAt string `json:"exported_at,omitempty"`
}

// Credential is the cpa-aiwork-account/v1 document persisted per CPA auth file.
//
// Host-facing fields (note, priority, disabled, proxy_url) live at the top
// level so generic CPA tooling can read and edit them; meta is kept in sync for
// schema fidelity and export.
type Credential struct {
	Schema              string `json:"schema"`
	Provider            string `json:"provider"`
	Type                string `json:"type"`
	CredentialType      string `json:"credential_type"`
	Version             int    `json:"version"`
	Site                string `json:"site"`
	ProductDistribution string `json:"product_distribution,omitempty"`
	UID                 string `json:"uid"`
	DisplayName         string `json:"display_name,omitempty"`
	Email               string `json:"email,omitempty"`
	// Phone is the account's masked phone hint returned by /api/v1/user/me
	// (for example "186******99"). It lets users tell accounts apart when no
	// nickname or email was ever set.
	Phone         string         `json:"phone,omitempty"`
	BaseURL       string         `json:"base_url"`
	WebURL        string         `json:"web_url,omitempty"`
	RouterBaseURL string         `json:"router_base_url"`
	ExchangeURL   string         `json:"exchange_url,omitempty"`
	Auth          CredentialAuth `json:"auth"`
	// DesktopShared tracks login provenance: whether the local desktop client
	// is expected to hold the SAME OAuth pair this credential stores. Measured
	// 2026-12-31: AiWork allows multiple concurrent sessions per account (a
	// fresh device-code login does NOT revoke earlier sessions' refresh
	// tokens), so a pair captured from, or written to, the desktop is shared
	// and needs absorption/write-back convergence, while a pair created by a
	// panel login is the plugin's own session and must NOT be pushed onto the
	// desktop (that would hijack the desktop's own live session).
	// nil means a legacy credential from before provenance tracking; all of
	// those were captured from or synced with the desktop, so sharing is
	// assumed for backward compatibility.
	DesktopShared *bool          `json:"desktop_shared,omitempty"`
	DesktopBundle *DesktopBundle `json:"desktop_bundle,omitempty"`
	ModelSnapshot []string       `json:"model_snapshot,omitempty"`
	Meta          CredentialMeta `json:"meta"`
	Note          string         `json:"note,omitempty"`
	Priority      int            `json:"priority,omitempty"`
	Disabled      bool           `json:"disabled,omitempty"`
	ProxyURL      string         `json:"proxy_url,omitempty"`
	// ExcludedModels mirrors the CPA management UI's per-credential model
	// exclusion rules. The host stores this field inside the credential JSON
	// itself, so the plugin must round-trip it on every save/refresh or the
	// GUI-saved rules would be silently dropped.
	ExcludedModels []string `json:"excluded_models,omitempty"`
}

// AuthData is the CPA auth.parse / auth.refresh result. Field names stay
// capitalized to match the SDK contract (same convention as cpa-workbuddy).
type AuthData struct {
	Provider         string
	ID               string
	FileName         string
	Label            string
	Prefix           string
	ProxyURL         string
	Disabled         bool
	StorageJSON      []byte
	Metadata         map[string]any
	Attributes       map[string]string
	NextRefreshAfter time.Time
}

// ParseResponse is the auth.parse result envelope.
type ParseResponse struct {
	Handled bool
	Auth    AuthData
	Auths   []AuthData
}

// ID derives the stable account identity: aiwork-<sha256(json([site,uid]))[:16]>.
// CN and Overseas never collide even for the same uid.
func (c Credential) ID() string {
	canonical, _ := json.Marshal([]string{c.Site, c.UID})
	sum := sha256.Sum256(canonical)
	return "aiwork-" + hex.EncodeToString(sum[:])[:16]
}

// SiteConfig returns the site definition for this credential.
func (c Credential) SiteConfig() (Site, bool) {
	return SelectSite(c.Site)
}

// ExpiresAt parses auth.expires_at.
func (c Credential) ExpiresAt() time.Time {
	return parseExpiresAt(c.Auth.ExpiresAt)
}

// SharesLoginWithDesktop reports whether the desktop client is expected to
// hold the same OAuth pair this credential stores. Legacy credentials (field
// absent) always count as shared: they were captured from or written to the
// desktop before provenance existed.
func (c Credential) SharesLoginWithDesktop() bool {
	return c.DesktopShared == nil || *c.DesktopShared
}

func boolPtr(v bool) *bool { return &v }

// credentialExpired reports whether the credential's access token has a known
// expiry in the past. A zero expiry means "unknown" and never counts as
// expired.
func credentialExpired(c Credential, now time.Time) bool {
	exp := c.ExpiresAt()
	return !exp.IsZero() && exp.Before(now)
}

// SyncMeta fills schema defaults and mirrors host fields into meta.
func (c *Credential) SyncMeta() {
	if c.Schema == "" {
		c.Schema = SchemaV1
	}
	if c.Provider == "" {
		c.Provider = Provider
	}
	if c.Type == "" {
		c.Type = Provider
	}
	if c.CredentialType == "" {
		c.CredentialType = Provider
	}
	if c.Version == 0 {
		c.Version = 1
	}
	c.Meta.Note = c.Note
	c.Meta.Priority = c.Priority
	c.Meta.Disabled = c.Disabled
}

// Validate checks the invariants required before a credential may be stored.
func (c Credential) Validate() error {
	site, ok := SelectSite(c.Site)
	if !ok {
		return failure("invalid_credentials", "site must be aiwork-cn or aiwork-overseas", 400)
	}
	if strings.TrimSpace(c.UID) == "" {
		return failure("invalid_credentials", "uid is required", 400)
	}
	if !Allowed(c.BaseURL) {
		return failure("invalid_credentials", "base_url is not an allowed AiWork endpoint", 400)
	}
	if c.BaseURL != site.AuthBaseURL {
		return failure("invalid_credentials", "base_url does not match the declared site", 400)
	}
	if c.RouterBaseURL == "" {
		return failure("invalid_credentials", "router_base_url is required", 400)
	}
	if !Allowed(c.RouterBaseURL) {
		return failure("invalid_credentials", "router_base_url is not an allowed AiWork endpoint", 400)
	}
	if c.RouterBaseURL != site.RouterBaseURL {
		return failure("invalid_credentials", "router_base_url does not match the declared site", 400)
	}
	if strings.TrimSpace(c.Auth.RefreshToken) == "" && strings.TrimSpace(c.Auth.AccessToken) == "" {
		return failure("invalid_credentials", "auth.refresh_token or auth.access_token is required", 400)
	}
	return nil
}

// FileName builds the CPA auth file name for this credential. The returned name
// is always a plain local file name (validated with filepath.IsLocal).
func (c Credential) FileName() (string, error) {
	label := sanitizeLabel(c.DisplayName)
	if label == "" {
		label = "aiwork"
	}
	name := label + "-" + strings.TrimPrefix(c.ID(), "aiwork-") + ".json"
	if !filepath.IsLocal(name) || strings.ContainsAny(name, `/\:`) {
		return "", failure("invalid_credentials", "credential file name is not a safe local path", 400)
	}
	return name, nil
}

func sanitizeLabel(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == ' ' || r == '.':
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

// parseExpiresAt accepts epoch seconds (number or numeric string) and RFC3339.
func parseExpiresAt(raw string) time.Time {
	v := strings.TrimSpace(raw)
	if v == "" {
		return time.Time{}
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
		// Tolerate millisecond timestamps as well.
		if n > 1_000_000_000_000 {
			return time.UnixMilli(n).UTC()
		}
		return time.Unix(n, 0).UTC()
	}
	for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// FormatExpiresAt normalizes a time into the schema's RFC3339 representation.
func FormatExpiresAt(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// credentialFromJSON decodes a stored auth file. handled=false means the file
// belongs to another provider and must be left untouched.
func credentialFromJSON(raw []byte) (Credential, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Credential{}, false, nil
	}
	var marker struct {
		Provider       string `json:"provider"`
		Type           string `json:"type"`
		CredentialType string `json:"credential_type"`
	}
	if err := json.Unmarshal(trimmed, &marker); err != nil {
		return Credential{}, false, failure("invalid_credentials", "credential is not valid JSON", 400)
	}
	if marker.Provider != Provider && marker.Type != Provider && marker.CredentialType != Provider {
		return Credential{}, false, nil
	}
	var cred Credential
	if err := json.Unmarshal(trimmed, &cred); err != nil {
		return Credential{}, false, failure("invalid_credentials", "credential does not match cpa-aiwork-account/v1", 400)
	}
	// Host top-level fields win when present; otherwise fall back to meta.
	if cred.Note == "" {
		cred.Note = cred.Meta.Note
	}
	if cred.Priority == 0 {
		cred.Priority = cred.Meta.Priority
	}
	if !cred.Disabled {
		// Only inherit meta.disabled when the host-facing top-level flag is
		// absent. A top-level "disabled": false written by the CPA management
		// API is authoritative even if a stale meta.disabled=true remains from
		// an earlier disable; otherwise the next plugin save would re-disable
		// the credential and the GUI toggle would never stick.
		var rawTop map[string]json.RawMessage
		hasTopDisabled := json.Unmarshal(trimmed, &rawTop) == nil && len(rawTop["disabled"]) > 0
		if !hasTopDisabled {
			cred.Disabled = cred.Meta.Disabled
		}
	}
	cred.SyncMeta()
	return cred, true, nil
}

// marshalCredential serializes a credential into its canonical storage form.
func marshalCredential(cred Credential) ([]byte, error) {
	cred.SyncMeta()
	return json.MarshalIndent(cred, "", "  ")
}

// authFromCredential converts a stored credential into the CPA AuthData shape.
func authFromCredential(cred Credential, fileName, path string) (AuthData, error) {
	if err := cred.Validate(); err != nil {
		return AuthData{}, err
	}
	raw, err := marshalCredential(cred)
	if err != nil {
		return AuthData{}, failure("internal_error", "cannot encode credential", 500)
	}
	if strings.TrimSpace(fileName) == "" {
		fileName, err = cred.FileName()
		if err != nil {
			return AuthData{}, err
		}
	}
	next := cred.ExpiresAt().Add(-refreshLead)
	if next.IsZero() || cred.ExpiresAt().IsZero() {
		next = time.Time{}
	}
	label := strings.TrimSpace(cred.DisplayName)
	if label == "" {
		label = cred.Site
	}
	return AuthData{
		Provider:         Provider,
		ID:               cred.ID(),
		FileName:         fileName,
		Label:            label,
		ProxyURL:         cred.ProxyURL,
		Disabled:         cred.Disabled,
		StorageJSON:      raw,
		NextRefreshAfter: next,
		Attributes: map[string]string{
			"site": cred.Site,
			"uid":  cred.UID,
		},
		// Metadata is what the CPA conductor inspects for credential health:
		// access_token lets AccessTokenExpirationTime()/HasValidAccessToken see
		// the real expiry (without it the core reports an expired account as
		// "active"), and refresh_interval_seconds schedules the proactive
		// auth.refresh rotation because plugin providers have no registered
		// refresh lead. Mirrors the cpa-workbuddy contract.
		Metadata: map[string]any{
			"site":                     cred.Site,
			"uid":                      cred.UID,
			"display_name":             cred.DisplayName,
			"email":                    MaskEmail(cred.Email),
			"phone":                    MaskPhone(cred.Phone),
			"expires_at":               cred.Auth.ExpiresAt,
			"access_token":             cred.Auth.AccessToken,
			"refresh_token":            cred.Auth.RefreshToken,
			"refresh_interval_seconds": refreshIntervalSeconds(cred.Auth.ExpiresIn),
			"credential_id":            cred.ID(),
		},
	}, nil
}

// refreshIntervalSeconds picks the proactive refresh cadence for the CPA
// conductor. AiWork access tokens live for ExpiresIn seconds (typically 7200);
// refreshing one lead window before expiry keeps the account continuously
// usable without hammering the rotation endpoint. Short or unknown lifetimes
// fall back to the lead itself.
func refreshIntervalSeconds(expiresIn int64) int64 {
	const lead = int64(refreshLead / time.Second)
	if expiresIn > 2*lead {
		return expiresIn - lead
	}
	return lead
}

// parseAuth handles the CPA auth.parse RPC.
func parseAuth(raw []byte) (any, error) {
	var req struct {
		Provider string
		RawJSON  []byte
		FileName string
		Path     string
	}
	if err := decodeObject(raw, &req); err != nil {
		return nil, err
	}
	if req.Provider != "" && req.Provider != Provider {
		return ParseResponse{}, nil
	}
	cred, handled, err := credentialFromJSON(req.RawJSON)
	if err != nil {
		return nil, err
	}
	if !handled {
		return ParseResponse{}, nil
	}
	fileName := strings.TrimSpace(req.FileName)
	if fileName == "" && strings.TrimSpace(req.Path) != "" {
		fileName = filepath.Base(req.Path)
	}
	auth, err := authFromCredential(cred, fileName, req.Path)
	if err != nil {
		return nil, err
	}
	return ParseResponse{Handled: true, Auth: auth}, nil
}

// MaskEmail keeps a short, non-reversible hint: u***@example.com.
func MaskEmail(email string) string {
	email = strings.TrimSpace(email)
	if email == "" {
		return ""
	}
	at := strings.LastIndex(email, "@")
	if at <= 0 {
		return "***"
	}
	local, domain := email[:at], email[at+1:]
	if len(local) <= 1 {
		return "*@" + domain
	}
	return local[:1] + "***@" + domain
}

// MaskPhone keeps a privacy-safe phone hint. The AiWork API already returns a
// masked phone such as "186******99"; plain numbers are reduced to 138****5678.
func MaskPhone(phone string) string {
	phone = strings.TrimSpace(phone)
	if phone == "" {
		return ""
	}
	if strings.Contains(phone, "*") {
		return phone
	}
	runes := []rune(phone)
	switch {
	case len(runes) <= 4:
		return "***"
	case len(runes) <= 7:
		return string(runes[:1]) + "****" + string(runes[len(runes)-2:])
	default:
		return string(runes[:3]) + "****" + string(runes[len(runes)-2:])
	}
}

// MaskSecret keeps only the last 4 characters of a secret for previews.
func MaskSecret(secret string) string {
	v := strings.TrimSpace(secret)
	if v == "" {
		return ""
	}
	if len(v) <= 4 {
		return "****"
	}
	return "****" + v[len(v)-4:]
}
