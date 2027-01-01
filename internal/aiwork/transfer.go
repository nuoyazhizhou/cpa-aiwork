package aiwork

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"path/filepath"
	"strings"
	"time"
)

// TransferEnvelope is the file format produced by transfer/export and accepted
// by transfer/import.
type TransferEnvelope struct {
	Schema     string       `json:"schema"`
	ExportedAt string       `json:"exported_at"`
	Accounts   []Credential `json:"accounts"`
}

// TransferSchema is the envelope schema identifier.
const TransferSchema = "cpa-aiwork-transfer/v1"

// transferItem is one parsed entry from an import payload.
type transferItem struct {
	Credential Credential
	Error      string
}

// parseTransferPayload accepts a single account object, a bare array, an
// envelope {"accounts":[...]}, or {"data": ...}/{"accounts": ...} wrappers.
func parseTransferPayload(raw []byte) ([]transferItem, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, failure("invalid_request", "import payload is empty", 400)
	}
	if trimmed[0] == '[' {
		var raws []json.RawMessage
		if err := json.Unmarshal(trimmed, &raws); err != nil {
			return nil, failure("invalid_request", "import payload array is invalid JSON", 400)
		}
		return parseTransferObjects(raws), nil
	}
	if trimmed[0] != '{' {
		return nil, failure("invalid_request", "import payload must be a JSON object or array", 400)
	}
	var probe struct {
		Accounts []json.RawMessage `json:"accounts"`
		Data     json.RawMessage   `json:"data"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return nil, failure("invalid_request", "import payload is not valid JSON", 400)
	}
	if len(probe.Accounts) > 0 {
		return parseTransferObjects(probe.Accounts), nil
	}
	if len(probe.Data) > 0 && bytes.TrimSpace(probe.Data)[0] == '[' {
		var raws []json.RawMessage
		if err := json.Unmarshal(probe.Data, &raws); err == nil {
			return parseTransferObjects(raws), nil
		}
	}
	return parseTransferObjects([]json.RawMessage{trimmed}), nil
}

func parseTransferObjects(raws []json.RawMessage) []transferItem {
	items := make([]transferItem, 0, len(raws))
	for _, raw := range raws {
		var cred Credential
		if err := json.Unmarshal(raw, &cred); err != nil {
			items = append(items, transferItem{Error: "entry is not a valid cpa-aiwork-account/v1 object"})
			continue
		}
		cred.SyncMeta()
		if err := cred.Validate(); err != nil {
			items = append(items, transferItem{Credential: cred, Error: asError(err).Message})
			continue
		}
		items = append(items, transferItem{Credential: cred})
	}
	return items
}

// mergeImportedCredential merges an imported account onto an existing one
// without destroying host-owned metadata: note, priority, disabled and
// proxy_url always survive. Token fields are only replaced when the imported
// value is non-empty; desktop_bundle is only replaced when present.
func mergeImportedCredential(base, incoming Credential) Credential {
	out := base
	if out.Site == "" {
		out.Site = incoming.Site
		out.UID = incoming.UID
		out.BaseURL = incoming.BaseURL
		out.RouterBaseURL = incoming.RouterBaseURL
	}
	if strings.TrimSpace(incoming.DisplayName) != "" {
		out.DisplayName = incoming.DisplayName
	}
	if strings.TrimSpace(incoming.Email) != "" {
		out.Email = incoming.Email
	}
	if strings.TrimSpace(incoming.Phone) != "" {
		out.Phone = incoming.Phone
	}
	if Allowed(incoming.BaseURL) && incoming.BaseURL == out.BaseURL {
		// same site endpoint; nothing to change
	} else if Allowed(incoming.BaseURL) && out.BaseURL == "" {
		out.BaseURL = incoming.BaseURL
	}
	if Allowed(incoming.RouterBaseURL) && out.RouterBaseURL == "" {
		out.RouterBaseURL = incoming.RouterBaseURL
	}
	if Allowed(incoming.ExchangeURL) {
		out.ExchangeURL = incoming.ExchangeURL
	}
	if v := strings.TrimSpace(incoming.Auth.ClientID); v != "" {
		out.Auth.ClientID = v
	}
	if v := strings.TrimSpace(incoming.Auth.AccessToken); v != "" {
		out.Auth.AccessToken = v
	}
	if v := strings.TrimSpace(incoming.Auth.RefreshToken); v != "" {
		out.Auth.RefreshToken = v
	}
	if incoming.Auth.ExpiresIn > 0 {
		out.Auth.ExpiresIn = incoming.Auth.ExpiresIn
	}
	if v := strings.TrimSpace(incoming.Auth.ExpiresAt); v != "" {
		out.Auth.ExpiresAt = v
	}
	if v := strings.TrimSpace(incoming.Auth.RouterAPIKey); v != "" {
		out.Auth.RouterAPIKey = v
	}
	if incoming.DesktopBundle != nil && bundleHasContent(incoming.DesktopBundle) {
		copied := *incoming.DesktopBundle
		out.DesktopBundle = &copied
	}
	// Provenance follows the incoming PAIR when stated: a panel login replaces
	// the stored pair with the plugin's own session, a capture/import declares
	// a desktop-shared pair. An absent flag keeps the base value (legacy
	// credentials default to shared).
	if incoming.DesktopShared != nil {
		out.DesktopShared = incoming.DesktopShared
	}
	if len(incoming.ModelSnapshot) > 0 {
		out.ModelSnapshot = append([]string(nil), incoming.ModelSnapshot...)
	}
	// Host metadata: never clobbered by an import that omits them.
	if strings.TrimSpace(base.Note) == "" && strings.TrimSpace(incoming.Note) != "" {
		out.Note = incoming.Note
	}
	if base.Priority == 0 && incoming.Priority != 0 {
		out.Priority = incoming.Priority
	}
	if !base.Disabled && incoming.Disabled {
		out.Disabled = true
	}
	if incoming.Meta.ExportedAt != "" {
		out.Meta.ExportedAt = incoming.Meta.ExportedAt
	}
	out.SyncMeta()
	return out
}

func bundleHasContent(b *DesktopBundle) bool {
	if b == nil {
		return false
	}
	return len(b.ActiveLogin) > 0 || len(b.LoginProvenance) > 0 || len(b.Identity) > 0 ||
		strings.TrimSpace(b.IdentityProofSecret) != "" || len(bytes.TrimSpace(b.AuthJSON)) > 0
}

// transferPreviewResult is the masked preview returned to the panel.
type transferPreviewResult struct {
	Items   []transferPreviewItem `json:"items"`
	Added   int                   `json:"added"`
	Updated int                   `json:"updated"`
	Skipped int                   `json:"skipped"`
	Invalid int                   `json:"invalid"`
}

type transferPreviewItem struct {
	Action      string `json:"action"` // add | update | duplicate | invalid
	Site        string `json:"site,omitempty"`
	UID         string `json:"uid,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Email       string `json:"email,omitempty"`
	Phone       string `json:"phone,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
	FileName    string `json:"file_name,omitempty"`
	HasRouter   bool   `json:"has_router_api_key"`
	RouterMask  string `json:"router_api_key,omitempty"`
	Error       string `json:"error,omitempty"`
}

// previewTransfer classifies an import payload against the accounts already
// stored by the CPA host. Nothing is written.
func (s *Service) previewTransfer(ctx context.Context, raw []byte, call func(string, []byte) ([]byte, error)) (transferPreviewResult, error) {
	_ = ctx
	items, err := parseTransferPayload(raw)
	if err != nil {
		return transferPreviewResult{}, err
	}
	existing, err := s.existingCredentials(call)
	if err != nil {
		return transferPreviewResult{}, err
	}
	result := transferPreviewResult{Items: make([]transferPreviewItem, 0, len(items))}
	seen := map[string]bool{}
	for _, item := range items {
		if item.Error != "" {
			result.Invalid++
			result.Items = append(result.Items, transferPreviewItem{Action: "invalid", Site: item.Credential.Site, UID: item.Credential.UID, Error: item.Error})
			continue
		}
		cred := item.Credential
		id := cred.ID()
		if seen[id] {
			result.Skipped++
			result.Items = append(result.Items, previewOf(cred, "duplicate"))
			continue
		}
		seen[id] = true
		action := "add"
		if _, ok := existing[id]; ok {
			action = "update"
			result.Updated++
		} else {
			result.Added++
		}
		result.Items = append(result.Items, previewOf(cred, action))
	}
	return result, nil
}

func previewOf(cred Credential, action string) transferPreviewItem {
	fileName, _ := cred.FileName()
	return transferPreviewItem{
		Action:      action,
		Site:        cred.Site,
		UID:         cred.UID,
		DisplayName: cred.DisplayName,
		Email:       MaskEmail(cred.Email),
		Phone:       MaskPhone(cred.Phone),
		ExpiresAt:   cred.Auth.ExpiresAt,
		FileName:    fileName,
		HasRouter:   strings.TrimSpace(cred.Auth.RouterAPIKey) != "",
		RouterMask:  MaskSecret(cred.Auth.RouterAPIKey),
	}
}

// existingCredentials loads every AiWork credential currently stored by the host,
// keyed by identity id.
func (s *Service) existingCredentials(call func(string, []byte) ([]byte, error)) (map[string]Credential, error) {
	entries, err := hostAuthList(call)
	if err != nil {
		return nil, err
	}
	out := make(map[string]Credential, len(entries))
	for _, entry := range entries {
		cred, loadErr := hostAuthLoad(call, entry.AuthIndex)
		if loadErr != nil {
			continue
		}
		out[cred.ID()] = cred
	}
	return out, nil
}

// transferExport builds the export document for the explicitly selected
// auth indexes or identity ids. Desktop bundles are excluded unless requested:
// identity_proof_secret is a high-risk secret that should travel only on purpose.
func (s *Service) transferExport(ctx context.Context, raw []byte, call func(string, []byte) ([]byte, error)) (TransferEnvelope, error) {
	_ = ctx
	var req struct {
		AuthIndexes          []string `json:"auth_indexes"`
		AuthIDs              []string `json:"auth_ids"`
		IncludeDesktopBundle bool     `json:"include_desktop_bundle"`
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(bytes.TrimSpace(raw), &req); err != nil {
			return TransferEnvelope{}, failure("invalid_request", "export request is not valid JSON", 400)
		}
	}
	entries, err := hostAuthList(call)
	if err != nil {
		return TransferEnvelope{}, err
	}
	wantIndex := map[string]bool{}
	for _, v := range req.AuthIndexes {
		wantIndex[v] = true
	}
	wantID := map[string]bool{}
	for _, v := range req.AuthIDs {
		wantID[v] = true
	}
	env := TransferEnvelope{Schema: TransferSchema, ExportedAt: timeNow().UTC().Format(time.RFC3339), Accounts: []Credential{}}
	for _, entry := range entries {
		cred, loadErr := hostAuthLoad(call, entry.AuthIndex)
		if loadErr != nil {
			continue
		}
		match := false
		if len(wantIndex) == 0 && len(wantID) == 0 {
			match = true
		}
		if wantIndex[entry.AuthIndex] || wantID[entry.ID] || wantID[cred.ID()] {
			match = true
		}
		if !match {
			continue
		}
		exported := cred
		if !req.IncludeDesktopBundle {
			exported.DesktopBundle = nil
		}
		env.Accounts = append(env.Accounts, exported)
	}
	return env, nil
}

// transferImportResult summarises an import run.
type transferImportResult struct {
	Imported int                   `json:"imported"`
	Updated  int                   `json:"updated"`
	Skipped  int                   `json:"skipped"`
	Invalid  int                   `json:"invalid"`
	Items    []transferPreviewItem `json:"items"`
}

// transferImport applies an import payload through host.auth.save. Existing
// accounts are merged non-destructively.
func (s *Service) transferImport(ctx context.Context, raw []byte, call func(string, []byte) ([]byte, error)) (transferImportResult, error) {
	_ = ctx
	var req struct {
		Payload json.RawMessage `json:"payload"`
		Indexes []int           `json:"indexes,omitempty"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &req); err != nil || len(req.Payload) == 0 {
		return transferImportResult{}, failure("invalid_request", "import request must contain a payload field", 400)
	}
	items, err := parseTransferPayload(req.Payload)
	if err != nil {
		return transferImportResult{}, err
	}
	if len(req.Indexes) > 0 {
		selected := make([]transferItem, 0, len(req.Indexes))
		for _, idx := range req.Indexes {
			if idx < 0 || idx >= len(items) {
				return transferImportResult{}, failure("invalid_request", "import indexes contain an out-of-range entry", 400)
			}
			selected = append(selected, items[idx])
		}
		items = selected
	}
	existing, err := s.existingCredentials(call)
	if err != nil {
		return transferImportResult{}, err
	}
	res := transferImportResult{Items: make([]transferPreviewItem, 0, len(items))}
	seen := map[string]bool{}
	for _, item := range items {
		if item.Error != "" {
			res.Invalid++
			res.Items = append(res.Items, transferPreviewItem{Action: "invalid", Error: item.Error})
			continue
		}
		cred := item.Credential
		id := cred.ID()
		if seen[id] {
			res.Skipped++
			res.Items = append(res.Items, previewOf(cred, "duplicate"))
			continue
		}
		seen[id] = true
		var merged Credential
		base, exists := existing[id]
		if exists {
			merged = mergeImportedCredential(base, cred)
		} else {
			merged = cred
		}
		if err := merged.Validate(); err != nil {
			res.Invalid++
			res.Items = append(res.Items, transferPreviewItem{Action: "invalid", Site: cred.Site, UID: cred.UID, Error: asError(err).Message})
			continue
		}
		if err := saveCredentialToHost(call, merged, base); err != nil {
			res.Invalid++
			res.Items = append(res.Items, transferPreviewItem{Action: "invalid", Site: cred.Site, UID: cred.UID, Error: asError(err).Message})
			continue
		}
		if exists {
			res.Updated++
			res.Items = append(res.Items, previewOf(merged, "update"))
		} else {
			res.Imported++
			res.Items = append(res.Items, previewOf(merged, "add"))
		}
	}
	return res, nil
}

// saveCredentialToHost persists a credential via host.auth.save. Updates of an
// existing account keep the file name the host already uses so a profile
// backfill (for example a newly discovered display name) never renames the auth
// file and leaves a duplicate stale entry behind.
func saveCredentialToHost(call func(string, []byte) ([]byte, error), cred Credential, existing Credential) error {
	name := ""
	if existing.ID() != "" && existing.ID() == cred.ID() {
		name = existingAuthFileName(call, cred.ID())
	}
	return saveCredentialToHostAs(call, cred, name)
}

// saveCredentialToHostAs persists cred under preferredName when it is a safe
// local file name, falling back to cred.FileName().
func saveCredentialToHostAs(call func(string, []byte) ([]byte, error), cred Credential, preferredName string) error {
	fileName := strings.TrimSpace(preferredName)
	if fileName == "" || !filepath.IsLocal(fileName) || strings.ContainsAny(fileName, `/\:`) || !strings.HasSuffix(strings.ToLower(fileName), ".json") {
		var err error
		fileName, err = cred.FileName()
		if err != nil {
			return err
		}
	}
	raw, err := marshalCredential(cred)
	if err != nil {
		return failure("internal_error", "cannot encode credential", 500)
	}
	raw = mergeExistingHostMetadata(call, cred, fileName, raw)
	return hostRPC(call, "host.auth.save", map[string]any{"name": fileName, "json": json.RawMessage(raw)}, nil)
}

// mergeExistingHostMetadata overlays the marshaled credential onto the
// currently stored file so host-managed per-credential fields (for example the
// management UI's excluded_models rules) survive plugin saves. The credential's
// own fields always win; only keys the plugin does not own are inherited.
func mergeExistingHostMetadata(call func(string, []byte) ([]byte, error), cred Credential, fileName string, raw []byte) []byte {
	entries, err := hostAuthList(call)
	if err != nil {
		return raw
	}
	authIndex := ""
	for _, entry := range entries {
		if !strings.EqualFold(strings.TrimSpace(entry.Name), fileName) {
			continue
		}
		authIndex = strings.TrimSpace(entry.AuthIndex)
		break
	}
	if authIndex == "" {
		for _, entry := range entries {
			existing, loadErr := hostAuthLoad(call, entry.AuthIndex)
			if loadErr == nil && existing.ID() == cred.ID() {
				authIndex = strings.TrimSpace(entry.AuthIndex)
				break
			}
		}
	}
	if authIndex == "" {
		return raw
	}
	var result struct {
		JSON json.RawMessage `json:"json"`
	}
	if err := hostRPC(call, "host.auth.get", map[string]string{"auth_index": authIndex}, &result); err != nil || len(result.JSON) == 0 {
		return raw
	}
	var base map[string]any
	if err := json.Unmarshal(result.JSON, &base); err != nil || base == nil {
		return raw
	}
	var overlay map[string]any
	if err := json.Unmarshal(raw, &overlay); err != nil || overlay == nil {
		return raw
	}
	maps.Copy(base, overlay)
	base["disabled"] = cred.Disabled
	merged, err := json.Marshal(base)
	if err != nil {
		return raw
	}
	return merged
}

// existingAuthFileName returns the file name the host currently uses for the
// credential with the given id, or "" when it cannot be resolved.
func existingAuthFileName(call func(string, []byte) ([]byte, error), id string) string {
	entries, err := hostAuthList(call)
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		cred, loadErr := hostAuthLoad(call, entry.AuthIndex)
		if loadErr != nil {
			continue
		}
		if cred.ID() == id {
			return entry.Name
		}
	}
	return ""
}
