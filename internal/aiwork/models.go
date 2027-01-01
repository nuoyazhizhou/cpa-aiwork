package aiwork

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

const modelCacheTTL = 30 * time.Minute

// ModelInfo mirrors the CPA model descriptor (capitalized field names).
type ModelInfo struct {
	ID          string
	Object      string
	OwnedBy     string
	Type        string
	DisplayName string
	Name        string
}

// ModelResponse is the model.static / model.for_auth result.
type ModelResponse struct {
	Provider   string
	Models     []ModelInfo
	AuthUpdate AuthData
}

type authModelRequest struct {
	AuthID         string
	AuthProvider   string
	StorageJSON    []byte
	Metadata       map[string]any
	HostCallbackID string `json:"host_callback_id"`
}

type cachedModelList struct {
	models     []string
	capturedAt time.Time
}

func (s *Service) models(ctx context.Context, method string, raw []byte, call func(string, []byte) ([]byte, error)) (ModelResponse, error) {
	result := ModelResponse{Provider: Provider, Models: []ModelInfo{}}
	if method == "model.static" {
		return result, nil
	}
	var req authModelRequest
	if err := decodeObject(raw, &req); err != nil {
		return result, err
	}
	if req.AuthProvider != "" && req.AuthProvider != Provider {
		return result, failure("invalid_credentials", "model.for_auth requires AiWork credentials", 400)
	}
	cred, handled, err := credentialFromJSON(req.StorageJSON)
	if err != nil {
		return result, err
	}
	if !handled {
		return result, failure("invalid_credentials", "model.for_auth requires cpa-aiwork-account/v1 credentials", 400)
	}
	if req.AuthID != "" && req.AuthID != cred.ID() {
		return result, failure("identity_mismatch", "credential scope does not match the selected account", 400)
	}
	site, ok := cred.SiteConfig()
	if !ok {
		return result, failure("invalid_credentials", "unknown AiWork site", 400)
	}

	upstream, err := s.discoverModels(ctx, cred, req.HostCallbackID, call)
	if err != nil {
		// Fall back to the last known snapshot rather than failing the catalog.
		upstream = append([]string(nil), cred.ModelSnapshot...)
	}
	cfg := s.Config()
	patterns := parseExcludeModelPatterns(cfg.ExcludeModels)
	prefix := ""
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
	for _, id := range upstream {
		id = strings.TrimSpace(id)
		if id == "" || !modelAllowed(id, cfg.ExcludeAutoModels) || isModelExcluded(id, prefix, patterns) {
			continue
		}
		result.Models = append(result.Models, ModelInfo{
			ID:          prefix + id,
			Object:      "model",
			OwnedBy:     Provider,
			Type:        "model",
			Name:        prefix + id,
			DisplayName: prefix + id,
		})
	}
	return result, nil
}

func modelAllowed(id string, excludeAuto bool) bool {
	if !excludeAuto {
		return true
	}
	lower := strings.ToLower(id)
	return lower != "automodel" && lower != "auto-high" && lower != "auto"
}

// stripModelPrefix removes the site's display prefix, returning the upstream id.
func stripModelPrefix(site Site, model string) string {
	if site.ModelPrefix != "" && strings.HasPrefix(model, site.ModelPrefix) {
		return strings.TrimPrefix(model, site.ModelPrefix)
	}
	return model
}

// cacheModelList records a freshly discovered model catalog for one account.
func (s *Service) cacheModelList(id string, ids []string) {
	if id == "" {
		return
	}
	s.modelMu.Lock()
	if s.modelCache == nil {
		s.modelCache = make(map[string]*cachedModelList)
	}
	s.modelCache[id] = &cachedModelList{models: append([]string(nil), ids...), capturedAt: timeNow()}
	s.modelMu.Unlock()
}

func (s *Service) discoverModels(ctx context.Context, cred Credential, callbackID string, call func(string, []byte) ([]byte, error)) ([]string, error) {
	id := cred.ID()
	s.modelMu.Lock()
	if s.modelCache == nil {
		s.modelCache = make(map[string]*cachedModelList)
	}
	cached := s.modelCache[id]
	s.modelMu.Unlock()
	if cached != nil && timeNow().Sub(cached.capturedAt) < modelCacheTTL {
		return cached.models, nil
	}

	ids, err := fetchRouterModels(ctx, cred, callbackID, call)
	if err == nil && len(ids) > 0 {
		s.modelMu.Lock()
		s.modelCache[id] = &cachedModelList{models: ids, capturedAt: timeNow()}
		s.modelMu.Unlock()
		return ids, nil
	}
	if cached != nil {
		return cached.models, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, failure("models_unavailable", "upstream returned no models", 502)
}

func fetchRouterModels(ctx context.Context, cred Credential, callbackID string, call func(string, []byte) ([]byte, error)) ([]string, error) {
	headers := jsonRequestHeaders(map[string]string{
		"Authorization": "Bearer " + cred.Auth.RouterAPIKey,
	})
	resp, err := doHostHTTP(ctx, call, hostRequest{
		Method:         http.MethodGet,
		URL:            strings.TrimRight(cred.RouterBaseURL, "/") + "/models",
		Headers:        headers,
		HostCallbackID: callbackID,
	})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, failure("models_unavailable", "AiWork router returned an error for the model catalog", 502)
	}
	return parseModelIDs(resp.Body)
}

// parseModelIDs accepts both OpenAI-style {"data":[{"id":..}]} and a bare
// {"models":[..]} / {"data":[..]} string list.
func parseModelIDs(body []byte) ([]string, error) {
	var doc struct {
		Data   json.RawMessage `json:"data"`
		Models json.RawMessage `json:"models"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, failure("invalid_upstream", "AiWork returned an invalid model catalog", 502)
	}
	raw := doc.Data
	if len(raw) == 0 || string(raw) == "null" {
		raw = doc.Models
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var objects []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Enabled *bool  `json:"enabled"`
	}
	if json.Unmarshal(raw, &objects) == nil {
		ids := make([]string, 0, len(objects))
		for _, o := range objects {
			id := strings.TrimSpace(firstNonEmpty(o.ID, o.Name))
			if id == "" {
				continue
			}
			if o.Enabled != nil && !*o.Enabled {
				continue
			}
			ids = append(ids, id)
		}
		return ids, nil
	}
	var plain []string
	if json.Unmarshal(raw, &plain) == nil {
		ids := make([]string, 0, len(plain))
		for _, s := range plain {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				ids = append(ids, trimmed)
			}
		}
		return ids, nil
	}
	return nil, failure("invalid_upstream", "AiWork returned an unrecognised model catalog", 502)
}
