package aiwork

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
)

func TestExcludeModelsFiltersSuppliedList(t *testing.T) {
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		return httpResponse{StatusCode: 200, Body: []byte(`{"data":[{"id":"glm-5.3"},{"id":"glm-5.4"},{"id":"kimi-k3.2-flash"},{"id":"automodel"}]}`)}
	}
	svc := New()
	defer svc.Close()
	cred := testCredential()
	rawCred, _ := marshalCredential(cred)
	reqRaw, _ := json.Marshal(map[string]any{"AuthID": cred.ID(), "AuthProvider": Provider, "StorageJSON": rawCred})

	discover := func() []string {
		t.Helper()
		reply, err := svc.models(context.Background(), "model.for_auth", reqRaw, host.call)
		if err != nil {
			t.Fatalf("model.for_auth: %v", err)
		}
		ids := make([]string, 0, len(reply.Models))
		for _, m := range reply.Models {
			ids = append(ids, m.ID)
		}
		return ids
	}

	ids := discover()
	if !slices.Contains(ids, "aw-cn/glm-5.3") || !slices.Contains(ids, "aw-cn/kimi-k3.2-flash") {
		t.Fatalf("default discovery missing models: %v", ids)
	}

	cfg := svc.Config()
	cfg.ExcludeModels = "aw-cn/glm-5.3,*-flash"
	svc.applyConfig(cfg)
	ids = discover()
	if slices.Contains(ids, "aw-cn/glm-5.3") || slices.Contains(ids, "aw-cn/kimi-k3.2-flash") {
		t.Fatalf("excluded models still supplied: %v", ids)
	}
	if !slices.Contains(ids, "aw-cn/glm-5.4") {
		t.Fatalf("non-excluded model disappeared: %v", ids)
	}

	// Raw model IDs also match prefixed exposed IDs.
	cfg.ExcludeModels = "glm-5.4"
	svc.applyConfig(cfg)
	if ids := discover(); slices.Contains(ids, "aw-cn/glm-5.4") {
		t.Fatalf("raw ID exclusion failed: %v", ids)
	}

	cfg.ExcludeModels = ""
	svc.applyConfig(cfg)
	if ids := discover(); !slices.Contains(ids, "aw-cn/glm-5.3") || !slices.Contains(ids, "aw-cn/glm-5.4") {
		t.Fatalf("clearing exclusion did not restore models: %v", ids)
	}
}
