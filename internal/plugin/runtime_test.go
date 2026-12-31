package plugin

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

type pluginEnvelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

func callRuntime(t *testing.T, r *Runtime, method, body string) pluginEnvelope {
	t.Helper()
	raw := r.Handle(method, []byte(body))
	var env pluginEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("%s returned an invalid envelope: %v (%s)", method, err, raw)
	}
	return env
}

func registeredRuntime(t *testing.T) *Runtime {
	t.Helper()
	r := New()
	if env := callRuntime(t, r, "plugin.register", `{"schema_version":10}`); !env.OK {
		t.Fatalf("register failed: %+v", env.Error)
	}
	return r
}

func TestRegisterRejectsOldSchema(t *testing.T) {
	r := New()
	defer r.Shutdown()
	env := callRuntime(t, r, "plugin.register", `{"schema_version":9}`)
	if env.OK || env.Error == nil || env.Error.Code != "incompatible_schema" || env.Error.HTTPStatus != 400 {
		t.Fatalf("expected incompatible_schema, got %+v", env.Error)
	}
	if env := callRuntime(t, r, "auth.identifier", `{}`); env.OK || env.Error == nil || env.Error.Code != "not_registered" {
		t.Fatalf("provider calls must require registration first: %+v", env.Error)
	}
}

func TestRegisterAdvertisesCapabilitiesAndConfigFields(t *testing.T) {
	r := registeredRuntime(t)
	defer r.Shutdown()
	env := callRuntime(t, r, "plugin.register", `{"schema_version":10}`)
	if !env.OK {
		t.Fatalf("reconfigure failed: %+v", env.Error)
	}
	var reg struct {
		SchemaVersion uint32 `json:"schema_version"`
		Metadata      struct {
			Name         string `json:"Name"`
			Version      string `json:"Version"`
			ConfigFields []struct {
				Name string `json:"Name"`
			} `json:"ConfigFields"`
		} `json:"metadata"`
		Capabilities capabilities `json:"capabilities"`
	}
	if err := json.Unmarshal(env.Result, &reg); err != nil {
		t.Fatal(err)
	}
	if reg.SchemaVersion != SchemaVersion {
		t.Fatalf("schema_version: want %d got %d", SchemaVersion, reg.SchemaVersion)
	}
	if reg.Metadata.Name != DisplayName || reg.Metadata.Version == "" {
		t.Fatalf("unexpected metadata: %+v", reg.Metadata)
	}
	if len(reg.Metadata.ConfigFields) != 9 {
		t.Fatalf("expected 9 config fields, got %d", len(reg.Metadata.ConfigFields))
	}
	caps := reg.Capabilities
	if !caps.ManagementAPI || !caps.QuotaProvider || !caps.AuthProvider || !caps.ModelProvider || !caps.Executor {
		t.Fatalf("missing capability flags: %+v", caps)
	}
	if caps.ExecutorModelScope != "oauth" {
		t.Fatalf("executor_model_scope must be oauth: %q", caps.ExecutorModelScope)
	}
	if len(caps.ExecutorInputFormats) != 1 || caps.ExecutorInputFormats[0] != "openai" ||
		len(caps.ExecutorOutputFormats) != 1 || caps.ExecutorOutputFormats[0] != "openai" {
		t.Fatalf("unexpected executor formats: %+v", caps)
	}
}

func TestProviderDispatchAndErrorMapping(t *testing.T) {
	r := registeredRuntime(t)
	defer r.Shutdown()

	env := callRuntime(t, r, "auth.identifier", `{}`)
	if !env.OK || !strings.Contains(string(env.Result), `"identifier":"aiwork"`) {
		t.Fatalf("unexpected auth.identifier: %s", env.Result)
	}
	// CPA's generic OAuth login contract is not used; browser login is served
	// by the panel device-flow routes and auth.login.* must fail honestly.
	env = callRuntime(t, r, "auth.login.start", `{}`)
	if env.OK || env.Error == nil || env.Error.Code != "unsupported_operation" || env.Error.HTTPStatus != 501 {
		t.Fatalf("expected 501 unsupported_operation, got %+v", env.Error)
	}
	if !strings.Contains(env.Error.Message, "/login/start") {
		t.Fatalf("auth.login.start error should point at the panel login route: %q", env.Error.Message)
	}
	env = callRuntime(t, r, "quota.reset", `{}`)
	if env.OK || env.Error == nil || env.Error.HTTPStatus != 501 {
		t.Fatalf("expected quota.reset 501, got %+v", env.Error)
	}
	env = callRuntime(t, r, "total.unknown", `{}`)
	if env.OK || env.Error == nil || env.Error.Code != "unknown_method" {
		t.Fatalf("expected unknown_method, got %+v", env.Error)
	}
}

func TestManagementRegisterUsesPluginIDMountPath(t *testing.T) {
	r := registeredRuntime(t)
	defer r.Shutdown()

	if env := callRuntime(t, r, "management.register", `{"BasePath":"/v1"}`); env.OK || env.Error == nil || env.Error.Code != "invalid_request" {
		t.Fatalf("unexpected BasePath must be rejected: %+v", env.Error)
	}
	env := callRuntime(t, r, "management.register", `{"BasePath":"/v0/management"}`)
	if !env.OK {
		t.Fatalf("management.register failed: %+v", env.Error)
	}
	var reg struct {
		Routes []struct {
			Method string
			Path   string
		}
		Resources []struct {
			Path string
			Menu string
		}
	}
	if err := json.Unmarshal(env.Result, &reg); err != nil {
		t.Fatal(err)
	}
	if len(reg.Routes) != 17 {
		t.Fatalf("expected 17 management routes, got %d", len(reg.Routes))
	}
	wantPrefix := "/v0/management/plugins/cpa-aiwork/"
	for _, route := range reg.Routes {
		if !strings.HasPrefix(route.Path, wantPrefix) {
			t.Fatalf("route %q is not mounted under %s", route.Path, wantPrefix)
		}
	}
	if len(reg.Resources) != 1 || reg.Resources[0].Path != "/panel" {
		t.Fatalf("unexpected resources: %+v", reg.Resources)
	}
}

func TestManagementServesPanelAndStatus(t *testing.T) {
	r := registeredRuntime(t)
	defer r.Shutdown()

	if env := callRuntime(t, r, "management.handle", `{"Method":"GET","Path":"/v0/management/plugins/cpa-aiwork/status"}`); !env.OK {
		t.Fatalf("status failed: %+v", env.Error)
	}
	env := callRuntime(t, r, "management.handle", `{"Method":"GET","Path":"/v0/management/plugins/cpa-aiwork/status"}`)
	var res managementResponse
	if err := json.Unmarshal(env.Result, &res); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status code: %d", res.StatusCode)
	}
	if got := res.Headers["Cache-Control"]; len(got) == 0 || got[0] != "no-store" {
		t.Fatalf("management responses must be no-store: %v", res.Headers)
	}
	if !strings.Contains(string(res.Body), `"cpa-aiwork"`) && !strings.Contains(string(res.Body), `"aiwork"`) {
		t.Fatalf("unexpected status body: %s", res.Body)
	}

	panelEnv := callRuntime(t, r, "management.handle", `{"Method":"GET","Path":"/v0/resource/plugins/cpa-aiwork/panel"}`)
	if !panelEnv.OK {
		t.Fatalf("panel failed: %+v", panelEnv.Error)
	}
	var panel managementResponse
	if err := json.Unmarshal(panelEnv.Result, &panel); err != nil {
		t.Fatal(err)
	}
	if panel.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(panel.Headers["Content-Type"][0]), "text/html") {
		t.Fatalf("unexpected panel response: %d %v", panel.StatusCode, panel.Headers)
	}
	if !strings.Contains(string(panel.Body), "/v0/management/plugins/cpa-aiwork") {
		t.Fatal("panel must target the cpa-aiwork management mount")
	}

	methodEnv := callRuntime(t, r, "management.handle", `{"Method":"POST","Path":"/v0/management/plugins/cpa-aiwork/status"}`)
	if !methodEnv.OK {
		t.Fatalf("wrong method must surface as an HTTP response, not an RPC error: %+v", methodEnv.Error)
	}
	var wrongMethod managementResponse
	if err := json.Unmarshal(methodEnv.Result, &wrongMethod); err != nil {
		t.Fatal(err)
	}
	if wrongMethod.StatusCode != http.StatusNotFound {
		t.Fatalf("unexpected status for wrong method: %d", wrongMethod.StatusCode)
	}
}

func TestQuiesceThenReconfigureAndShutdown(t *testing.T) {
	r := registeredRuntime(t)
	if env := callRuntime(t, r, "plugin.quiesce", `{}`); !env.OK {
		t.Fatalf("quiesce failed: %+v", env.Error)
	}
	if env := callRuntime(t, r, "auth.identifier", `{}`); env.OK || env.Error == nil || env.Error.Code != "plugin_quiesced" {
		t.Fatalf("quiesced plugin must reject provider calls: %+v", env.Error)
	}
	if env := callRuntime(t, r, "plugin.register", `{"schema_version":10}`); !env.OK {
		t.Fatalf("re-register after quiesce failed: %+v", env.Error)
	}
	if env := callRuntime(t, r, "plugin.shutdown", `{}`); !env.OK {
		t.Fatalf("shutdown failed: %+v", env.Error)
	}
	if env := callRuntime(t, r, "auth.identifier", `{}`); env.OK || env.Error == nil || env.Error.Code != "plugin_shutdown" {
		t.Fatalf("shutdown plugin must reject calls: %+v", env.Error)
	}
	// Shutdown is idempotent.
	r.Shutdown()
}

func TestOversizedRequestRejected(t *testing.T) {
	r := registeredRuntime(t)
	defer r.Shutdown()
	big := make([]byte, MaxRPCPayload+1)
	for i := range big {
		big[i] = ' '
	}
	raw := r.Handle("auth.parse", big)
	var env pluginEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	if env.OK || env.Error == nil || env.Error.Code != "request_too_large" || env.Error.HTTPStatus != 413 {
		t.Fatalf("expected 413 request_too_large, got %+v", env.Error)
	}
}
