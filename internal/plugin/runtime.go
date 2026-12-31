// Package plugin implements CPA's registration, management, and lifecycle RPC boundary.
package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	aiwork "cpa-aiwork/internal/aiwork"
)

// These wire contracts follow CPA sdk/pluginabi and sdk/pluginapi, ABI 1/schema 10.
// Metadata and ManagementResponse retain CPA's capitalized fields.
const (
	ABIVersion        = 1
	SchemaVersion     = 10
	Name              = aiwork.PluginID
	DisplayName       = "CPA AiWork"
	StatusPath        = "/v0/management/plugins/" + Name + "/status"
	DashboardPath     = "/v0/management/plugins/" + Name + "/dashboard"
	UsagePath         = "/v0/management/plugins/" + Name + "/usage"
	CapturePath       = "/v0/management/plugins/" + Name + "/capture-local"
	RenewPath         = "/v0/management/plugins/" + Name + "/renew"
	CreditsPath       = "/v0/management/plugins/" + Name + "/credits"
	CheckinPath       = "/v0/management/plugins/" + Name + "/checkin"
	ModelsPath        = "/v0/management/plugins/" + Name + "/models"
	SettingsPath      = "/v0/management/plugins/" + Name + "/settings"
	TransferBasePath  = "/v0/management/plugins/" + Name + "/transfer"
	SwitchDesktopPath = "/v0/management/plugins/" + Name + "/switch-desktop"
	LoginBasePath     = "/v0/management/plugins/" + Name + "/login"
	PanelResourcePath = aiwork.PanelResourcePath
	MaxRPCPayload     = 64 << 20
)

type metadata struct {
	Name             string
	Version          string
	Author           string
	GitHubRepository string
	ConfigFields     []aiwork.ConfigField
}

type registration struct {
	SchemaVersion uint32       `json:"schema_version"`
	Metadata      metadata     `json:"metadata"`
	Capabilities  capabilities `json:"capabilities"`
}

type capabilities struct {
	ManagementAPI         bool     `json:"management_api"`
	QuotaProvider         bool     `json:"quota_provider"`
	AuthProvider          bool     `json:"auth_provider"`
	ModelProvider         bool     `json:"model_provider"`
	Executor              bool     `json:"executor"`
	ExecutorModelScope    string   `json:"executor_model_scope"`
	ExecutorInputFormats  []string `json:"executor_input_formats"`
	ExecutorOutputFormats []string `json:"executor_output_formats"`
}

type lifecycleRequest struct {
	ConfigYAML    []byte `json:"config_yaml"`
	SchemaVersion uint32 `json:"schema_version"`
}

type managementRoute struct {
	Method string
	Path   string
}

type resourceRoute struct {
	Path        string
	Menu        string
	Description string
}

type managementRequest struct {
	Method         string
	Path           string
	Headers        map[string][]string
	Query          map[string][]string
	Body           []byte
	HostCallbackID string `json:"host_callback_id"`
}

type managementResponse struct {
	StatusCode int
	Headers    map[string][]string
	Body       []byte
}

type rpcError struct {
	Code              string      `json:"code"`
	Message           string      `json:"message"`
	HTTPStatus        int         `json:"http_status,omitempty"`
	UpstreamCode      string      `json:"upstream_code,omitempty"`
	RetryAfterSeconds json.Number `json:"retry_after_seconds,omitempty"`
	CredentialScoped  bool        `json:"credential_scoped,omitempty"`
}

type envelope struct {
	OK     bool      `json:"ok"`
	Result any       `json:"result,omitempty"`
	Error  *rpcError `json:"error,omitempty"`
}

// Runtime owns a native instance and waits for active RPCs before releasing its
// host callback. Lifecycle transitions serialize cancellation and registration.
type Runtime struct {
	mu          sync.Mutex
	lifecycleMu sync.Mutex
	active      sync.WaitGroup
	ctx         context.Context
	cancel      context.CancelFunc
	auth        *aiwork.Service
	call        func(string, []byte) ([]byte, error)
	registered  bool
	quiesced    bool
	closed      bool
}

// New returns a runtime without a host callback (tests).
func New() *Runtime {
	return NewWithHost(nil)
}

// NewWithHost binds the instance to the CPA-owned synchronous callback bridge.
func NewWithHost(call func(string, []byte) ([]byte, error)) *Runtime {
	ctx, cancel := context.WithCancel(context.Background())
	return &Runtime{ctx: ctx, cancel: cancel, auth: aiwork.New(), call: call}
}

// Handle dispatches CPA RPC methods and always returns a CPA JSON envelope.
func (r *Runtime) Handle(method string, raw []byte) []byte {
	if len(raw) > MaxRPCPayload {
		return Failure("request_too_large", "plugin RPC request exceeds the 64 MiB limit", 413)
	}
	if method == "plugin.shutdown" {
		r.Shutdown()
		return success(struct{}{})
	}
	if method == "plugin.register" || method == "plugin.reconfigure" || method == "plugin.quiesce" {
		r.lifecycleMu.Lock()
		defer r.lifecycleMu.Unlock()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return Failure("plugin_shutdown", "plugin has shut down", 503)
	}
	switch method {
	case "auth.identifier", "auth.parse", "auth.login.start", "auth.login.poll", "auth.refresh",
		"model.static", "model.for_auth",
		"executor.identifier", "executor.execute", "executor.execute_stream", "executor.count_tokens", "executor.http_request",
		"quota.identifier", "quota.describe", "quota.fetch", "quota.reset":
		if !r.registered {
			return Failure("not_registered", "plugin.register must succeed first", 409)
		}
		if r.quiesced {
			return Failure("plugin_quiesced", "plugin is quiesced", 503)
		}
		r.active.Add(1)
		ctx := r.ctx
		r.mu.Unlock()
		result := r.handleProvider(ctx, method, raw)
		r.mu.Lock()
		r.active.Done()
		return result
	case "plugin.register", "plugin.reconfigure":
		var req lifecycleRequest
		if err := decodeObject(raw, &req); err != nil {
			return Failure("invalid_request", err.Error(), 400)
		}
		if req.SchemaVersion < SchemaVersion {
			return Failure("incompatible_schema", fmt.Sprintf("schema_version must be at least %d", SchemaVersion), 400)
		}
		if r.quiesced {
			r.ctx, r.cancel = context.WithCancel(context.Background())
			r.auth = aiwork.New()
		}
		if err := r.auth.Reconfigure(req.ConfigYAML); err != nil {
			detail := asRPCError(err)
			return Failure(detail.Code, detail.Message, detail.HTTPStatus)
		}
		r.registered = true
		r.quiesced = false
		r.auth.EnsureScheduler(r.call)
		return success(registration{
			SchemaVersion: SchemaVersion,
			Metadata: metadata{
				Name:             DisplayName,
				Version:          aiwork.Version(),
				Author:           "nuoyazhizhou",
				GitHubRepository: "https://github.com/nuoyazhizhou/cpa-aiwork",
				ConfigFields:     aiwork.ConfigFields(),
			},
			Capabilities: capabilities{
				ManagementAPI:         true,
				QuotaProvider:         true,
				AuthProvider:          true,
				ModelProvider:         true,
				Executor:              true,
				ExecutorModelScope:    "oauth",
				ExecutorInputFormats:  []string{"openai"},
				ExecutorOutputFormats: []string{"openai"},
			},
		})
	case "plugin.quiesce":
		r.quiesced = true
		r.cancel()
		r.mu.Unlock()
		r.active.Wait()
		r.auth.Close()
		r.mu.Lock()
		return success(struct{}{})
	case "management.register", "management.handle":
		if !r.registered {
			return Failure("not_registered", "plugin.register must succeed first", 409)
		}
		if r.quiesced {
			return Failure("plugin_quiesced", "plugin is quiesced", 503)
		}
		if method == "management.register" {
			var req struct{ BasePath string }
			if err := decodeObject(raw, &req); err != nil {
				return Failure("invalid_request", err.Error(), 400)
			}
			if req.BasePath != "/v0/management" {
				return Failure("invalid_request", "BasePath must be /v0/management", 400)
			}
			return success(struct {
				Routes    []managementRoute `json:"routes"`
				Resources []resourceRoute   `json:"resources"`
			}{
				Routes: []managementRoute{
					{Method: "GET", Path: StatusPath},
					{Method: "GET", Path: DashboardPath},
					{Method: "GET", Path: UsagePath},
					{Method: "POST", Path: CapturePath},
					{Method: "POST", Path: RenewPath},
					{Method: "POST", Path: CreditsPath},
					{Method: "POST", Path: CheckinPath},
					{Method: "GET", Path: ModelsPath},
					{Method: "GET", Path: SettingsPath},
					{Method: "PUT", Path: SettingsPath},
					{Method: "POST", Path: TransferBasePath + "/preview"},
					{Method: "POST", Path: TransferBasePath + "/export"},
					{Method: "POST", Path: TransferBasePath + "/import"},
					{Method: "POST", Path: SwitchDesktopPath},
					{Method: "POST", Path: LoginBasePath + "/start"},
					{Method: "POST", Path: LoginBasePath + "/poll"},
					{Method: "POST", Path: LoginBasePath + "/cancel"},
				},
				Resources: []resourceRoute{
					{
						Path:        PanelResourcePath,
						Menu:        "AiWork",
						Description: "AiWork 登录捕获、自动签到、额度与导入导出控制台",
					},
				},
			})
		}
		var req managementRequest
		if err := decodeObject(raw, &req); err != nil {
			return Failure("invalid_request", err.Error(), 400)
		}
		r.active.Add(1)
		ctx := r.ctx
		r.mu.Unlock()
		res, err := r.auth.HandleManagement(ctx, req.HostCallbackID, r.call, req.Method, req.Path, req.Query, req.Body, aiwork.Version())
		r.mu.Lock()
		r.active.Done()
		if err != nil {
			detail := asRPCError(err)
			return Failure(detail.Code, detail.Message, detail.HTTPStatus)
		}
		return success(managementResponse{
			StatusCode: res.StatusCode,
			Headers:    res.Headers,
			Body:       res.Body,
		})
	default:
		return Failure("unknown_method", "unsupported method: "+method, 404)
	}
}

// Shutdown is idempotent and closes this instance to future RPC work.
func (r *Runtime) Shutdown() {
	r.lifecycleMu.Lock()
	defer r.lifecycleMu.Unlock()
	r.mu.Lock()
	r.closed = true
	r.cancel()
	r.mu.Unlock()
	r.active.Wait()
	r.auth.Close()
}

func (r *Runtime) handleProvider(ctx context.Context, method string, raw []byte) []byte {
	result, err := r.auth.Handle(ctx, method, raw, r.call)
	if err != nil {
		detail := &aiwork.Error{Code: "request_failed", Message: "AiWork request failed", HTTPStatus: 502}
		var typed *aiwork.Error
		if errors.As(err, &typed) {
			detail = typed
		}
		var retry json.Number
		if seconds, parseErr := strconv.ParseUint(detail.RetryAfter, 10, 64); parseErr == nil && seconds > 0 {
			retry = json.Number(strconv.FormatUint(seconds, 10))
		} else if deadline, parseErr := http.ParseTime(detail.RetryAfter); parseErr == nil {
			delay := max(time.Until(deadline), 0)
			seconds := int64(delay / time.Second)
			if delay%time.Second != 0 {
				seconds++
			}
			retry = json.Number(strconv.FormatInt(seconds, 10))
		}
		return marshal(envelope{Error: &rpcError{
			Code:              detail.Code,
			Message:           detail.Message,
			HTTPStatus:        detail.HTTPStatus,
			UpstreamCode:      detail.UpstreamCode,
			RetryAfterSeconds: retry,
			CredentialScoped:  detail.CredentialScoped,
		}})
	}
	return success(result)
}

func asRPCError(err error) *rpcError {
	var detail *aiwork.Error
	if errors.As(err, &detail) {
		return &rpcError{Code: detail.Code, Message: detail.Message, HTTPStatus: detail.HTTPStatus, UpstreamCode: detail.UpstreamCode, CredentialScoped: detail.CredentialScoped}
	}
	return &rpcError{Code: "request_failed", Message: "AiWork request failed", HTTPStatus: 502}
}

// Failure is also used at the C boundary, where invalid pointers/lengths must be
// rejected before a request can enter the JSON dispatcher.
func Failure(code, message string, status int) []byte {
	return marshal(envelope{Error: &rpcError{Code: code, Message: message, HTTPStatus: status}})
}

func success(result any) []byte {
	return marshal(envelope{OK: true, Result: result})
}

func marshal(value envelope) []byte {
	raw, err := json.Marshal(value)
	if err != nil {
		return []byte(`{"ok":false,"error":{"code":"internal_error","message":"cannot encode RPC response","http_status":500}}`)
	}
	return raw
}

func decodeObject(raw []byte, target any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("request must be a JSON object")
	}
	if err := json.Unmarshal(trimmed, target); err != nil {
		return fmt.Errorf("invalid request JSON: %w", err)
	}
	return nil
}
