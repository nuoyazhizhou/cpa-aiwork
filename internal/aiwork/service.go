// Package aiwork implements the AiWork (DTCoder) provider plugin for CLIProxyAPI:
// local login capture, OAuth rotation, OpenAI-compatible gateway forwarding,
// quota snapshots, daily jittered check-in scheduling and JSON account transfer.
package aiwork

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
)

// Service owns all runtime state of one plugin instance. Network transport and
// credential persistence belong to the CPA host and are reached through call.
type Service struct {
	mu     sync.Mutex
	closed bool

	cfgMu      sync.RWMutex
	cfg        PluginConfig
	configPath string

	refreshMu       sync.Mutex
	refreshAccounts map[string]*refreshAccount

	modelMu    sync.Mutex
	modelCache map[string]*cachedModelList

	guardMu    sync.Mutex
	quotaCache map[string]*cachedQuota

	slotMu       sync.Mutex
	accountSlots map[string]chan struct{}

	schedMu      sync.Mutex
	checkinGates map[string]chan struct{}
	schedOnce    sync.Once
	schedCancel  context.CancelFunc
	schedWake    chan struct{}

	// dailyMu guards dailyStatus: the latest known check-in outcome per
	// account for the current UTC+8 business day. It is fed by submitCheckin
	// and by live Status probes on dashboard/usage refresh.
	dailyMu     sync.Mutex
	dailyStatus map[string]dailyCheckinStatus

	// newTransport overrides the configured check-in transport in tests.
	newTransport CheckinTransport

	switchMu         sync.Mutex
	switchProcesses  desktopProcessOps
	switchWriteFile  func(path string, data []byte, perm os.FileMode) error
	switchRecoverErr string

	// desktopHomeOverride / desktopSyncWrite are test seams for the token
	// write-back into the local desktop state (syncDesktopTokens).
	desktopHomeOverride string
	desktopSyncWrite    func(path string, data []byte, perm os.FileMode) error
	lastDesktopSync     desktopSyncState

	// loginMu guards the in-flight device-code login flows started from the
	// control panel (POST /login/start, /login/poll, /login/cancel).
	loginMu    sync.Mutex
	loginFlows map[string]*loginFlow
}

// New returns a ready service with default configuration.
func New() *Service {
	s := &Service{
		cfg:        DefaultPluginConfig(),
		configPath: DefaultConfigPath(),
	}
	if s.configPath != "" {
		if loaded, ok, err := loadConfigFromFile(s.configPath); err == nil && ok {
			if normalized, normErr := normalizeConfig(loaded); normErr == nil {
				s.cfg = normalized
			}
		}
	}
	return s
}

// Close releases background goroutines.
func (s *Service) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	s.stopScheduler()
}

// Reconfigure applies plugin YAML config, then overlays the standalone JSON
// config file when present (the panel writes that file, so it wins).
func (s *Service) Reconfigure(yamlRaw []byte) error {
	cfg, err := ParseConfigYAML(yamlRaw)
	if err != nil {
		return err
	}
	s.cfgMu.Lock()
	path := s.configPath
	s.cfgMu.Unlock()
	if strings.TrimSpace(path) != "" {
		if loaded, ok, loadErr := loadConfigFromFile(path); loadErr == nil && ok {
			if merged, normErr := normalizeConfig(loaded); normErr == nil {
				cfg = merged
			}
		}
	}
	s.applyConfig(cfg)
	// Startup crash recovery: any pending desktop-switch journal is rolled back
	// before the plugin serves requests. Errors are kept for /status instead of
	// blocking plugin startup.
	_, _ = s.RecoverPendingSwitches()
	return nil
}

func (s *Service) applyConfig(cfg PluginConfig) {
	s.cfgMu.Lock()
	s.cfg = cfg
	s.cfgMu.Unlock()
	s.wakeScheduler()
}

// UpdateConfig merges a JSON settings patch onto the current config, validates
// it, persists it to the standalone config file and applies it.
func (s *Service) UpdateConfig(patch []byte) (PluginConfig, error) {
	current := s.Config()
	if len(strings.TrimSpace(string(patch))) > 0 {
		if err := json.Unmarshal(patch, &current); err != nil {
			return PluginConfig{}, failure("invalid_config", "settings payload is not valid JSON", 400)
		}
	}
	next, err := normalizeConfig(current)
	if err != nil {
		return PluginConfig{}, err
	}
	path := s.ConfigPath()
	if err := saveConfigFile(path, next); err != nil {
		return PluginConfig{}, failure("config_write_failed", "cannot persist cpa-aiwork config", 500)
	}
	s.applyConfig(next)
	return next, nil
}

// Handle dispatches one provider RPC.
func (s *Service) Handle(ctx context.Context, method string, raw []byte, call func(string, []byte) ([]byte, error)) (any, error) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, failure("service_closed", "AiWork service is closed", 503)
	}

	switch method {
	case "executor.identifier", "executor.execute", "executor.execute_stream", "executor.count_tokens", "executor.http_request":
		return s.execute(ctx, method, raw, call)
	case "auth.identifier":
		return map[string]any{
			"identifier":           Provider,
			"identifiers":          []string{SiteCN, SiteOverseas},
			"credential_providers": []string{Provider},
			"entries": []map[string]string{
				{"identifier": SiteCN, "name": "AiWork 国内版"},
				{"identifier": SiteOverseas, "name": "AiWork 海外版"},
			},
		}, nil
	case "auth.parse":
		return parseAuth(raw)
	case "auth.refresh":
		return s.authRefresh(ctx, raw, call)
	case "auth.login.start", "auth.login.poll":
		// CPA's generic auth.login contract does not render a device-flow user
		// code, so browser login lives in the plugin panel instead
		// (POST /login/start + /login/poll).
		return nil, failure("unsupported_operation", "cpa-aiwork browser login is served by the control panel (POST /login/start, /login/poll)", 501)
	case "model.static", "model.for_auth":
		return s.models(ctx, method, raw, call)
	case "quota.identifier":
		return quotaIdentifier(), nil
	case "quota.describe":
		return quotaDescribe(), nil
	case "quota.fetch":
		return s.quotaFetch(ctx, raw, call)
	case "quota.reset":
		return nil, failure("unsupported_operation", "AiWork quota reset is not supported", 501)
	default:
		return nil, failure("unsupported_operation", "unsupported method: "+method, 501)
	}
}

// errorResult converts any error to the typed *Error used across the boundary.
func errorResult(err error) *Error {
	var detail *Error
	if errors.As(err, &detail) {
		return detail
	}
	return failure("request_failed", "AiWork request failed", 502)
}
