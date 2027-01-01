package aiwork

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	DefaultAutoCheckinTime      = "09:00"
	DefaultQuotaGuardTTLSeconds = 300
	MinQuotaGuardTTLSeconds     = 10
	MaxQuotaGuardTTLSeconds     = 86400
	MinMaxConcurrency           = 1
	MaxMaxConcurrency           = 100
)

// ConfigPathEnv overrides the standalone JSON config file location.
const ConfigPathEnv = "CPA_AIWORK_CONFIG_PATH"

// PluginConfig holds plugin-level runtime settings configured under
// plugins.configs.cpa-aiwork or through the control panel.
//
// AutoCheckinTime is interpreted in Asia/Shanghai (UTC+8), not in the host
// machine's local timezone: the scheduler's day boundary is UTC+8, so the
// anchor must be on the same clock or hosts outside UTC+8 would schedule into
// the wrong business day.
type PluginConfig struct {
	CNModelPrefix        bool    `json:"cn_model_prefix" yaml:"cn_model_prefix"`
	IntlModelPrefix      bool    `json:"intl_model_prefix" yaml:"intl_model_prefix"`
	ExcludeAutoModels    bool    `json:"exclude_auto_models" yaml:"exclude_auto_models"`
	ExcludeModels        string  `json:"exclude_models" yaml:"exclude_models"`
	AutoCheckinEnabled   bool    `json:"auto_checkin_enabled" yaml:"auto_checkin_enabled"`
	AutoCheckinTime      string  `json:"auto_checkin_time" yaml:"auto_checkin_time"`
	CheckinTransport     string  `json:"checkin_transport" yaml:"checkin_transport"`
	MinCreditThreshold   float64 `json:"min_credit_threshold" yaml:"min_credit_threshold"`
	QuotaGuardTTLSeconds int     `json:"quota_guard_ttl_seconds" yaml:"quota_guard_ttl_seconds"`
	MaxConcurrency       int     `json:"max_concurrency" yaml:"max_concurrency"`
}

// ConfigField describes one configuration field exposed in plugin.register.
type ConfigField struct {
	Name        string   `json:"Name"`
	Type        string   `json:"Type"`
	Default     any      `json:"Default,omitempty"`
	EnumValues  []string `json:"EnumValues,omitempty"`
	Description string   `json:"Description,omitempty"`
}

// DefaultPluginConfig returns the default AiWork plugin configuration.
func DefaultPluginConfig() PluginConfig {
	return PluginConfig{
		CNModelPrefix:        true,
		IntlModelPrefix:      true,
		ExcludeAutoModels:    false,
		AutoCheckinEnabled:   true,
		AutoCheckinTime:      DefaultAutoCheckinTime,
		CheckinTransport:     TransportHTTP,
		MinCreditThreshold:   0,
		QuotaGuardTTLSeconds: DefaultQuotaGuardTTLSeconds,
		MaxConcurrency:       3,
	}
}

// ConfigFields returns the configuration schema advertised to CPA.
func ConfigFields() []ConfigField {
	return []ConfigField{
		{Name: "cn_model_prefix", Type: "boolean", Default: true, Description: "Prefix domestic AiWork (CN) model IDs with aw-cn/"},
		{Name: "intl_model_prefix", Type: "boolean", Default: true, Description: "Prefix overseas AiWork model IDs with aw-ai/"},
		{Name: "exclude_auto_models", Type: "boolean", Default: false, Description: "Hide automodel and auto-high from discovered models"},
		{Name: "exclude_models", Type: "string", Default: "", Description: "Comma-separated model IDs or * wildcard patterns (e.g. glm-5.3,*-paid) to exclude from the supplied model list"},
		{Name: "auto_checkin_enabled", Type: "boolean", Default: true, Description: "Enable the daily scheduled check-in"},
		{Name: "auto_checkin_time", Type: "string", Default: DefaultAutoCheckinTime, Description: "Daily anchor HH:MM in Asia/Shanghai (UTC+8); accounts run at staggered random times within +-3h"},
		{Name: "checkin_transport", Type: "string", Default: TransportHTTP, EnumValues: []string{TransportHTTP, TransportACP}, Description: "Check-in transport: http (headless public API, verified) or acp (local AiWork CLI bridge, not yet verified)"},
		{Name: "min_credit_threshold", Type: "number", Default: 0, Description: "Per-account minimum remaining credits; below it credit-consuming models return 429 credit_below_threshold (0 disables the guard)"},
		{Name: "quota_guard_ttl_seconds", Type: "number", Default: DefaultQuotaGuardTTLSeconds, Description: "Cached quota snapshot freshness window in seconds before the guard refreshes it (10-86400)"},
		{Name: "max_concurrency", Type: "number", Default: 3, Description: "Maximum concurrent upstream requests per account (1-100)"},
	}
}

// ParseConfigYAML parses plugin YAML configuration onto DefaultPluginConfig.
func ParseConfigYAML(raw []byte) (PluginConfig, error) {
	cfg := DefaultPluginConfig()
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("{}")) {
		return cfg, nil
	}
	if err := yaml.Unmarshal(trimmed, &cfg); err != nil {
		return PluginConfig{}, failure("invalid_config", "invalid cpa-aiwork plugin config YAML", 400)
	}
	return normalizeConfig(cfg)
}

func normalizeConfig(cfg PluginConfig) (PluginConfig, error) {
	anchor := strings.TrimSpace(cfg.AutoCheckinTime)
	if anchor == "" {
		anchor = DefaultAutoCheckinTime
	}
	hour, minute, err := parseClockHHMM(anchor)
	if err != nil {
		return PluginConfig{}, err
	}
	cfg.AutoCheckinTime = fmt.Sprintf("%02d:%02d", hour, minute)

	transport := strings.ToLower(strings.TrimSpace(cfg.CheckinTransport))
	if transport == "" {
		transport = TransportACP
	}
	if transport != TransportACP && transport != TransportHTTP {
		return PluginConfig{}, failure("invalid_config", "checkin_transport must be acp or http", 400)
	}
	cfg.CheckinTransport = transport

	if math.IsNaN(cfg.MinCreditThreshold) || math.IsInf(cfg.MinCreditThreshold, 0) || cfg.MinCreditThreshold < 0 {
		return PluginConfig{}, failure("invalid_config", "min_credit_threshold must be a finite number >= 0", 400)
	}
	if cfg.QuotaGuardTTLSeconds < MinQuotaGuardTTLSeconds || cfg.QuotaGuardTTLSeconds > MaxQuotaGuardTTLSeconds {
		return PluginConfig{}, failure("invalid_config", fmt.Sprintf("quota_guard_ttl_seconds must be between %d and %d", MinQuotaGuardTTLSeconds, MaxQuotaGuardTTLSeconds), 400)
	}
	if cfg.MaxConcurrency < MinMaxConcurrency || cfg.MaxConcurrency > MaxMaxConcurrency {
		return PluginConfig{}, failure("invalid_config", fmt.Sprintf("max_concurrency must be between %d and %d", MinMaxConcurrency, MaxMaxConcurrency), 400)
	}
	return cfg, nil
}

func parseClockHHMM(value string) (int, int, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 || len(parts[0]) < 1 || len(parts[0]) > 2 || len(parts[1]) != 2 {
		return 0, 0, failure("invalid_config", "auto_checkin_time must use 24-hour HH:MM format", 400)
	}
	hour, errH := strconv.Atoi(parts[0])
	minute, errM := strconv.Atoi(parts[1])
	if errH != nil || errM != nil || hour < 0 || hour > 23 || minute < 0 || minute > 59 {
		return 0, 0, failure("invalid_config", "auto_checkin_time must be a valid 24-hour time between 00:00 and 23:59", 400)
	}
	return hour, minute, nil
}

// Config returns the active plugin configuration.
func (s *Service) Config() PluginConfig {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

// DefaultConfigPath returns the standalone JSON config file path.
func DefaultConfigPath() string {
	if override := strings.TrimSpace(os.Getenv(ConfigPathEnv)); override != "" {
		return override
	}
	if testing.Testing() {
		return ""
	}
	return filepath.Join("data", "cpa-aiwork", "config.json")
}

// SetConfigPath sets the standalone JSON config path and loads it when present.
func (s *Service) SetConfigPath(path string) error {
	trimmed := strings.TrimSpace(path)
	s.cfgMu.Lock()
	s.configPath = trimmed
	s.cfgMu.Unlock()
	if trimmed == "" {
		return nil
	}
	loaded, ok, err := loadConfigFromFile(trimmed)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	merged, err := normalizeConfig(loaded)
	if err != nil {
		return err
	}
	s.applyConfig(merged)
	return nil
}

// ConfigPath returns the active standalone config file path.
func (s *Service) ConfigPath() string {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.configPath
}

func loadConfigFromFile(path string) (PluginConfig, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return PluginConfig{}, false, nil
		}
		return PluginConfig{}, false, failure("config_read_failed", "cannot read cpa-aiwork config file", 500)
	}
	var cfg PluginConfig
	cfg = DefaultPluginConfig()
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return PluginConfig{}, false, failure("invalid_config", "cpa-aiwork config file is not valid JSON", 400)
	}
	return cfg, true, nil
}

// saveConfigFile persists cfg to path atomically with 0600 permissions.
func saveConfigFile(path string, cfg PluginConfig) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(path, raw, 0o600)
}
