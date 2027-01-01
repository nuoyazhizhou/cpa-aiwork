package aiwork

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDefaultConfigValues(t *testing.T) {
	cfg := DefaultPluginConfig()
	if !cfg.CNModelPrefix || !cfg.IntlModelPrefix || cfg.ExcludeAutoModels {
		t.Fatalf("unexpected prefix defaults: %+v", cfg)
	}
	if !cfg.AutoCheckinEnabled || cfg.AutoCheckinTime != "09:00" {
		t.Fatalf("unexpected scheduler defaults: %+v", cfg)
	}
	if cfg.CheckinTransport != TransportHTTP || cfg.MinCreditThreshold != 0 {
		t.Fatalf("unexpected transport/guard defaults: %+v", cfg)
	}
	if cfg.QuotaGuardTTLSeconds != DefaultQuotaGuardTTLSeconds || cfg.MaxConcurrency != 3 {
		t.Fatalf("unexpected ttl/concurrency defaults: %+v", cfg)
	}
	if cfg.ExcludeModels != "" {
		t.Fatalf("unexpected exclude_models default: %q", cfg.ExcludeModels)
	}
	if len(ConfigFields()) != 10 {
		t.Fatalf("expected 10 advertised config fields, got %d", len(ConfigFields()))
	}
}

func TestParseConfigYAMLOverridesDefaults(t *testing.T) {
	cfg, err := ParseConfigYAML([]byte("cn_model_prefix: false\nauto_checkin_time: \"7:05\"\ncheckin_transport: http\nmax_concurrency: 8\n"))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if cfg.CNModelPrefix {
		t.Fatal("YAML override ignored")
	}
	if cfg.IntlModelPrefix != true {
		t.Fatal("unspecified fields must keep defaults")
	}
	if cfg.AutoCheckinTime != "07:05" {
		t.Fatalf("clock must be normalized as HH:MM in UTC+8: %q", cfg.AutoCheckinTime)
	}
	if cfg.CheckinTransport != TransportHTTP || cfg.MaxConcurrency != 8 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
}

func TestParseConfigRejectsInvalidValues(t *testing.T) {
	cases := map[string]string{
		"bad clock":        "auto_checkin_time: \"25:00\"\n",
		"bad clock format": "auto_checkin_time: \"9am\"\n",
		"bad transport":    "checkin_transport: smtp\n",
		"negative credit":  "min_credit_threshold: -1\n",
	}
	for name, raw := range cases {
		if _, err := ParseConfigYAML([]byte(raw)); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

func TestNormalizeConfigRejectsOutOfRange(t *testing.T) {
	for name, mutate := range map[string]func(*PluginConfig){
		"ttl too small":         func(c *PluginConfig) { c.QuotaGuardTTLSeconds = 1 },
		"ttl too large":         func(c *PluginConfig) { c.QuotaGuardTTLSeconds = 1_000_000 },
		"concurrency 0":         func(c *PluginConfig) { c.MaxConcurrency = 0 },
		"concurrency too large": func(c *PluginConfig) { c.MaxConcurrency = 1000 },
	} {
		cfg := DefaultPluginConfig()
		mutate(&cfg)
		if _, err := normalizeConfig(cfg); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
	cfg := DefaultPluginConfig()
	cfg.AutoCheckinTime = ""
	next, err := normalizeConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if next.AutoCheckinTime != DefaultAutoCheckinTime {
		t.Fatalf("empty clock must fall back to default, got %q", next.AutoCheckinTime)
	}
}

func TestConfigFileOverridesYAMLAndPersists(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(path)

	// Persist a panel write first.
	if _, err := svc.UpdateConfig([]byte(`{"cn_model_prefix":false,"min_credit_threshold":12.5}`)); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if info, err := os.Stat(path); err != nil {
		t.Fatalf("config file missing: %v", err)
	} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		// Windows has no POSIX mode bits; the atomic writer still requests 0600.
		t.Fatalf("config file must be 0600, got %o", info.Mode().Perm())
	}
	if svc.Config().MinCreditThreshold != 12.5 || svc.Config().CNModelPrefix {
		t.Fatalf("in-memory config not applied: %+v", svc.Config())
	}

	// A fresh instance reconfigured from YAML keeps the persisted file (panel wins).
	fresh := New()
	defer fresh.Close()
	fresh.SetConfigPath(path)
	if err := fresh.Reconfigure([]byte("cn_model_prefix: true\nmax_concurrency: 5\n")); err != nil {
		t.Fatalf("reconfigure failed: %v", err)
	}
	if fresh.Config().CNModelPrefix {
		t.Fatal("persisted config.json must win over YAML")
	}
	if fresh.Config().MinCreditThreshold != 12.5 {
		t.Fatalf("persisted threshold not loaded: %+v", fresh.Config())
	}
}

func TestUpdateConfigRejectsMalformedPatch(t *testing.T) {
	dir := t.TempDir()
	svc := New()
	defer svc.Close()
	svc.SetConfigPath(filepath.Join(dir, "config.json"))
	if _, err := svc.UpdateConfig([]byte(`{"max_concurrency":`)); err == nil {
		t.Fatal("malformed JSON must be rejected")
	}
	if _, err := svc.UpdateConfig([]byte(`{"auto_checkin_time":"99:99"}`)); err == nil {
		t.Fatal("invalid clock must be rejected")
	}
}

func TestNewWiresDefaultConfigPathWithoutSetConfigPath(t *testing.T) {
	// New() must wire DefaultConfigPath() so panel saves persist without an
	// explicit SetConfigPath call (regression: empty configPath made
	// saveConfigFile a silent no-op and host reconfigure wiped panel writes).
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv(ConfigPathEnv, path)
	svc := New()
	if svc.ConfigPath() != path {
		t.Fatalf("New() must prewire the standalone config path, got %q", svc.ConfigPath())
	}
	if _, err := svc.UpdateConfig([]byte(`{"exclude_auto_models":true}`)); err != nil {
		t.Fatalf("update failed: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("config file missing after update: %v", err)
	}
	if !strings.Contains(string(raw), `"exclude_auto_models": true`) {
		t.Fatalf("panel write not persisted: %s", raw)
	}
	svc.Close()

	fresh := New()
	defer fresh.Close()
	if !fresh.Config().ExcludeAutoModels {
		t.Fatal("New() must load the persisted standalone config")
	}
}
