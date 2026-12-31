package aiwork

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Desktop switch journal and state schemas.
const (
	SwitchJournalSchema      = "cpa-aiwork-switch-journal/v1"
	DesktopSwitchStateSchema = "cpa-aiwork-desktop-switch/v1"

	switchJournalPending   = "pending"
	switchJournalCommitted = "committed"
)

// State-directory files touched by a desktop switch. Order is also the write
// order during the transaction.
var desktopSwitchFileNames = []string{
	"config.json",
	".env",
	"auth.json",
	".config-reload-generation.json",
}

// Environment variable names used by the desktop client's config.json refs.
const (
	envAccessToken         = "AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_ACCESS_TOKEN"
	envAccessTokenLegacy   = "AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_ACCESS_TOKEN"
	envRefreshToken        = "AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_REFRESH_TOKEN"
	envRefreshTokenLegacy  = "AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_REFRESH_TOKEN"
	envExpiresAt           = "AGENTIX_CONFIG_DTCODER_EXTERNAL_AUTH_EXPIRES_AT"
	envExpiresAtLegacy     = "AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_EXPIRES_AT"
	envClientID            = "AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_CLIENT_ID"
	envRouterAPIKey        = "AGENTIX_CONFIG_MODELS_AIWORK_ROUTER_API_KEY"
	switchJournalDirName   = "switch-journal"
	desktopSwitchStateName = "desktop-switch.json"
)

var exactEnvRefPattern = regexp.MustCompile(`^\$\{([A-Z0-9_]+)\}$`)

// errDesktopExeMissing reports that the target desktop executable is not
// installed; callers downgrade it to a warning after the files were committed.
var errDesktopExeMissing = errors.New("desktop executable not found")

// desktopProcessOps isolates process control so tests never touch real
// processes. Stop targets exact executable paths; Start launches the desktop.
type desktopProcessOps interface {
	Stop(site Site, appDataDir string) ([]string, error)
	Start(site Site, appDataDir string) (string, error)
}

type realDesktopProcesses struct{}

func desktopExePaths(site Site, appDataDir string) []string {
	paths := []string{site.DesktopExe}
	if strings.TrimSpace(appDataDir) != "" && strings.TrimSpace(site.CLIExe) != "" {
		rel := strings.ReplaceAll(site.CLIExe, `\`, "/")
		paths = append(paths, filepath.Join(appDataDir, filepath.FromSlash(rel)))
	}
	return paths
}

// desktopProcessRoots returns the directories whose processes belong to the
// selected site's desktop install: the desktop install dir and the state-dir
// program dir (desktop tray/crashpad/update helpers and the CLI gateway live
// there but are not the two exact executables).
func desktopProcessRoots(site Site, appDataDir string) []string {
	var roots []string
	if dir := filepath.Dir(site.DesktopExe); strings.TrimSpace(dir) != "" {
		roots = append(roots, strings.ToLower(dir))
	}
	if strings.TrimSpace(appDataDir) != "" && strings.TrimSpace(site.CLIExe) != "" {
		rel := strings.ReplaceAll(site.CLIExe, `\`, "/")
		progDir := filepath.Dir(filepath.Join(appDataDir, filepath.FromSlash(rel)))
		roots = append(roots, strings.ToLower(progDir))
	}
	return roots
}

// stopScript builds the PowerShell used by realDesktopProcesses.Stop: kill
// every process whose executable path is one of the exact targets or lives
// under one of the site's install roots, then poll until none remain (max
// 15s), then a short grace period so the OS releases the desktop's
// single-instance lock before the switch starts the new instance.
func stopScript(site Site, appDataDir string) string {
	exact := desktopExePaths(site, appDataDir)
	roots := desktopProcessRoots(site, appDataDir)
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	list := func(items []string) string {
		quoted := make([]string, 0, len(items))
		for _, p := range items {
			quoted = append(quoted, quote(p))
		}
		return strings.Join(quoted, ", ")
	}
	return fmt.Sprintf(`$targets = @(%s)
$roots = @(%s)
function Test-Match([string]$p) {
  if (-not $p) { return $false }
  if ($targets -contains $p) { return $true }
  $lp = $p.ToLower()
  foreach ($r in $roots) { if ($r -and $lp.StartsWith($r + '\')) { return $true } }
  return $false
}
function Get-Matched { Get-CimInstance Win32_Process | Where-Object { Test-Match $_.ExecutablePath } }
$stopped = @()
Get-Matched | ForEach-Object {
  try { Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop; $stopped += $_.ExecutablePath } catch {}
}
$deadline = (Get-Date).AddSeconds(15)
while ((Get-Date) -lt $deadline) {
  $left = @(Get-Matched)
  if ($left.Count -eq 0) { break }
  $left | ForEach-Object { try { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } catch {} }
  Start-Sleep -Milliseconds 500
}
Start-Sleep -Milliseconds 1500
$stopped -join [Environment]::NewLine
`, list(exact), list(roots))
}

// Stop terminates every process belonging to the selected site's desktop
// install (exact executables plus helper processes under the install roots),
// waits until none remain, and leaves a short grace period so the next Start
// does not race the previous instance's single-instance lock.
func (realDesktopProcesses) Stop(site Site, appDataDir string) ([]string, error) {
	if runtime.GOOS != "windows" {
		return nil, errors.New("desktop process control is only supported on Windows")
	}
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", stopScript(site, appDataDir))
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && len(exitErr.Stderr) > 0 {
			return nil, fmt.Errorf("powershell stop failed: %s", strings.TrimSpace(string(exitErr.Stderr)))
		}
		return nil, fmt.Errorf("powershell stop failed: %w", err)
	}
	var stopped []string
	for _, line := range strings.Split(string(out), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			stopped = append(stopped, trimmed)
		}
	}
	return stopped, nil
}

// desktopExeRunning reports whether any process with the exact executable
// path is currently alive.
func desktopExeRunning(exe string) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	quoted := "'" + strings.ReplaceAll(exe, "'", "''") + "'"
	script := fmt.Sprintf(`(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq %s } | Measure-Object).Count`, quoted)
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script).Output()
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	return err == nil && n > 0
}

// Start launches the desktop executable without waiting for it to exit. If
// the app exits immediately (typically the previous instance's
// single-instance lock was still being released), it retries once after a
// short delay instead of leaving the user with a dead desktop.
func (realDesktopProcesses) Start(site Site, appDataDir string) (string, error) {
	exe := site.DesktopExe
	if _, err := os.Stat(exe); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: %s", errDesktopExeMissing, exe)
		}
		return "", err
	}
	launch := func() (<-chan struct{}, error) {
		cmd := exec.Command(exe)
		cmd.Dir = filepath.Dir(exe)
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		exited := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(exited)
		}()
		return exited, nil
	}
	waitAlive := func(exited <-chan struct{}) bool {
		select {
		case <-exited:
			return false
		case <-time.After(6 * time.Second):
			return true
		}
	}
	if desktopExeRunning(exe) {
		// A desktop instance is already up (e.g. the user reopened it); do
		// not start a second one — that only produces the "another instance"
		// dialog.
		return exe, nil
	}
	exited, err := launch()
	if err != nil {
		return "", err
	}
	if waitAlive(exited) {
		return exe, nil
	}
	// Died within 6s: give the lock a moment, then retry once.
	time.Sleep(3 * time.Second)
	exited, err = launch()
	if err != nil {
		return "", err
	}
	if waitAlive(exited) {
		return exe, nil
	}
	return "", fmt.Errorf("desktop exited immediately after launch: %s", exe)
}

// SwitchRecoveryResult summarises one startup/recovery journal scan.
type SwitchRecoveryResult struct {
	Scanned    int `json:"scanned"`
	RolledBack int `json:"rolled_back"`
	Cleaned    int `json:"cleaned"`
}

// switchFileSnapshot is the crash-rollback record of one state file.
type switchFileSnapshot struct {
	Name          string `json:"name"`
	Existed       bool   `json:"existed"`
	SHA256        string `json:"sha256,omitempty"`
	Mode          uint32 `json:"mode,omitempty"`
	ContentBase64 string `json:"content_base64,omitempty"`
}

// switchJournal is persisted at data/cpa-aiwork/switch-journal/<scope_hash>.json
// before any state file is mutated. "pending" journals are rolled back on
// recovery; "committed" ones only need cleanup.
type switchJournal struct {
	Path        string               `json:"-"`
	Schema      string               `json:"schema"`
	Status      string               `json:"status"`
	Scope       string               `json:"scope"`
	AuthID      string               `json:"auth_id"`
	Site        string               `json:"site"`
	StateDir    string               `json:"state_dir"`
	StartedAt   string               `json:"started_at"`
	CommittedAt string               `json:"committed_at,omitempty"`
	Files       []switchFileSnapshot `json:"files"`
}

// desktopSwitchState is the last-successful-switch record (no secrets).
type desktopSwitchState struct {
	Schema           string `json:"schema"`
	LastSwitchedAt   string `json:"last_switched_at"`
	AuthID           string `json:"auth_id"`
	Site             string `json:"site"`
	UID              string `json:"uid,omitempty"`
	StateDir         string `json:"state_dir"`
	ReloadGeneration int64  `json:"reload_generation"`
}

type desktopSwitchRequest struct {
	AuthID     string `json:"auth_id"`
	DryRun     bool   `json:"dry_run"`
	HomeDir    string `json:"home_dir,omitempty"`
	AppDataDir string `json:"app_data_dir,omitempty"`
	Restart    *bool  `json:"restart,omitempty"`
}

type desktopSwitchFileResult struct {
	Name          string `json:"name"`
	ExistedBefore bool   `json:"existed_before"`
	Changed       bool   `json:"changed"`
	SHA256Before  string `json:"sha256_before,omitempty"`
	SHA256After   string `json:"sha256_after,omitempty"`
}

type desktopSwitchResponse struct {
	Switched         bool                      `json:"switched"`
	DryRun           bool                      `json:"dry_run"`
	AuthID           string                    `json:"auth_id"`
	Site             string                    `json:"site"`
	StateDir         string                    `json:"state_dir"`
	BundleSource     string                    `json:"bundle_source,omitempty"` // "captured" or "synthetic"
	Files            []desktopSwitchFileResult `json:"files"`
	EnvKeys          []string                  `json:"env_keys"`
	StoppedProcesses []string                  `json:"stopped_processes,omitempty"`
	DesktopStarted   bool                      `json:"desktop_started"`
	DesktopExe       string                    `json:"desktop_exe,omitempty"`
	ReloadGeneration int64                     `json:"reload_generation,omitempty"`
	LastSwitchedAt   string                    `json:"last_switched_at,omitempty"`
	Warnings         []string                  `json:"warnings,omitempty"`
}

// ---- Service paths and recovery -------------------------------------------

func (s *Service) aiworkDataDir() string {
	if path := strings.TrimSpace(s.ConfigPath()); path != "" {
		return filepath.Dir(path)
	}
	return filepath.Join("data", "cpa-aiwork")
}

func (s *Service) switchJournalDir() string {
	return filepath.Join(s.aiworkDataDir(), switchJournalDirName)
}

func (s *Service) desktopSwitchStatePath() string {
	return filepath.Join(s.aiworkDataDir(), desktopSwitchStateName)
}

func switchScopeHash(site Site, stateDir string) string {
	canonical := site.ID + "|" + filepath.Clean(stateDir)
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])[:16]
}

func (s *Service) switchJournalPath(site Site, stateDir string) string {
	return filepath.Join(s.switchJournalDir(), switchScopeHash(site, stateDir)+".json")
}

func (s *Service) switchProcessOps() desktopProcessOps {
	if s.switchProcesses != nil {
		return s.switchProcesses
	}
	return realDesktopProcesses{}
}

func (s *Service) switchStateWriter() func(path string, data []byte, perm os.FileMode) error {
	if s.switchWriteFile != nil {
		return s.switchWriteFile
	}
	return atomicWriteFile
}

// RecoverPendingSwitches scans the journal directory and rolls back every
// pending switch (or cleans up committed journals). It is safe to call when no
// directory exists.
func (s *Service) RecoverPendingSwitches() (SwitchRecoveryResult, error) {
	s.switchMu.Lock()
	defer s.switchMu.Unlock()
	res, err := s.recoverPendingSwitchesLocked()
	if err != nil {
		s.switchRecoverErr = err.Error()
	} else {
		s.switchRecoverErr = ""
	}
	return res, err
}

func (s *Service) recoverPendingSwitchesLocked() (SwitchRecoveryResult, error) {
	var res SwitchRecoveryResult
	dir := s.switchJournalDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return res, nil
		}
		return res, failure("switch_journal_recovery_failed", "cannot read the desktop switch journal directory: "+err.Error(), 500)
	}
	var problems []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		res.Scanned++
		path := filepath.Join(dir, entry.Name())
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			problems = append(problems, entry.Name()+": "+readErr.Error())
			continue
		}
		var journal switchJournal
		if json.Unmarshal(raw, &journal) != nil || journal.Schema != SwitchJournalSchema {
			problems = append(problems, entry.Name()+": invalid journal")
			continue
		}
		journal.Path = path
		switch journal.Status {
		case switchJournalCommitted:
			if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				problems = append(problems, entry.Name()+": "+rmErr.Error())
				continue
			}
			res.Cleaned++
		case switchJournalPending:
			if rbErr := rollbackSwitchJournal(&journal); rbErr != nil {
				problems = append(problems, entry.Name()+": "+rbErr.Error())
				continue
			}
			res.RolledBack++
		default:
			problems = append(problems, entry.Name()+": unknown journal status")
		}
	}
	if len(problems) > 0 {
		return res, failure("switch_journal_recovery_failed", "desktop switch journal recovery failed: "+strings.Join(problems, "; "), 500)
	}
	return res, nil
}

// rollbackSwitchJournal restores every snapshotted state file from the journal
// and removes the journal on success. It always uses the real atomic writer so
// a failing write hook cannot also break the rollback path.
func rollbackSwitchJournal(j *switchJournal) error {
	if j == nil {
		return errors.New("nil switch journal")
	}
	if strings.TrimSpace(j.StateDir) == "" {
		return errors.New("journal has no state_dir")
	}
	for _, snap := range j.Files {
		if !isSwitchStateFile(snap.Name) {
			return fmt.Errorf("journal references unexpected file %q", snap.Name)
		}
		path := filepath.Join(j.StateDir, snap.Name)
		if !snap.Existed {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("cannot remove %s: %w", snap.Name, err)
			}
			continue
		}
		data, err := base64.StdEncoding.DecodeString(snap.ContentBase64)
		if err != nil {
			return fmt.Errorf("journal snapshot %s is corrupt: %w", snap.Name, err)
		}
		if sha256Hex(data) != snap.SHA256 {
			return fmt.Errorf("journal snapshot %s failed its SHA-256 check", snap.Name)
		}
		perm := os.FileMode(snap.Mode)
		if perm == 0 {
			perm = 0o600
		}
		if err := atomicWriteFile(path, data, perm); err != nil {
			return fmt.Errorf("cannot restore %s: %w", snap.Name, err)
		}
		restored, err := os.ReadFile(path)
		if err != nil || sha256Hex(restored) != snap.SHA256 {
			return fmt.Errorf("restored %s does not match its snapshot", snap.Name)
		}
	}
	if j.Path != "" {
		if err := os.Remove(j.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func isSwitchStateFile(name string) bool {
	for _, allowed := range desktopSwitchFileNames {
		if name == allowed {
			return true
		}
	}
	return false
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// synthesizeDesktopBundle builds a minimal desktop login bundle from the
// credential itself, for accounts that were never logged in through this
// machine's desktop app (device-code logins). The desktop keeps its tokens in
// .env under the fixed AGENTIX_CONFIG_AIWORK_EXTERNAL_AUTH_* names and its
// auth.json entries carry no secrets — only registration fields the credential
// already knows. The entry template (version/channel/provider stamps) is
// cloned from the existing auth.json when one is present. The identity proof
// secret of a real desktop login cannot be synthesized, and the current
// desktop build no longer populates active_login/login_provenance, so both are
// omitted.
func synthesizeDesktopBundle(stateDir string, site Site, cred Credential, now time.Time) (*DesktopBundle, []string, error) {
	warnings := []string{}
	entry := map[string]any{}
	if raw, err := os.ReadFile(filepath.Join(stateDir, "auth.json")); err == nil && json.Valid(raw) {
		var doc struct {
			Entries []map[string]any `json:"entries"`
		}
		if json.Unmarshal(raw, &doc) == nil && len(doc.Entries) > 0 {
			for k, v := range doc.Entries[0] {
				entry[k] = v
			}
			warnings = append(warnings, "synthetic login state cloned the entry template from the existing auth.json")
		} else {
			warnings = append(warnings, "existing auth.json is missing or invalid; the synthetic entry uses default registration fields")
		}
	} else {
		warnings = append(warnings, "no existing auth.json found; the synthetic entry uses default registration fields")
	}
	entry["user_id"] = cred.UID
	entry["distribution"] = site.Distribution
	entry["auth_env"] = site.OwnerScope
	entry["provider"] = "aiwork-router"
	entry["channel"] = "prod"
	entry["base_url"] = strings.TrimSuffix(strings.TrimSpace(site.RouterBaseURL), "/v1")
	if cred.ExpiresAt().IsZero() {
		entry["expires_at"] = now.Unix()
		warnings = append(warnings, "credential has no expires_at; the synthetic entry expiry defaults to now")
	} else {
		entry["expires_at"] = cred.ExpiresAt().Unix()
	}
	authJSON, err := json.MarshalIndent(map[string]any{"entries": []map[string]any{entry}}, "", "  ")
	if err != nil {
		return nil, warnings, failure("internal_error", "cannot encode the synthetic auth.json", 500)
	}
	authJSON = append(authJSON, '\n')
	return &DesktopBundle{
		AuthJSON:        authJSON,
		ActiveLogin:     map[string]any{},
		LoginProvenance: map[string]any{},
	}, warnings, nil
}

// ---- Planning --------------------------------------------------------------

type stateFileRead struct {
	name    string
	existed bool
	raw     []byte
	mode    os.FileMode
}

func readStateFile(stateDir, name string) (stateFileRead, error) {
	path := filepath.Join(stateDir, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return stateFileRead{name: name}, nil
		}
		return stateFileRead{}, err
	}
	mode := os.FileMode(0o600)
	if info, statErr := os.Stat(path); statErr == nil {
		if perm := info.Mode().Perm(); perm != 0 {
			mode = perm
		}
	}
	return stateFileRead{name: name, existed: true, raw: raw, mode: mode}, nil
}

func (r stateFileRead) snapshot() switchFileSnapshot {
	snap := switchFileSnapshot{Name: r.name, Existed: r.existed}
	if r.existed {
		snap.SHA256 = sha256Hex(r.raw)
		snap.Mode = uint32(r.mode.Perm())
		snap.ContentBase64 = base64.StdEncoding.EncodeToString(r.raw)
	}
	return snap
}

type switchFilePlan struct {
	Name          string
	ExistedBefore bool
	Before        []byte
	After         []byte
}

type desktopSwitchPlan struct {
	Files            []switchFilePlan
	Snapshot         []switchFileSnapshot
	EnvKeys          []string
	ReloadGeneration int64
	Warnings         []string
}

func (p *desktopSwitchPlan) fileResults() []desktopSwitchFileResult {
	out := make([]desktopSwitchFileResult, 0, len(p.Files))
	for _, f := range p.Files {
		res := desktopSwitchFileResult{
			Name:          f.Name,
			ExistedBefore: f.ExistedBefore,
			Changed:       !f.ExistedBefore || !bytes.Equal(f.Before, f.After),
			SHA256After:   sha256Hex(f.After),
		}
		if f.ExistedBefore {
			res.SHA256Before = sha256Hex(f.Before)
		}
		out = append(out, res)
	}
	return out
}

func ensureMapField(parent map[string]any, key string) (map[string]any, error) {
	if v, ok := parent[key]; ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("field " + key + " is not a JSON object")
		}
		return m, nil
	}
	m := map[string]any{}
	parent[key] = m
	return m, nil
}

func envRefName(value string) (string, bool) {
	m := exactEnvRefPattern.FindStringSubmatch(strings.TrimSpace(value))
	if len(m) != 2 {
		return "", false
	}
	return m[1], true
}

func cloneAnyMap(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneAnyValue(v)
	}
	return out
}

func cloneAnyValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		return cloneAnyMap(typed)
	case []any:
		out := make([]any, len(typed))
		for i := range typed {
			out[i] = cloneAnyValue(typed[i])
		}
		return out
	default:
		return v
	}
}

func validateDesktopBundle(cred Credential, site Site, bundle *DesktopBundle) error {
	if bundle == nil || !bundleHasContent(bundle) {
		return failure("desktop_bundle_incomplete", "account has no desktop_bundle; capture it from a logged-in AiWork desktop app first", 409)
	}
	if len(bytes.TrimSpace(bundle.AuthJSON)) == 0 || !json.Valid(bundle.AuthJSON) {
		return failure("desktop_bundle_incomplete", "desktop_bundle.auth_json is missing or invalid; recapture the account", 409)
	}
	// active_login / login_provenance / identity_proof_secret are optional:
	// the current desktop build leaves active_login and login_provenance empty
	// and switching synthesizes its own login state when the credential was
	// never captured from a desktop login.
	if strings.TrimSpace(cred.Auth.AccessToken) == "" {
		return failure("desktop_bundle_incomplete", "credential has no access_token; refresh the account before switching", 409)
	}
	if strings.TrimSpace(cred.Auth.RefreshToken) == "" {
		return failure("desktop_bundle_incomplete", "credential has no refresh_token; refresh the account before switching", 409)
	}
	if strings.TrimSpace(cred.Auth.RouterAPIKey) == "" {
		return failure("desktop_bundle_incomplete", "credential has no router_api_key; refresh the account before switching", 409)
	}
	if len(bundle.ActiveLogin) == 0 {
		return failure("desktop_bundle_incomplete", "desktop_bundle.active_login is missing; recapture the account", 409)
	}
	if owner := stringField(bundle.ActiveLogin, "owner_distribution"); owner != "" && owner != site.OwnerScope {
		return failure("site_mismatch", "desktop_bundle.active_login belongs to a different AiWork site", 409)
	}
	if uid := stringField(bundle.Identity, "user_id"); uid != "" && uid != cred.UID {
		return failure("desktop_bundle_mismatch", "desktop_bundle.identity.user_id does not match the credential uid", 409)
	}
	if uid := stringField(bundle.LoginProvenance, "user_id"); uid != "" && uid != cred.UID {
		return failure("desktop_bundle_mismatch", "desktop_bundle.login_provenance.user_id does not match the credential uid", 409)
	}
	var doc struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(bundle.AuthJSON, &doc); err != nil {
		return failure("desktop_bundle_incomplete", "desktop_bundle.auth_json is not a valid auth document; recapture the account", 409)
	}
	if len(doc.Entries) == 0 {
		return failure("desktop_bundle_incomplete", "desktop_bundle.auth_json has no login entries; recapture the account", 409)
	}
	for _, entry := range doc.Entries {
		if dist := stringField(entry, "distribution"); dist != "" && dist != site.Distribution {
			return failure("site_mismatch", "desktop_bundle.auth_json belongs to a different AiWork site", 409)
		}
		if uid := stringField(entry, "user_id"); uid != "" && uid != cred.UID {
			return failure("desktop_bundle_mismatch", "desktop_bundle.auth_json user_id does not match the credential uid", 409)
		}
	}
	return nil
}

// buildDesktopSwitchPlan renders the new config.json / .env / auth.json /
// reload-generation contents purely in memory. It never writes anything.
func buildDesktopSwitchPlan(stateDir string, site Site, cred Credential, bundle *DesktopBundle, now time.Time) (*desktopSwitchPlan, error) {
	reads := make([]stateFileRead, 0, len(desktopSwitchFileNames))
	for _, name := range desktopSwitchFileNames {
		read, err := readStateFile(stateDir, name)
		if err != nil {
			return nil, failure("state_read_failed", "cannot read "+name+" from the AiWork state directory", 500)
		}
		reads = append(reads, read)
	}
	configRead, envRead, _, genRead := reads[0], reads[1], reads[2], reads[3]

	var cfg map[string]any
	if configRead.existed && len(bytes.TrimSpace(configRead.raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(configRead.raw))
		dec.UseNumber()
		if err := dec.Decode(&cfg); err != nil {
			return nil, failure("state_config_invalid", "config.json in the AiWork state directory is not valid JSON", 409)
		}
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	invalid := func(field string) error {
		return failure("state_config_invalid", "config.json has an unexpected value type for "+field, 409)
	}

	aiworkMap, err := ensureMapField(cfg, "aiwork")
	if err != nil {
		return nil, invalid("aiwork")
	}
	if existingExt, ok := aiworkMap["external_auth"].(map[string]any); ok {
		if base := stringField(existingExt, "base_url"); base != "" {
			if existingSite, ok := siteForAuthBaseURL(base); ok && existingSite.ID != site.ID {
				return nil, failure("site_mismatch", "the state directory currently holds a different AiWork site; refusing to mix CN and Overseas logins", 409)
			}
		}
	}

	envMap := parseDotEnv(envRead.raw)
	upserts := map[string]string{}
	warnings := []string{}

	// setBinding keeps the existing config style: a ${VAR} reference stays a
	// reference (value goes to .env); an inline literal stays inline.
	setBinding := func(target map[string]any, key, canonical, alternate, value string) {
		if strings.TrimSpace(value) == "" {
			return
		}
		refName := ""
		inline := false
		numExisting := false
		if existing, ok := target[key]; ok && existing != nil {
			if text, isString := existing.(string); isString {
				trimmed := strings.TrimSpace(text)
				if name, isRef := envRefName(trimmed); isRef {
					refName = name
				} else if trimmed != "" {
					inline = true
				}
			} else {
				// Non-string inline value (e.g. numeric expires_at) stays inline.
				inline = true
				_, numExisting = existing.(json.Number)
			}
		}
		if inline {
			// A numeric existing value (the real desktop's expires_at form)
			// must stay numeric, not become a string.
			if numExisting {
				if _, err := strconv.ParseInt(value, 10, 64); err == nil {
					target[key] = json.Number(value)
					return
				}
			}
			target[key] = value
			return
		}
		if refName == "" {
			refName = canonical
		}
		target[key] = "${" + refName + "}"
		upserts[refName] = value
		if alternate != "" && alternate != refName {
			if _, present := envMap[alternate]; present {
				upserts[alternate] = value
			}
		}
	}

	ext, err := ensureMapField(aiworkMap, "external_auth")
	if err != nil {
		return nil, invalid("aiwork.external_auth")
	}
	ext["base_url"] = site.AuthBaseURL
	ext["web_url"] = site.WebURL
	ext["accept_language"] = site.AcceptLanguage
	if cred.Auth.ExpiresIn > 0 {
		ext["expires_in"] = cred.Auth.ExpiresIn
	}
	setBinding(ext, "client_id", envClientID, "", cred.Auth.ClientID)
	setBinding(ext, "access_token", envAccessToken, envAccessTokenLegacy, cred.Auth.AccessToken)
	setBinding(ext, "refresh_token", envRefreshToken, envRefreshTokenLegacy, cred.Auth.RefreshToken)
	if expires := cred.ExpiresAt(); !expires.IsZero() {
		setBinding(ext, "expires_at", envExpiresAt, envExpiresAtLegacy, strconv.FormatInt(expires.Unix(), 10))
	} else {
		warnings = append(warnings, "credential has no expires_at; the existing desktop expiry was kept")
	}

	routerAuth, err := ensureMapField(aiworkMap, "router_auth")
	if err != nil {
		return nil, invalid("aiwork.router_auth")
	}
	if base := strings.TrimRight(strings.TrimSpace(cred.RouterBaseURL), "/"); strings.HasSuffix(base, "/v1") {
		routerAuth["service_base_url"] = strings.TrimSuffix(base, "/v1")
	}
	if Allowed(cred.ExchangeURL) {
		routerAuth["exchange_url"] = cred.ExchangeURL
	}
	// The worker daemon validates aiwork.router_auth strictly and exits with
	// code 2 ("missing field `mode`") on an incomplete section: fill the full
	// shape the desktop writes on its own logins when fields are absent.
	if _, ok := routerAuth["mode"]; !ok {
		routerAuth["mode"] = "external"
	}
	if _, ok := routerAuth["provider_ids"]; !ok {
		routerAuth["provider_ids"] = []any{"aiwork-router"}
	}
	if _, ok := routerAuth["login_env"]; !ok {
		routerAuth["login_env"] = "prod"
	}

	activeLogin := cloneAnyMap(bundle.ActiveLogin)
	if len(activeLogin) > 0 {
		if owner := stringField(activeLogin, "owner_distribution"); owner != "" && owner != site.OwnerScope {
			return nil, failure("site_mismatch", "the desktop login belongs to a different AiWork site", 409)
		}
		aiworkMap["active_login"] = activeLogin
	} else {
		// The current desktop build leaves active_login empty; drop any stale
		// record from the previous login instead of keeping it half-valid.
		delete(aiworkMap, "active_login")
	}

	diag, err := ensureMapField(cfg, "diagnostics")
	if err != nil {
		return nil, invalid("diagnostics")
	}

	identity := cloneAnyMap(bundle.Identity)
	loginProvenance := cloneAnyMap(bundle.LoginProvenance)
	if len(identity) == 0 {
		if len(loginProvenance) == 0 {
			// Synthetic login state: build the identity from the credential,
			// preserving unrelated keys (e.g. account_isolation_configured)
			// already recorded in the state's config.json.
			identity = cloneAnyMap(identityField(diag, "identity"))
			if identity == nil {
				identity = map[string]any{}
			}
			delete(identity, "login_provenance")
			identity["user_id"] = cred.UID
			if cred.DisplayName != "" {
				identity["nick_name"] = cred.DisplayName
			}
			if cred.Email != "" {
				identity["email"] = cred.Email
			}
			identity["login_provenance"] = map[string]any{}
		} else {
			identity = map[string]any{
				"user_id":          cred.UID,
				"login_provenance": cloneAnyMap(loginProvenance),
			}
			if cred.DisplayName != "" {
				identity["nick_name"] = cred.DisplayName
			}
			if cred.Email != "" {
				identity["email"] = cred.Email
			}
		}
	} else {
		if uid := stringField(identity, "user_id"); uid != "" && uid != cred.UID {
			return nil, failure("desktop_bundle_mismatch", "desktop_bundle.identity.user_id does not match the credential uid", 409)
		}
		if existingProv, ok := identity["login_provenance"].(map[string]any); ok {
			if len(loginProvenance) == 0 {
				loginProvenance = cloneAnyMap(existingProv)
			}
		} else if len(loginProvenance) > 0 {
			identity["login_provenance"] = cloneAnyMap(loginProvenance)
		}
	}
	if lp, ok := identity["login_provenance"].(map[string]any); ok {
		if uid := stringField(lp, "user_id"); uid != "" && uid != cred.UID {
			return nil, failure("desktop_bundle_mismatch", "desktop_bundle.login_provenance.user_id does not match the credential uid", 409)
		}
	}
	proofRef := credentialRef(loginProvenance)
	if proofRef == "" {
		if lp, ok := identity["login_provenance"].(map[string]any); ok {
			proofRef = credentialRef(lp)
		}
	}
	if proofRef != "" && strings.TrimSpace(bundle.IdentityProofSecret) != "" {
		upserts[proofRef] = bundle.IdentityProofSecret
	}
	diag["identity"] = identity

	modelsMap, err := ensureMapField(cfg, "models")
	if err != nil {
		return nil, invalid("models")
	}
	routerModel, err := ensureMapField(modelsMap, "aiwork-router")
	if err != nil {
		return nil, invalid("models.aiwork-router")
	}
	routerModel["base_url"] = cred.RouterBaseURL
	if _, ok := routerModel["api"]; !ok {
		routerModel["api"] = "openai-completions"
	}
	setBinding(routerModel, "api_key", envRouterAPIKey, "", cred.Auth.RouterAPIKey)

	configAfter, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, failure("internal_error", "cannot encode config.json", 500)
	}
	configAfter = append(configAfter, '\n')

	envAfter := mergeDotEnv(envRead.raw, upserts)
	resolved := parseDotEnv(envAfter)
	for key, want := range upserts {
		if resolved[key] != want {
			return nil, failure("env_verification_failed", "cannot encode "+key+" into .env; the value contains unsupported characters", 500)
		}
	}

	authAfter := append([]byte(nil), bundle.AuthJSON...)
	genAfter, genValue := nextReloadGeneration(genRead.raw, now)

	plan := &desktopSwitchPlan{
		ReloadGeneration: genValue,
		Warnings:         warnings,
		Snapshot:         make([]switchFileSnapshot, 0, len(reads)),
		Files: []switchFilePlan{
			{Name: "config.json", ExistedBefore: configRead.existed, Before: configRead.raw, After: configAfter},
			{Name: ".env", ExistedBefore: envRead.existed, Before: envRead.raw, After: envAfter},
			{Name: "auth.json", ExistedBefore: reads[2].existed, Before: reads[2].raw, After: authAfter},
			{Name: ".config-reload-generation.json", ExistedBefore: genRead.existed, Before: genRead.raw, After: genAfter},
		},
	}
	for _, read := range reads {
		plan.Snapshot = append(plan.Snapshot, read.snapshot())
	}
	plan.EnvKeys = make([]string, 0, len(upserts))
	for key := range upserts {
		plan.EnvKeys = append(plan.EnvKeys, key)
	}
	sort.Strings(plan.EnvKeys)
	return plan, nil
}

func nextReloadGeneration(raw []byte, now time.Time) ([]byte, int64) {
	prev := int64(0)
	if len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var doc map[string]any
		if dec.Decode(&doc) == nil {
			switch v := doc["generation"].(type) {
			case json.Number:
				if n, err := v.Int64(); err == nil {
					prev = n
				}
			case float64:
				prev = int64(v)
			}
		}
	}
	next := now.UnixMilli()
	if next <= prev {
		next = prev + 1
	}
	out, _ := json.MarshalIndent(map[string]any{"generation": next}, "", "  ")
	out = append(out, '\n')
	return out, next
}

// mergeDotEnv applies targeted KEY=VALUE upserts while preserving every other
// line (comments, ordering, CRLF endings, unrelated MCP/model keys) byte for
// byte. Keys not yet present are appended in sorted order.
func mergeDotEnv(raw []byte, upserts map[string]string) []byte {
	if len(upserts) == 0 {
		return raw
	}
	text := string(raw)
	lines := strings.Split(text, "\n")
	trailingNewline := len(lines) > 0 && lines[len(lines)-1] == ""
	if trailingNewline {
		lines = lines[:len(lines)-1]
	}
	crlf := strings.Contains(text, "\r\n")
	seen := map[string]bool{}
	for i, line := range lines {
		suffix := ""
		body := line
		if strings.HasSuffix(body, "\r") {
			suffix = "\r"
			body = strings.TrimSuffix(body, "\r")
		}
		probe := strings.TrimSpace(body)
		if probe == "" || strings.HasPrefix(probe, "#") {
			continue
		}
		exportPrefix := false
		if strings.HasPrefix(probe, "export ") {
			exportPrefix = true
			probe = strings.TrimSpace(strings.TrimPrefix(probe, "export "))
		}
		key, _, ok := strings.Cut(probe, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value, want := upserts[key]
		if !want {
			continue
		}
		rewritten := key + "=" + formatDotEnvValue(value)
		if exportPrefix {
			rewritten = "export " + rewritten
		}
		lines[i] = rewritten + suffix
		seen[key] = true
	}
	missing := make([]string, 0, len(upserts))
	for key := range upserts {
		if !seen[key] {
			missing = append(missing, key)
		}
	}
	sort.Strings(missing)
	for _, key := range missing {
		line := key + "=" + formatDotEnvValue(upserts[key])
		if crlf {
			line += "\r"
		}
		lines = append(lines, line)
	}
	out := strings.Join(lines, "\n")
	if len(missing) > 0 || trailingNewline {
		out += "\n"
	}
	return []byte(out)
}

func formatDotEnvValue(value string) string {
	if value == "" {
		return ""
	}
	if strings.ContainsAny(value, " \t#\"'\r\n") {
		replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", `\r`, "\n", `\n`)
		return `"` + replacer.Replace(value) + `"`
	}
	return value
}

// ---- Management entry point ------------------------------------------------

// desktopSwitchStatusView reports non-secret switch bookkeeping for GET /status.
func (s *Service) desktopSwitchStatusView() map[string]any {
	view := map[string]any{"journal_dir": s.switchJournalDir()}
	s.switchMu.Lock()
	recoverErr := s.switchRecoverErr
	s.switchMu.Unlock()
	if recoverErr != "" {
		view["recovery_error"] = recoverErr
	}
	if raw, err := os.ReadFile(s.desktopSwitchStatePath()); err == nil {
		var st desktopSwitchState
		if json.Unmarshal(raw, &st) == nil {
			view["last_switched_at"] = st.LastSwitchedAt
			view["last_switched_auth_id"] = st.AuthID
			view["last_switched_site"] = st.Site
		}
	}
	return view
}

func (s *Service) handleDesktopSwitch(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), body []byte) (ManagementResult, error) {
	_ = ctx
	_ = callbackID
	var req desktopSwitchRequest
	if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 {
		if err := json.Unmarshal(trimmed, &req); err != nil {
			return ManagementResult{}, failure("invalid_request", "switch-desktop request is not valid JSON", 400)
		}
	}
	req.AuthID = strings.TrimSpace(req.AuthID)
	if req.AuthID == "" {
		return ManagementResult{}, failure("invalid_request", "auth_id is required to select the desktop account", 400)
	}
	targets, err := s.resolveTargets(call, []string{req.AuthID})
	if err != nil {
		return ManagementResult{}, err
	}
	if len(targets) != 1 {
		return ManagementResult{}, failure("auth_not_found", "the selected account was not found", 404)
	}
	cred := targets[0]
	if err := cred.Validate(); err != nil {
		return ManagementResult{}, err
	}
	site, ok := cred.SiteConfig()
	if !ok {
		return ManagementResult{}, failure("invalid_credentials", "site must be aiwork-cn or aiwork-overseas", 400)
	}
	home := strings.TrimSpace(req.HomeDir)
	if home == "" {
		home, err = os.UserHomeDir()
		if err != nil {
			return ManagementResult{}, failure("home_unavailable", "cannot resolve the user home directory", 500)
		}
	}
	appData := resolveAppDataDir(req.AppDataDir, home)
	resp, err := s.switchDesktop(req, cred, site, home, appData)
	if err != nil {
		return ManagementResult{}, err
	}
	// A successful switch writes this credential's pair onto the desktop, so
	// from now on the desktop holds (and rotates) the SAME session: flip the
	// provenance to shared so refreshes absorb + write back. Best-effort; a
	// failed save only loses the optimization, not the switch itself.
	if resp.Switched && !resp.DryRun && !cred.SharesLoginWithDesktop() {
		cred.DesktopShared = boolPtr(true)
		if saveErr := saveCredentialToHost(call, cred, cred); saveErr != nil {
			resp.Warnings = append(resp.Warnings, "cannot mark the credential as desktop-shared: "+saveErr.Error())
		}
	}
	return jsonManagementResult(http.StatusOK, resp)
}

func resolveAppDataDir(override, home string) string {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return trimmed
	}
	if env := strings.TrimSpace(os.Getenv("APPDATA")); env != "" {
		return env
	}
	return filepath.Join(home, "AppData", "Roaming")
}

func (s *Service) switchDesktop(req desktopSwitchRequest, cred Credential, site Site, home, appData string) (desktopSwitchResponse, error) {
	s.switchMu.Lock()
	defer s.switchMu.Unlock()
	if _, err := s.recoverPendingSwitchesLocked(); err != nil {
		return desktopSwitchResponse{}, err
	}
	now := timeNow().UTC()
	stateDir := filepath.Join(home, site.StateDirName)
	if info, err := os.Stat(stateDir); err != nil || !info.IsDir() {
		return desktopSwitchResponse{}, failure("state_dir_missing", fmt.Sprintf("%s was not found; log in to %s before switching", site.StateDirName, site.Name), 404)
	}
	bundle := cred.DesktopBundle
	bundleSource := "captured"
	var synthWarnings []string
	if bundle == nil || !bundleHasContent(bundle) {
		// Accounts created through device-code login never carry a
		// desktop_bundle (nothing was ever captured from a desktop login).
		// Synthesize the login state from the credential instead of refusing.
		synth, warns, synthErr := synthesizeDesktopBundle(stateDir, site, cred, now)
		if synthErr != nil {
			return desktopSwitchResponse{}, synthErr
		}
		bundle = synth
		bundleSource = "synthetic"
		synthWarnings = warns
	} else if err := validateDesktopBundle(cred, site, bundle); err != nil {
		// A captured bundle that fails validation (mismatched site/uid,
		// missing auth_json) must fail hard so the user recaptures it.
		return desktopSwitchResponse{}, err
	}
	// Validate everything before stopping the desktop app.
	plan, err := buildDesktopSwitchPlan(stateDir, site, cred, bundle, now)
	if err != nil {
		return desktopSwitchResponse{}, err
	}
	if req.DryRun {
		return desktopSwitchResponse{
			Switched:         false,
			DryRun:           true,
			AuthID:           cred.ID(),
			Site:             site.ID,
			StateDir:         stateDir,
			BundleSource:     bundleSource,
			Files:            plan.fileResults(),
			EnvKeys:          plan.EnvKeys,
			DesktopStarted:   false,
			DesktopExe:       site.DesktopExe,
			ReloadGeneration: plan.ReloadGeneration,
			Warnings:         append(append([]string(nil), synthWarnings...), plan.Warnings...),
		}, nil
	}

	ops := s.switchProcessOps()
	stopped, stopErr := ops.Stop(site, appData)
	if stopErr != nil {
		return desktopSwitchResponse{}, failure("desktop_stop_failed", "cannot stop the AiWork desktop processes: "+stopErr.Error(), 502)
	}
	// Re-read after the desktop stopped: it may flush state while exiting.
	if bundleSource == "synthetic" {
		// Rebuild against the auth.json the desktop flushed on exit so the
		// entry template stays current.
		synth, warns, synthErr := synthesizeDesktopBundle(stateDir, site, cred, now)
		if synthErr != nil {
			_, _ = ops.Start(site, appData)
			return desktopSwitchResponse{}, synthErr
		}
		bundle = synth
		synthWarnings = warns
	}
	plan, err = buildDesktopSwitchPlan(stateDir, site, cred, bundle, now)
	if err != nil {
		_, _ = ops.Start(site, appData)
		return desktopSwitchResponse{}, err
	}
	warnings := append(append([]string(nil), synthWarnings...), plan.Warnings...)

	journal := &switchJournal{
		Path:      s.switchJournalPath(site, stateDir),
		Schema:    SwitchJournalSchema,
		Status:    switchJournalPending,
		Scope:     site.ID + "|" + filepath.Clean(stateDir),
		AuthID:    cred.ID(),
		Site:      site.ID,
		StateDir:  stateDir,
		StartedAt: now.Format(time.RFC3339),
		Files:     plan.Snapshot,
	}
	writeJournal := func() error {
		raw, marshalErr := json.MarshalIndent(journal, "", "  ")
		if marshalErr != nil {
			return marshalErr
		}
		return atomicWriteFile(journal.Path, raw, 0o600)
	}
	if err := writeJournal(); err != nil {
		_, _ = ops.Start(site, appData)
		return desktopSwitchResponse{}, failure("journal_write_failed", "cannot write the desktop switch journal: "+err.Error(), 500)
	}

	write := s.switchStateWriter()
	failApply := func(step string, cause error) (desktopSwitchResponse, error) {
		if rbErr := rollbackSwitchJournal(journal); rbErr != nil {
			return desktopSwitchResponse{}, failure("rollback_failed", fmt.Sprintf("desktop switch failed while writing %s (%v) and rollback also failed (%v); the journal was kept for startup recovery", step, cause, rbErr), 500)
		}
		return desktopSwitchResponse{}, failure("desktop_switch_failed", fmt.Sprintf("desktop switch failed while writing %s (%v); original files were restored", step, cause), 500)
	}
	for _, file := range plan.Files {
		if err := write(filepath.Join(stateDir, file.Name), file.After, 0o600); err != nil {
			return failApply(file.Name, err)
		}
	}
	journal.Status = switchJournalCommitted
	journal.CommittedAt = now.Format(time.RFC3339)
	if err := writeJournal(); err != nil {
		return failApply("journal commit", err)
	}

	restart := req.Restart == nil || *req.Restart
	desktopStarted := false
	desktopExe := ""
	if restart {
		startedExe, startErr := ops.Start(site, appData)
		switch {
		case startErr == nil:
			desktopStarted = true
			desktopExe = startedExe
			if desktopExe == "" {
				desktopExe = site.DesktopExe
			}
		case errors.Is(startErr, errDesktopExeMissing):
			warnings = append(warnings, "desktop executable not found: "+site.DesktopExe)
		default:
			warnings = append(warnings, "desktop restart failed: "+startErr.Error())
		}
	}
	if rmErr := os.Remove(journal.Path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		warnings = append(warnings, "switch journal cleanup failed: "+rmErr.Error())
	}
	lastSwitchedAt := now.Format(time.RFC3339)
	state := desktopSwitchState{
		Schema:           DesktopSwitchStateSchema,
		LastSwitchedAt:   lastSwitchedAt,
		AuthID:           cred.ID(),
		Site:             site.ID,
		UID:              cred.UID,
		StateDir:         stateDir,
		ReloadGeneration: plan.ReloadGeneration,
	}
	if raw, marshalErr := json.MarshalIndent(state, "", "  "); marshalErr == nil {
		if wErr := atomicWriteFile(s.desktopSwitchStatePath(), raw, 0o600); wErr != nil {
			warnings = append(warnings, "cannot persist desktop switch state: "+wErr.Error())
		}
	}
	return desktopSwitchResponse{
		Switched:         true,
		DryRun:           false,
		AuthID:           cred.ID(),
		Site:             site.ID,
		StateDir:         stateDir,
		BundleSource:     bundleSource,
		Files:            plan.fileResults(),
		EnvKeys:          plan.EnvKeys,
		StoppedProcesses: stopped,
		DesktopStarted:   desktopStarted,
		DesktopExe:       desktopExe,
		ReloadGeneration: plan.ReloadGeneration,
		LastSwitchedAt:   lastSwitchedAt,
		Warnings:         warnings,
	}, nil
}
