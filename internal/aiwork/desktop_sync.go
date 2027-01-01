package aiwork

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DesktopHomeEnv overrides the user home directory used to locate the local
// AiWork desktop state (portable installs and tests). It only affects the
// token write-back, never switch-desktop, whose home is always explicit.
const DesktopHomeEnv = "CPA_AIWORK_DESKTOP_HOME"

// Write-back bookkeeping. The desktop client owns the login (its .env holds
// the OAuth pair that its daemons resolve through ${VAR} references). When the
// plugin rotates the refresh_token it writes the new pair back into that same
// state directory and bumps .config-reload-generation.json, which is the
// desktop's own hot-reload signal (gateway watches env mtime + generation;
// daemons read the generation file). That keeps the desktop logged in instead
// of stranding it on an invalidated refresh_token.
const (
	desktopSyncSchema = "cpa-aiwork-desktop-sync/v1"

	desktopSyncSynced          = "synced"
	desktopSyncUpToDate        = "up_to_date"
	desktopSyncStateDirMissing = "state_dir_missing"
	desktopSyncConfigInvalid   = "state_config_invalid"
	desktopSyncSiteMismatch    = "site_mismatch"
	desktopSyncAccountInactive = "account_not_active"
	desktopSyncSwitchPending   = "switch_pending"
	desktopSyncCredentialEmpty = "credential_incomplete"
	desktopSyncWriteFailed     = "write_failed"
	desktopSyncEnvUnencodable  = "env_verification_failed"
)

// desktopSyncState is the non-secret record of the last write-back attempt.
type desktopSyncState struct {
	Schema           string   `json:"schema"`
	At               string   `json:"at"`
	AuthID           string   `json:"auth_id,omitempty"`
	Site             string   `json:"site,omitempty"`
	StateDir         string   `json:"state_dir,omitempty"`
	Reason           string   `json:"reason"`
	Synced           bool     `json:"synced"`
	EnvKeys          []string `json:"env_keys,omitempty"`
	ConfigUpdated    bool     `json:"config_updated,omitempty"`
	ReloadGeneration int64    `json:"reload_generation,omitempty"`
	Error            string   `json:"error,omitempty"`
}

// desktopSyncResult is the outcome of one write-back attempt.
type desktopSyncResult struct {
	Synced           bool
	Reason           string
	StateDir         string
	EnvKeys          []string
	ConfigUpdated    bool
	ReloadGeneration int64
	Error            string
}

func (s *Service) desktopHomeDir() (string, error) {
	if trimmed := strings.TrimSpace(s.desktopHomeOverride); trimmed != "" {
		return trimmed, nil
	}
	if env := strings.TrimSpace(os.Getenv(DesktopHomeEnv)); env != "" {
		return env, nil
	}
	return os.UserHomeDir()
}

func (s *Service) desktopSyncWriter() func(path string, data []byte, perm os.FileMode) error {
	if s.desktopSyncWrite != nil {
		return s.desktopSyncWrite
	}
	return atomicWriteFile
}

// desktopOwnsCredential reports whether the local desktop client is currently
// logged in as this credential's account on the same site. The desktop owns
// the OAuth rotation for that active login, so the plugin must not rotate or
// check in the same account while the desktop holds it.
func (s *Service) desktopOwnsCredential(cred Credential, site Site) bool {
	if !cred.SharesLoginWithDesktop() {
		return false
	}
	_, reason, _ := s.readDesktopAuthSnapshot(cred, site)
	return reason == ""
}

// desktopHasNewerToken reports whether the desktop refreshed its access token
// strictly later than our imported token was issued. AiWork stamps the desktop
// token expiry as a unix-seconds JSON number in config.json, so a strictly
// later expiry means a later rotation under the same cadence.
func (s *Service) desktopHasNewerToken(cred Credential, site Site) bool {
	if !cred.SharesLoginWithDesktop() {
		return false
	}
	snap, reason, _ := s.readDesktopAuthSnapshot(cred, site)
	if reason != "" {
		return false
	}
	var expires int64
	switch value := snap.ext["expires_at"].(type) {
	case json.Number:
		expires, _ = value.Int64()
	case float64:
		expires = int64(value)
	}
	if expires <= 0 {
		return false
	}
	ours := cred.ExpiresAt()
	if ours.IsZero() {
		return false
	}
	return time.Unix(expires, 0).After(ours)
}

// credentialFresh reports whether the credential's access token is still
// valid beyond the refresh lead window.
func credentialFresh(c Credential, now time.Time) bool {
	exp := c.ExpiresAt()
	return !exp.IsZero() && now.Add(refreshLead).Before(exp)
}

// syncDesktopTokens writes a freshly rotated token pair back into the local
// AiWork desktop state directory that currently holds the SAME account.
//
// It is strictly best-effort and never fails the OAuth rotation: every
// mismatch (different site, different active account, missing directory, a
// desktop switch in flight) is reported as a reason and leaves the desktop
// files untouched. The caller keeps the rotated credential regardless.
func (s *Service) syncDesktopTokens(cred Credential, site Site) desktopSyncResult {
	now := timeNow().UTC()

	s.switchMu.Lock()
	defer s.switchMu.Unlock()

	res := desktopSyncResult{}
	finish := func() desktopSyncResult {
		s.lastDesktopSync = desktopSyncState{
			Schema:           desktopSyncSchema,
			At:               now.Format(time.RFC3339),
			AuthID:           cred.ID(),
			Site:             site.ID,
			StateDir:         res.StateDir,
			Reason:           res.Reason,
			Synced:           res.Synced,
			EnvKeys:          res.EnvKeys,
			ConfigUpdated:    res.ConfigUpdated,
			ReloadGeneration: res.ReloadGeneration,
			Error:            res.Error,
		}
		return res
	}

	snap, reason, errDetail := s.readDesktopAuthSnapshot(cred, site)
	res.StateDir = snap.stateDir
	if reason != "" {
		res.Reason = reason
		res.Error = errDetail
		return finish()
	}
	stateDir := snap.stateDir
	cfg := snap.cfg
	ext := snap.ext

	// The generation file is write-back bookkeeping only; absorption does not
	// need it.
	genRead, err := readStateFile(stateDir, ".config-reload-generation.json")
	if err != nil {
		res.Reason = desktopSyncWriteFailed
		res.Error = err.Error()
		return finish()
	}

	access := strings.TrimSpace(cred.Auth.AccessToken)
	refresh := strings.TrimSpace(cred.Auth.RefreshToken)
	expires := cred.ExpiresAt()
	if access == "" || refresh == "" || expires.IsZero() {
		res.Reason = desktopSyncCredentialEmpty
		return finish()
	}
	expiresValue := strconv.FormatInt(expires.Unix(), 10)
	upserts := map[string]string{}
	configChanged := false

	// apply mirrors the desktop config style: a ${VAR} reference keeps pointing
	// at the environment (value goes to .env, plus the legacy alias when that
	// alias already exists in .env); an inline literal is rewritten in place.
	apply := func(fieldKey, canonical, legacy, value string) {
		existing, present := ext[fieldKey]
		if present {
			switch typed := existing.(type) {
			case string:
				trimmed := strings.TrimSpace(typed)
				if trimmed == "" {
					ext[fieldKey] = "${" + canonical + "}"
					upserts[canonical] = value
					configChanged = true
					return
				}
				if name, isRef := envRefName(trimmed); isRef {
					upserts[name] = value
					if legacy != "" && legacy != name {
						if _, ok := snap.env[legacy]; ok {
							upserts[legacy] = value
						}
					}
					return
				}
				if typed != value {
					ext[fieldKey] = value
					configChanged = true
				}
				return
			case json.Number:
				if string(typed) != value {
					ext[fieldKey] = json.Number(value)
					configChanged = true
				}
				return
			default:
				ext[fieldKey] = value
				configChanged = true
				return
			}
		}
		ext[fieldKey] = "${" + canonical + "}"
		upserts[canonical] = value
		configChanged = true
	}
	apply("access_token", envAccessToken, envAccessTokenLegacy, access)
	apply("refresh_token", envRefreshToken, envRefreshTokenLegacy, refresh)
	apply("expires_at", envExpiresAt, envExpiresAtLegacy, expiresValue)

	if !configChanged && len(upserts) == 0 {
		res.Reason = desktopSyncUpToDate
		return finish()
	}

	envAfter := snap.envFile.raw
	if len(upserts) > 0 {
		envAfter = mergeDotEnv(snap.envFile.raw, upserts)
		resolved := parseDotEnv(envAfter)
		for key, want := range upserts {
			if resolved[key] != want {
				res.Reason = desktopSyncEnvUnencodable
				res.Error = "cannot encode " + key + " into the desktop .env"
				return finish()
			}
		}
	}
	var configAfter []byte
	if configChanged {
		encoded, merr := json.MarshalIndent(cfg, "", "  ")
		if merr != nil {
			res.Reason = desktopSyncWriteFailed
			res.Error = "cannot encode desktop config.json: " + merr.Error()
			return finish()
		}
		configAfter = append(encoded, '\n')
	}

	envDiff := len(upserts) > 0 && !bytes.Equal(envAfter, snap.envFile.raw)
	configDiff := configChanged && !bytes.Equal(configAfter, snap.configFile.raw)
	if !envDiff && !configDiff {
		res.Reason = desktopSyncUpToDate
		return finish()
	}

	genAfter, genValue := nextReloadGeneration(genRead.raw, now)
	write := s.desktopSyncWriter()

	if configDiff {
		if werr := write(filepath.Join(stateDir, "config.json"), configAfter, 0o600); werr != nil {
			res.Reason = desktopSyncWriteFailed
			res.Error = "cannot write desktop config.json: " + werr.Error()
			return finish()
		}
		res.ConfigUpdated = true
	}
	if envDiff {
		perm := snap.envFile.mode
		if perm == 0 {
			perm = 0o600
		}
		if werr := write(filepath.Join(stateDir, ".env"), envAfter, perm.Perm()); werr != nil {
			res.Reason = desktopSyncWriteFailed
			res.Error = "cannot write desktop .env: " + werr.Error()
			return finish()
		}
		keys := make([]string, 0, len(upserts))
		for key := range upserts {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		res.EnvKeys = keys
	}
	// The generation bump is the desktop's hot-reload signal; always publish it
	// after the token files are on disk.
	if werr := write(filepath.Join(stateDir, ".config-reload-generation.json"), genAfter, 0o600); werr != nil {
		res.Reason = desktopSyncWriteFailed
		res.Error = "tokens were written but the desktop reload generation failed: " + werr.Error()
		return finish()
	}

	res.Synced = true
	res.Reason = desktopSyncSynced
	res.ReloadGeneration = genValue
	return finish()
}

// desktopAuthSnapshot is the validated, read-only view of the local desktop
// state for the SAME site+account as a credential. Both the token write-back
// (syncDesktopTokens) and the pre-refresh absorption (token_sources.go) build
// on it. Callers must hold s.switchMu.
type desktopAuthSnapshot struct {
	stateDir   string
	configFile stateFileRead
	cfg        map[string]any
	ext        map[string]any
	envFile    stateFileRead
	env        map[string]string
}

// readDesktopAuthSnapshot locates the desktop state directory for site and
// verifies it currently holds the SAME account as cred. reason is "" on
// success; failures reuse the desktopSync* reason vocabulary. It never writes.
func (s *Service) readDesktopAuthSnapshot(cred Credential, site Site) (desktopAuthSnapshot, string, string) {
	home, err := s.desktopHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return desktopAuthSnapshot{}, desktopSyncStateDirMissing, ""
	}
	stateDir := filepath.Join(home, site.StateDirName)
	if info, statErr := os.Stat(stateDir); statErr != nil || !info.IsDir() {
		return desktopAuthSnapshot{}, desktopSyncStateDirMissing, ""
	}

	// Never race with a half-finished switch transaction on the same directory.
	if _, statErr := os.Stat(s.switchJournalPath(site, stateDir)); statErr == nil {
		return desktopAuthSnapshot{}, desktopSyncSwitchPending, ""
	}

	configRead, err := readStateFile(stateDir, "config.json")
	if err != nil {
		return desktopAuthSnapshot{}, desktopSyncConfigInvalid, err.Error()
	}
	if !configRead.existed {
		return desktopAuthSnapshot{}, desktopSyncConfigInvalid, ""
	}
	envFile, err := readStateFile(stateDir, ".env")
	if err != nil {
		return desktopAuthSnapshot{}, desktopSyncWriteFailed, err.Error()
	}

	var cfg map[string]any
	dec := json.NewDecoder(bytes.NewReader(configRead.raw))
	dec.UseNumber()
	if err := dec.Decode(&cfg); err != nil || cfg == nil {
		return desktopAuthSnapshot{}, desktopSyncConfigInvalid, ""
	}
	aiworkMap, _ := cfg["aiwork"].(map[string]any)
	ext, _ := aiworkMap["external_auth"].(map[string]any)
	if ext == nil {
		return desktopAuthSnapshot{}, desktopSyncConfigInvalid, ""
	}
	if base := stringField(ext, "base_url"); base != "" {
		if existingSite, ok := siteForAuthBaseURL(base); !ok || existingSite.ID != site.ID {
			return desktopAuthSnapshot{}, desktopSyncSiteMismatch, ""
		}
	}

	// Only touch the directory while the desktop is logged in as THIS account.
	uid := ""
	if diag, ok := cfg["diagnostics"].(map[string]any); ok {
		if identity, ok := diag["identity"].(map[string]any); ok {
			uid = stringField(identity, "user_id")
			if uid == "" {
				if lp, ok := identity["login_provenance"].(map[string]any); ok {
					uid = stringField(lp, "user_id")
				}
			}
		}
	}
	if uid == "" || uid != cred.UID {
		return desktopAuthSnapshot{}, desktopSyncAccountInactive, ""
	}

	return desktopAuthSnapshot{
		stateDir:   stateDir,
		configFile: configRead,
		cfg:        cfg,
		ext:        ext,
		envFile:    envFile,
		env:        parseDotEnv(envFile.raw),
	}, "", ""
}

// desktopSyncStatusView reports non-secret write-back bookkeeping for GET /status.
func (s *Service) desktopSyncStatusView() map[string]any {
	s.switchMu.Lock()
	st := s.lastDesktopSync
	s.switchMu.Unlock()
	if st.Schema == "" {
		return map[string]any{"reason": "not_run", "synced": false}
	}
	view := map[string]any{
		"reason": st.Reason,
		"synced": st.Synced,
		"at":     st.At,
	}
	if st.AuthID != "" {
		view["auth_id"] = st.AuthID
	}
	if st.Site != "" {
		view["site"] = st.Site
	}
	if st.StateDir != "" {
		view["state_dir"] = st.StateDir
	}
	if len(st.EnvKeys) > 0 {
		view["env_keys"] = st.EnvKeys
	}
	if st.ConfigUpdated {
		view["config_updated"] = true
	}
	if st.ReloadGeneration != 0 {
		view["reload_generation"] = st.ReloadGeneration
	}
	if st.Error != "" {
		view["error"] = st.Error
	}
	return view
}
