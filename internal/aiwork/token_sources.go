package aiwork

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// Every AiWork login is shared by several local holders that each rotate the
// OAuth pair independently: the desktop client, this plugin and (planned)
// Cockpit Tools. The provider invalidates the previous refresh_token on every
// rotation, so whichever holder rotates last owns the only live pair. This
// file models those holders as pluggable read-only sources: before the plugin
// refreshes a credential it absorbs a strictly newer external pair (see
// refreshCredential phase A), and after a failed rotation it re-reads the
// sources once to recover from a rotation race (phase B). Write-back to the
// other holders stays in desktop_sync.go (syncDesktopTokens).

// tokenCandidate is one externally held copy of the OAuth pair for the SAME
// account as a credential. Sources are strictly read-only views; the plugin
// never trusts a source it could not validate (site + account match).
type tokenCandidate struct {
	Source       string
	RefreshToken string
	AccessToken  string
	ExpiresAt    time.Time
}

// accessUsable reports whether the candidate's access token is known to still
// be valid at the given instant. An unknown expiry never counts as usable.
func (c tokenCandidate) accessUsable(now time.Time) bool {
	return !c.ExpiresAt.IsZero() && c.ExpiresAt.After(now)
}

// tokenSource is one external holder of an account's OAuth pair. The desktop
// client is implemented; Cockpit Tools plugs in here once it gains AiWork
// login support (as of v0.3.10 it cannot hold or rotate AiWork tokens at all).
type tokenSource interface {
	Name() string
	Fetch(cred Credential, site Site) (tokenCandidate, bool)
}

const tokenSourceDesktop = "desktop_env"

// desktopTokenSource reads the desktop's ACTIVE login OAuth pair from the
// local AiWork state directory (config.json ${VAR} references resolved
// against .env, or inline literals).
type desktopTokenSource struct{ svc *Service }

func (desktopTokenSource) Name() string { return tokenSourceDesktop }

func (src desktopTokenSource) Fetch(cred Credential, site Site) (tokenCandidate, bool) {
	return src.svc.readDesktopTokenCandidate(cred, site)
}

// tokenSources lists the registered external holders in preference order.
// Register a Cockpit Tools source here when it starts managing AiWork logins.
func (s *Service) tokenSources() []tokenSource {
	return []tokenSource{desktopTokenSource{s}}
}

// absorbExternalTokens asks every registered source for a possibly newer copy
// of the OAuth pair and returns the first candidate whose refresh token
// differs from the stored one AND was issued later. Later expires_at is the
// recency proxy: both sides stamp the same ~2h lifetime, so a later expiry
// means a later rotation. Recency matters for safety — a source holding an
// OLDER pair means our side rotated last and its write-back failed; adopting
// that stale pair would kill a healthy credential. Failures are silently
// skipped: absorption is an optimization and a safety net, never a requirement.
func (s *Service) absorbExternalTokens(cred Credential, site Site) (tokenCandidate, bool) {
	own := cred.ExpiresAt()
	for _, src := range s.tokenSources() {
		cand, ok := src.Fetch(cred, site)
		if !ok {
			continue
		}
		if strings.TrimSpace(cand.RefreshToken) == "" || cand.RefreshToken == cred.Auth.RefreshToken {
			continue
		}
		if cand.ExpiresAt.IsZero() || own.IsZero() || !cand.ExpiresAt.After(own) {
			continue
		}
		return cand, true
	}
	return tokenCandidate{}, false
}

// readDesktopTokenCandidate extracts the OAuth pair of the desktop's ACTIVE
// login when it belongs to the same site+account as cred. It holds switchMu
// for the read so it can never observe a half-applied desktop switch.
func (s *Service) readDesktopTokenCandidate(cred Credential, site Site) (tokenCandidate, bool) {
	s.switchMu.Lock()
	defer s.switchMu.Unlock()

	snap, reason, _ := s.readDesktopAuthSnapshot(cred, site)
	if reason != "" {
		return tokenCandidate{}, false
	}

	// resolve mirrors the write-back's binding model: a ${VAR} reference is
	// resolved against .env, an inline literal is used directly, and the fixed
	// canonical/legacy env keys are the fallback for drifted configs.
	resolve := func(fieldKey, canonical, legacy string) string {
		if v, ok := snap.ext[fieldKey].(string); ok {
			trimmed := strings.TrimSpace(v)
			if trimmed != "" {
				if name, isRef := envRefName(trimmed); isRef {
					if val := strings.TrimSpace(snap.env[name]); val != "" {
						return val
					}
				} else {
					return trimmed
				}
			}
		}
		for _, key := range []string{canonical, legacy} {
			if val := strings.TrimSpace(snap.env[key]); val != "" {
				return val
			}
		}
		return ""
	}

	refresh := resolve("refresh_token", envRefreshToken, envRefreshTokenLegacy)
	access := resolve("access_token", envAccessToken, envAccessTokenLegacy)
	expiresRaw := resolve("expires_at", envExpiresAt, envExpiresAtLegacy)
	if refresh == "" || access == "" {
		return tokenCandidate{}, false
	}
	if strings.TrimSpace(expiresRaw) == "" {
		// The desktop stamps the pair's expiry in config.json as a JSON
		// NUMBER (external_auth.expires_at, unix seconds) and writes no
		// EXPIRES_AT key into .env at all (measured 2026-12-31). Without
		// this fallback every real candidate looked expiry-less and the
		// recency guard silently rejected absorption forever.
		if n, ok := snap.ext["expires_at"].(json.Number); ok {
			expiresRaw = n.String()
		} else if f, ok := snap.ext["expires_at"].(float64); ok {
			expiresRaw = strconv.FormatInt(int64(f), 10)
		}
	}
	return tokenCandidate{
		Source:       tokenSourceDesktop,
		RefreshToken: refresh,
		AccessToken:  access,
		ExpiresAt:    parseExpiresAt(expiresRaw),
	}, true
}
