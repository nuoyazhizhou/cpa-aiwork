package aiwork

import (
	"context"
	"strings"
)

// profileMissing reports whether a stored credential carries no human-readable
// account hint at all (no nickname, no email and no phone). Such accounts show
// up only as an opaque id in the panel, so the refresh pipeline backfills them
// from /api/v1/user/me once.
func profileMissing(cred Credential) bool {
	return strings.TrimSpace(cred.DisplayName) == "" &&
		strings.TrimSpace(cred.Email) == "" &&
		strings.TrimSpace(cred.Phone) == ""
}

// applyProfile copies identity hints onto cred. Existing values are only
// replaced when the upstream returned a non-empty value. It reports whether
// the credential changed.
func applyProfile(cred *Credential, identity *loginIdentity) bool {
	if identity == nil {
		return false
	}
	changed := false
	if v := strings.TrimSpace(identity.DisplayName); v != "" && cred.DisplayName != v {
		cred.DisplayName = v
		changed = true
	}
	if v := strings.TrimSpace(identity.Email); v != "" && cred.Email != v {
		cred.Email = v
		changed = true
	}
	if v := strings.TrimSpace(identity.Phone); v != "" && cred.Phone != v {
		cred.Phone = v
		changed = true
	}
	return changed
}

// enrichCredentialProfile reads /api/v1/user/me for an existing credential and
// fills display_name / email / phone. When the stored access token has expired
// it rotates the tokens once (same path as /renew, including the desktop
// write-back) and retries. The caller decides whether to persist the returned
// credential: changed is true when either the profile or the token pair moved.
func (s *Service) enrichCredentialProfile(ctx context.Context, cred Credential, callbackID string, call func(string, []byte) ([]byte, error)) (Credential, bool, error) {
	site, ok := cred.SiteConfig()
	if !ok {
		return cred, false, failure("invalid_credentials", "unknown AiWork site", 400)
	}
	original := cred
	identity, err := fetchUserMe(ctx, site, cred.Auth.AccessToken, callbackID, call)
	if err != nil && asError(err).Code == "reauth_required" {
		refreshed, rerr := s.refreshCredential(ctx, cred, callbackID, call, false)
		if rerr != nil {
			return original, false, rerr
		}
		cred = refreshed
		identity, err = fetchUserMe(ctx, site, cred.Auth.AccessToken, callbackID, call)
	}
	if err != nil {
		return original, false, err
	}
	profileChanged := applyProfile(&cred, identity)
	tokenChanged := cred.Auth.AccessToken != original.Auth.AccessToken ||
		cred.Auth.RefreshToken != original.Auth.RefreshToken ||
		cred.Auth.ExpiresAt != original.Auth.ExpiresAt ||
		cred.Auth.RouterAPIKey != original.Auth.RouterAPIKey
	if !profileChanged && !tokenChanged {
		return original, false, nil
	}
	cred.SyncMeta()
	return cred, true, nil
}
