package aiwork

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestIdentityIsolatesSites(t *testing.T) {
	cn := testCredential()
	ov := testCredential()
	ov.Site = SiteOverseas
	ov.BaseURL = "https://aiwork.dtagi.ai"
	ov.RouterBaseURL = "https://aiwork-api.dtagi.ai/v1"
	if cn.ID() == ov.ID() {
		t.Fatal("the same uid on CN and Overseas must produce different ids")
	}
	if !strings.HasPrefix(cn.ID(), "aiwork-") || len(cn.ID()) != len("aiwork-")+16 {
		t.Fatalf("unexpected id format: %q", cn.ID())
	}
	if cn.ID() != testCredential().ID() {
		t.Fatal("id must be deterministic")
	}
}

func TestValidateRejectsBadEndpointsAndSites(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(c *Credential)
	}{
		{"unknown site", func(c *Credential) { c.Site = "aiwork-mars" }},
		{"foreign base_url", func(c *Credential) { c.BaseURL = "https://evil.example" }},
		{"site/base mismatch", func(c *Credential) { c.BaseURL = "https://aiwork.dtagi.ai" }},
		{"foreign router_url", func(c *Credential) { c.RouterBaseURL = "https://evil.example/v1" }},
		{"router mismatch", func(c *Credential) { c.RouterBaseURL = "https://aiwork-api.dtagi.ai/v1" }},
		{"missing uid", func(c *Credential) { c.UID = "" }},
		{"no tokens", func(c *Credential) { c.Auth.AccessToken = ""; c.Auth.RefreshToken = "" }},
	}
	for _, tc := range cases {
		cred := testCredential()
		tc.mutate(&cred)
		if err := cred.Validate(); err == nil {
			t.Errorf("%s: expected validation failure", tc.name)
		}
	}
}

func TestFileNameIsLocalAndSanitized(t *testing.T) {
	cred := testCredential()
	cred.DisplayName = `..\..\evil name/x`
	name, err := cred.FileName()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !filepath.IsLocal(name) || strings.ContainsAny(name, `/\:`) {
		t.Fatalf("file name must be a safe local name: %q", name)
	}
	if !strings.HasSuffix(name, ".json") {
		t.Fatalf("expected .json suffix: %q", name)
	}
}

func TestParseAuthRoundTrip(t *testing.T) {
	cred := testCredential()
	raw, err := marshalCredential(cred)
	if err != nil {
		t.Fatal(err)
	}
	reqRaw, _ := json.Marshal(map[string]any{
		"Provider": Provider,
		"RawJSON":  raw,
		"FileName": "aiwork-test.json",
	})
	reply, err := parseAuth(reqRaw)
	if err != nil {
		t.Fatal(err)
	}
	resp, ok := reply.(ParseResponse)
	if !ok || !resp.Handled {
		t.Fatalf("expected a handled ParseResponse, got %#v", reply)
	}
	if resp.Auth.Provider != Provider || resp.Auth.ID != cred.ID() {
		t.Fatalf("unexpected auth: %+v", resp.Auth)
	}
	if resp.Auth.NextRefreshAfter.IsZero() || resp.Auth.NextRefreshAfter.After(cred.ExpiresAt()) {
		t.Fatalf("NextRefreshAfter must lead the expiry: %v", resp.Auth.NextRefreshAfter)
	}
	if len(resp.Auth.StorageJSON) == 0 {
		t.Fatal("StorageJSON must be populated")
	}
}

func TestParseAuthIgnoresOtherProviders(t *testing.T) {
	raw := []byte(`{"provider":"workbuddy","type":"workbuddy","accessToken":"x"}`)
	reqRaw, _ := json.Marshal(map[string]any{"Provider": "workbuddy", "RawJSON": raw})
	reply, err := parseAuth(reqRaw)
	if err != nil {
		t.Fatal(err)
	}
	resp := reply.(ParseResponse)
	if resp.Handled {
		t.Fatal("foreign credentials must not be handled")
	}
}

func TestMaskingNeverLeaksSecrets(t *testing.T) {
	cred := testCredential()
	raw, _ := marshalCredential(cred)
	preview := previewOf(cred, "add")
	previewRaw, _ := json.Marshal(preview)
	text := string(previewRaw)
	for _, secret := range []string{cred.Auth.AccessToken, cred.Auth.RefreshToken, cred.Auth.RouterAPIKey} {
		if strings.Contains(text, secret) {
			t.Fatalf("preview leaked a secret: %s", text)
		}
	}
	if !strings.Contains(text, "****-old") {
		t.Fatalf("expected masked router key hint, got %s", text)
	}
	if MaskEmail("u***@example.com") != "u***@example.com" || MaskEmail("a@b.c") != "*@b.c" {
		t.Fatal("unexpected email masking")
	}
	_ = raw
}

func TestMergePreservesHostMetadata(t *testing.T) {
	base := testCredential()
	base.Note = "keep-me"
	base.Priority = 7
	base.Disabled = true
	base.ProxyURL = "http://127.0.0.1:9000"

	incoming := Credential{
		Schema:        SchemaV1,
		Site:          SiteCN,
		UID:           base.UID,
		BaseURL:       base.BaseURL,
		RouterBaseURL: base.RouterBaseURL,
		Auth: CredentialAuth{
			RefreshToken: "rt-new",
			RouterAPIKey: "", // empty must not clobber
		},
		DesktopBundle: &DesktopBundle{
			ActiveLogin:         map[string]any{"login_revision": "rev-2"},
			IdentityProofSecret: "proof-new",
		},
	}
	merged := mergeImportedCredential(base, incoming)
	if merged.Note != "keep-me" || merged.Priority != 7 || !merged.Disabled || merged.ProxyURL != "http://127.0.0.1:9000" {
		t.Fatalf("host metadata was clobbered: %+v", merged)
	}
	if merged.Auth.RefreshToken != "rt-new" {
		t.Fatal("non-empty refresh_token must be imported")
	}
	if merged.Auth.RouterAPIKey != "rk-old" {
		t.Fatal("empty router_api_key must not overwrite the existing key")
	}
	if merged.Auth.AccessToken != "at-old" {
		t.Fatal("empty access_token must not overwrite the existing token")
	}
	if merged.DesktopBundle == nil || merged.DesktopBundle.IdentityProofSecret != "proof-new" {
		t.Fatal("desktop bundle must be replaced only when provided")
	}
}
