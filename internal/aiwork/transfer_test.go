package aiwork

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestTransferPreviewClassifies(t *testing.T) {
	svc := New()
	defer svc.Close()
	host := newFakeHost()
	existing := testCredential()
	host.addAuth("idx-1", "existing.json", existing)

	overseas := testCredential()
	overseas.Site = SiteOverseas
	overseas.UID = "uid-ov-1"
	overseas.Email = "ov@example.com"
	overseas.BaseURL = "https://aiwork.dtagi.ai"
	overseas.RouterBaseURL = "https://aiwork-api.dtagi.ai/v1"

	bad := testCredential()
	bad.UID = "uid-bad"
	bad.BaseURL = "https://evil.example"

	payload, _ := json.Marshal(map[string]any{
		"accounts": []Credential{existing, existing, overseas, bad},
	})
	res, err := svc.previewTransfer(context.Background(), payload, host.call)
	if err != nil {
		t.Fatalf("preview failed: %v", err)
	}
	if res.Updated != 1 || res.Skipped != 1 || res.Invalid != 1 || res.Added != 1 {
		t.Fatalf("unexpected classification: %+v", res)
	}
	if len(res.Items) != 4 {
		t.Fatalf("expected 4 preview items, got %+v", res.Items)
	}
	wantActions := []string{"update", "duplicate", "add", "invalid"}
	for i, want := range wantActions {
		if res.Items[i].Action != want {
			t.Fatalf("item %d: want %s got %+v", i, want, res.Items[i])
		}
	}
	if res.Items[2].UID != "uid-ov-1" || res.Items[2].Site != SiteOverseas {
		t.Fatalf("new site account must be add: %+v", res.Items[2])
	}
	raw, _ := json.Marshal(res)
	for _, secret := range []string{existing.Auth.AccessToken, existing.Auth.RefreshToken, existing.Auth.RouterAPIKey, "rk-old"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("preview leaked a secret: %s", raw)
		}
	}
}

func TestTransferImportNonDestructive(t *testing.T) {
	svc := New()
	defer svc.Close()
	host := newFakeHost()
	existing := testCredential()
	existing.Note = "keep-note"
	existing.Priority = 9
	existing.ProxyURL = "http://127.0.0.1:7890"
	host.addAuth("idx-1", "existing.json", existing)

	incoming := Credential{
		Schema:        SchemaV1,
		Site:          SiteCN,
		UID:           existing.UID,
		BaseURL:       existing.BaseURL,
		RouterBaseURL: existing.RouterBaseURL,
		Auth: CredentialAuth{
			RefreshToken: "rt-imported",
			RouterAPIKey: "rk-imported",
		},
		Note: "imported-note",
	}
	payloadRaw, _ := json.Marshal(incoming)
	reqRaw, _ := json.Marshal(map[string]any{"payload": json.RawMessage(payloadRaw)})
	res, err := svc.transferImport(context.Background(), reqRaw, host.call)
	if err != nil {
		t.Fatalf("import failed: %v", err)
	}
	if res.Updated != 1 || res.Imported != 0 {
		t.Fatalf("unexpected import result: %+v", res)
	}
	// An update rewrites the file the host already tracks ("existing.json")
	// instead of creating a duplicate entry under a new derived name.
	fileName := "existing.json"
	saved, ok := host.auths["saved:"+fileName]
	if !ok {
		t.Fatalf("expected credential saved as %s, saved=%v", fileName, host.saved)
	}
	cred, handled, err := credentialFromJSON(saved.JSON)
	if err != nil || !handled {
		t.Fatalf("saved credential is invalid: %v", err)
	}
	if cred.Note != "keep-note" || cred.Priority != 9 || cred.ProxyURL != "http://127.0.0.1:7890" {
		t.Fatalf("host metadata must survive import: %+v", cred)
	}
	if cred.Auth.RefreshToken != "rt-imported" || cred.Auth.RouterAPIKey != "rk-imported" {
		t.Fatalf("imported tokens must be applied: %+v", cred.Auth)
	}
	if cred.Auth.AccessToken != "at-old" {
		t.Fatal("absent access_token must not erase the existing token")
	}
}

func TestTransferExportOmitsDesktopBundleByDefault(t *testing.T) {
	svc := New()
	defer svc.Close()
	host := newFakeHost()
	cred := testCredential()
	cred.DesktopBundle = &DesktopBundle{
		ActiveLogin:         map[string]any{"login_revision": "rev-1"},
		IdentityProofSecret: "proof-secret-9",
	}
	host.addAuth("idx-1", "a.json", cred)

	env, err := svc.transferExport(context.Background(), []byte(`{}`), host.call)
	if err != nil {
		t.Fatal(err)
	}
	if len(env.Accounts) != 1 {
		t.Fatalf("expected 1 exported account, got %d", len(env.Accounts))
	}
	if env.Accounts[0].DesktopBundle != nil {
		t.Fatal("desktop_bundle must be excluded by default")
	}
	raw, _ := json.Marshal(env)
	if strings.Contains(string(raw), "proof-secret-9") {
		t.Fatal("export leaked identity_proof_secret")
	}

	env2, err := svc.transferExport(context.Background(), []byte(`{"include_desktop_bundle":true}`), host.call)
	if err != nil {
		t.Fatal(err)
	}
	if env2.Accounts[0].DesktopBundle == nil || env2.Accounts[0].DesktopBundle.IdentityProofSecret != "proof-secret-9" {
		t.Fatal("explicit desktop bundle export must include the bundle")
	}
}

func TestTransferExportSelection(t *testing.T) {
	svc := New()
	defer svc.Close()
	host := newFakeHost()
	a := testCredential()
	a.UID = "uid-a"
	b := testCredential()
	b.UID = "uid-b"
	host.addAuth("idx-a", "a.json", a)
	host.addAuth("idx-b", "b.json", b)

	reqRaw, _ := json.Marshal(map[string]any{"auth_indexes": []string{"idx-a"}})
	env, err := svc.transferExport(context.Background(), reqRaw, host.call)
	if err != nil {
		t.Fatal(err)
	}
	if len(env.Accounts) != 1 || env.Accounts[0].UID != "uid-a" {
		t.Fatalf("export selection failed: %+v", env.Accounts)
	}
}

func TestTransferRoundTripImportable(t *testing.T) {
	svc := New()
	defer svc.Close()
	source := newFakeHost()
	cred := testCredential()
	source.addAuth("idx-1", "a.json", cred)
	env, err := svc.transferExport(context.Background(), []byte(`{}`), source.call)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(env)

	target := newFakeHost()
	reqRaw, _ := json.Marshal(map[string]any{"payload": json.RawMessage(raw)})
	res, err := svc.transferImport(context.Background(), reqRaw, target.call)
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported != 1 {
		t.Fatalf("round-trip import failed: %+v", res)
	}
	fileName, _ := cred.FileName()
	saved, ok := target.auths["saved:"+fileName]
	if !ok {
		t.Fatalf("expected saved credential, saved=%v", target.saved)
	}
	restored, handled, err := credentialFromJSON(saved.JSON)
	if err != nil || !handled {
		t.Fatalf("restored credential invalid: %v", err)
	}
	if restored.ID() != cred.ID() || restored.Auth.RefreshToken != cred.Auth.RefreshToken || restored.Auth.RouterAPIKey != cred.Auth.RouterAPIKey {
		t.Fatalf("round-trip mismatch: %+v", restored)
	}
}
