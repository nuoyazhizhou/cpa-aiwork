package aiwork

import (
	"net/url"
	"testing"
)

func TestSelectSiteDefaults(t *testing.T) {
	cn, ok := SelectSite("aiwork-cn")
	if !ok {
		t.Fatal("aiwork-cn must resolve")
	}
	if cn.AuthBaseURL != "https://aiwork.dtagi.cn" || cn.RouterBaseURL != "https://aiwork-api.dtagi.cn/v1" || cn.ModelPrefix != "aw-cn/" || cn.StateDirName != ".agentix" {
		t.Fatalf("unexpected CN defaults: %+v", cn)
	}
	ov, ok := SelectSite("aiwork-overseas")
	if !ok {
		t.Fatal("aiwork-overseas must resolve")
	}
	if ov.AuthBaseURL != "https://aiwork.dtagi.ai" || ov.RouterBaseURL != "https://aiwork-api.dtagi.ai/v1" || ov.ModelPrefix != "aw-ai/" || ov.StateDirName != ".agentix-global" {
		t.Fatalf("unexpected overseas defaults: %+v", ov)
	}
	if _, ok := SelectSite("workbuddy"); ok {
		t.Fatal("unknown site must not resolve")
	}
}

func TestAllowedHostWhitelist(t *testing.T) {
	allowed := []string{
		"https://aiwork.dtagi.cn/api/v1/token/refresh",
		"https://aiwork.dtagi.ai/api/v1/router/apikey/exchange",
		"https://aiwork-api.dtagi.cn/v1/chat/completions",
		"https://aiwork-api.dtagi.ai/v1/models",
	}
	for _, raw := range allowed {
		if !Allowed(raw) {
			t.Errorf("expected %q to be allowed", raw)
		}
	}
	blocked := []string{
		"http://aiwork.dtagi.cn/api/v1/token/refresh", // downgrade to http
		"https://aiwork.dtagi.cn.evil.com/x",          // suffix spoof
		"https://evil.com/aiwork.dtagi.cn",            // path spoof
		"https://user:pass@aiwork.dtagi.cn/x",         // userinfo
		"https://aiwork.dtagi.cn:8443/x",              // non-default port
		"https://copilot.tencent.com/v2/plugin/auth",  // other provider
		"not a url",
		"",
	}
	for _, raw := range blocked {
		if Allowed(raw) {
			t.Errorf("expected %q to be blocked", raw)
		}
	}
}

func TestHostGuardRejectsDisallowedEndpoint(t *testing.T) {
	req := hostRequest{Method: "GET", URL: "https://evil.example/steal"}
	err := hostGuard(req)
	if err == nil {
		t.Fatal("hostGuard must reject a non-allowlisted host")
	}
	if e := asError(err); e.Code != "blocked_endpoint" || e.HTTPStatus != 403 {
		t.Fatalf("unexpected error: %+v", e)
	}
}

func TestSafeRedirectBlocksCrossSite(t *testing.T) {
	base, _ := url.Parse("https://aiwork-api.dtagi.cn/v1/chat/completions")
	_ = base
	resp := httpResponse{StatusCode: 302, Headers: map[string][]string{"Location": {"https://evil.example/collect"}}}
	err := safeRedirect(resp, "https://aiwork-api.dtagi.cn/v1/chat/completions")
	if err == nil {
		t.Fatal("cross-site redirect must be rejected")
	}
	if e := asError(err); e.Code != "blocked_redirect" {
		t.Fatalf("expected blocked_redirect, got %+v", e)
	}
	// A redirect to another whitelisted host is still not followed.
	resp2 := httpResponse{StatusCode: 302, Headers: map[string][]string{"Location": {"https://aiwork-api.dtagi.ai/v1/chat/completions"}}}
	err2 := safeRedirect(resp2, "https://aiwork-api.dtagi.cn/v1/chat/completions")
	if err2 == nil || asError(err2).Code != "blocked_redirect" {
		t.Fatalf("cross-origin whitelisted redirect must still be refused: %+v", err2)
	}
}
