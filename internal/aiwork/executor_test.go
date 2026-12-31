package aiwork

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func executorRaw(t *testing.T, cred Credential, model string, streaming bool, streamID string) []byte {
	t.Helper()
	rawCred, err := marshalCredential(cred)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"model":    model,
		"messages": []map[string]string{{"role": "user", "content": "hi"}},
	})
	raw, err := json.Marshal(map[string]any{
		"AuthID":       cred.ID(),
		"AuthProvider": Provider,
		"Model":        model,
		"Format":       "openai",
		"Stream":       streaming,
		"Payload":      body,
		"StorageJSON":  rawCred,
		"stream_id":    streamID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRewriteChatBody(t *testing.T) {
	body, err := rewriteChatBody([]byte(`{"model":"aw-cn/glm-5.2","messages":[{"role":"user","content":"hi"}],"temperature":0.3}`), "glm-5.2", true)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["model"] != "glm-5.2" {
		t.Fatalf("model not rewritten: %v", doc["model"])
	}
	if doc["stream"] != true {
		t.Fatalf("stream flag not forced: %v", doc["stream"])
	}
	if doc["temperature"] != 0.3 {
		t.Fatalf("other fields must be preserved: %v", doc)
	}
}

func TestClassifyUpstreamStatus(t *testing.T) {
	if err := classifyUpstreamStatus(200, nil, nil); err != nil {
		t.Fatalf("200 must be success: %v", err)
	}
	e := asError(classifyUpstreamStatus(429, map[string][]string{"Retry-After": {"12"}}, []byte("slow down")))
	if e == nil || e.Code != "rate_limited" || e.HTTPStatus != 429 || e.RetryAfter != "12" {
		t.Fatalf("429 mapping wrong: %+v", e)
	}
	e2 := asError(classifyUpstreamStatus(429, nil, []byte("no quota left")))
	if e2.RetryAfter != "60" || !e2.CredentialScoped {
		t.Fatalf("429 without Retry-After must default to 60s and detect quota wording: %+v", e2)
	}
	e3 := asError(classifyUpstreamStatus(401, nil, nil))
	if e3 == nil || e3.HTTPStatus != 401 || e3.Code != "reauth_required" {
		t.Fatalf("401 mapping wrong: %+v", e3)
	}
	e4 := asError(classifyUpstreamStatus(500, nil, nil))
	if e4 == nil || e4.HTTPStatus != 502 || e4.UpstreamCode != "http_500" {
		t.Fatalf("500 mapping wrong: %+v", e4)
	}
}

func TestExecuteNonStreamForwards(t *testing.T) {
	host := newFakeHost()
	var gotURL, gotAuth string
	host.http = func(req hostRequest) httpResponse {
		gotURL = req.URL
		gotAuth = firstHeader(req.Headers, "Authorization")
		return httpResponse{
			StatusCode: 200,
			Headers:    map[string][]string{"Content-Type": {"application/json"}},
			Body:       []byte(`{"id":"chatcmpl-1","choices":[{"message":{"role":"assistant","content":"pong"}}]}`),
		}
	}
	svc := New()
	defer svc.Close()
	cred := testCredential()
	reply, err := svc.execute(context.Background(), "executor.execute", executorRaw(t, cred, "aw-cn/glm-5.2", false, ""), host.call)
	if err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	resp, ok := reply.(ExecutorResponse)
	if !ok {
		t.Fatalf("unexpected response type %T", reply)
	}
	if !strings.Contains(string(resp.Payload), "pong") {
		t.Fatalf("payload not forwarded: %s", resp.Payload)
	}
	if gotURL != "https://aiwork-api.dtagi.cn/v1/chat/completions" {
		t.Fatalf("wrong upstream url: %s", gotURL)
	}
	if gotAuth != "Bearer rk-old" {
		t.Fatalf("wrong auth header: %s", gotAuth)
	}
}

func TestExecute401RefreshesOnceAndReplays(t *testing.T) {
	host := newFakeHost()
	var chatAuths []string
	host.http = func(req hostRequest) httpResponse {
		switch {
		case strings.HasSuffix(req.URL, "/chat/completions"):
			chatAuths = append(chatAuths, firstHeader(req.Headers, "Authorization"))
			if len(chatAuths) == 1 {
				return httpResponse{StatusCode: 401, Body: []byte(`{"error":"invalid_api_key"}`)}
			}
			return httpResponse{StatusCode: 200, Headers: map[string][]string{"Content-Type": {"application/json"}}, Body: []byte(`{"id":"chatcmpl-2"}`)}
		case strings.HasSuffix(req.URL, "/api/v1/token/refresh"):
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"accessToken":"at-new","refreshToken":"rt-new","expiresIn":7200}}`)}
		case strings.Contains(req.URL, "/router/apikey/exchange"):
			return httpResponse{StatusCode: 200, Body: []byte(`{"success":true,"data":{"sk":"rk-new","routerBaseUrl":"https://aiwork-api.dtagi.cn","status":"ACTIVE"}}`)}
		default:
			return httpResponse{StatusCode: 404}
		}
	}
	svc := New()
	defer svc.Close()
	cred := testCredential()
	cred.ExchangeURL = "https://aiwork.dtagi.cn/api/v1/router/apikey/exchange"
	if _, err := svc.execute(context.Background(), "executor.execute", executorRaw(t, cred, "aw-cn/glm-5.2", false, ""), host.call); err != nil {
		t.Fatalf("execute with replay failed: %v", err)
	}
	if len(chatAuths) != 2 {
		t.Fatalf("expected one replay after refresh, got %d chat calls", len(chatAuths))
	}
	if chatAuths[0] != "Bearer rk-old" || chatAuths[1] != "Bearer rk-new" {
		t.Fatalf("unexpected auth sequence: %v", chatAuths)
	}
	// The rotated credential must be persisted before the replay: otherwise
	// the host keeps the invalidated refresh_token and the next refresh fails.
	host.mu.Lock()
	savedNames := append([]string(nil), host.saved...)
	savedRecord := host.auths["saved:"+savedNames[0]]
	host.mu.Unlock()
	if len(savedNames) == 0 {
		t.Fatal("executor refresh must persist the rotated credential via host.auth.save")
	}
	savedCred, handled, parseErr := credentialFromJSON(savedRecord.JSON)
	if parseErr != nil || !handled {
		t.Fatalf("saved credential is not parseable: %v", parseErr)
	}
	if savedCred.Auth.RefreshToken != "rt-new" || savedCred.Auth.AccessToken != "at-new" || savedCred.Auth.RouterAPIKey != "rk-new" {
		t.Fatalf("saved credential did not keep the rotated tokens: %+v", savedCred.Auth)
	}
}

func TestExecuteStreamEmitsChunks(t *testing.T) {
	host := newFakeHost()
	var emitted []string
	host.stream = func(req hostRequest) (streamOpen, []string) {
		return streamOpen{StatusCode: 200, Headers: map[string][]string{"Content-Type": {"text/event-stream"}}, StreamID: "up-1"}, nil
	}
	host.streamChunks = []string{"data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n", "data: [DONE]\n\n"}
	host.callOverride = func(method string, raw []byte) ([]byte, bool) {
		if method == "host.stream.emit" {
			var req struct {
				Payload []byte `json:"payload"`
			}
			_ = json.Unmarshal(raw, &req)
			emitted = append(emitted, string(req.Payload))
			reply, _ := okReply(map[string]any{})
			return reply, true
		}
		return nil, false
	}
	svc := New()
	defer svc.Close()
	cred := testCredential()
	reply, err := svc.execute(context.Background(), "executor.execute_stream", executorRaw(t, cred, "aw-cn/glm-5.2", true, "down-1"), host.call)
	if err != nil {
		t.Fatalf("stream execute failed: %v", err)
	}
	if _, ok := reply.(executorStreamResponse); !ok {
		t.Fatalf("unexpected stream response type %T", reply)
	}
	if len(emitted) != 2 {
		t.Fatalf("expected both upstream chunks to be emitted, got %d", len(emitted))
	}
}

func TestQuotaGuardFailsOpenWhenSnapshotUnavailable(t *testing.T) {
	svc := New()
	defer svc.Close()
	cfg := svc.Config()
	cfg.MinCreditThreshold = 10
	svc.applyConfig(cfg)
	// Default transport is unverified → snapshot fails → guard must fail open.
	if err := svc.checkCreditGuard(context.Background(), testCredential(), "", nil); err != nil {
		t.Fatalf("guard must fail open when the snapshot is unavailable: %v", err)
	}
}

func TestQuotaGuardBlocksBelowThreshold(t *testing.T) {
	transport := &fakeTransport{}
	transport.snap = QuotaSnapshot{Total: 10, Used: 7, Remaining: 3}
	svc := New()
	defer svc.Close()
	svc.newTransport = transport
	cfg := svc.Config()
	cfg.MinCreditThreshold = 10
	svc.applyConfig(cfg)
	err := svc.checkCreditGuard(context.Background(), testCredential(), "", nil)
	e := asError(err)
	if e == nil || e.Code != "credit_below_threshold" || e.HTTPStatus != 429 || e.RetryAfter != "60" || !e.CredentialScoped {
		t.Fatalf("expected 429 credit_below_threshold, got %+v", e)
	}
}

func TestModelsPrefixAndAutoFilter(t *testing.T) {
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		if strings.HasSuffix(req.URL, "/models") {
			return httpResponse{StatusCode: 200, Body: []byte(`{"data":[{"id":"automodel"},{"id":"auto-high"},{"id":"glm-5.2"}]}`)}
		}
		return httpResponse{StatusCode: 404}
	}
	svc := New()
	defer svc.Close()
	cfg := svc.Config()
	cfg.ExcludeAutoModels = true
	svc.applyConfig(cfg)
	cred := testCredential()
	rawCred, _ := marshalCredential(cred)
	reqRaw, _ := json.Marshal(map[string]any{"AuthID": cred.ID(), "AuthProvider": Provider, "StorageJSON": rawCred})
	reply, err := svc.models(context.Background(), "model.for_auth", reqRaw, host.call)
	if err != nil {
		t.Fatalf("models failed: %v", err)
	}
	if len(reply.Models) != 1 || reply.Models[0].ID != "aw-cn/glm-5.2" {
		t.Fatalf("unexpected models: %+v", reply.Models)
	}
	// Disabled prefix + no auto filter yields raw ids.
	cfg.CNModelPrefix = false
	cfg.ExcludeAutoModels = false
	svc.applyConfig(cfg)
	svc.modelMu.Lock()
	svc.modelCache = nil
	svc.modelMu.Unlock()
	reply2, err := svc.models(context.Background(), "model.for_auth", reqRaw, host.call)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, m := range reply2.Models {
		ids = append(ids, m.ID)
	}
	if strings.Join(ids, ",") != "automodel,auto-high,glm-5.2" {
		t.Fatalf("unexpected unscoped ids: %v", ids)
	}
}

func TestModelsFallbackToSnapshotOnFailure(t *testing.T) {
	host := newFakeHost()
	host.http = func(req hostRequest) httpResponse {
		return httpResponse{StatusCode: 503, Body: []byte(`service unavailable`)}
	}
	svc := New()
	defer svc.Close()
	cred := testCredential()
	cred.ModelSnapshot = []string{"deepseek-flash", "glm-5.2"}
	rawCred, _ := marshalCredential(cred)
	reqRaw, _ := json.Marshal(map[string]any{"AuthID": cred.ID(), "AuthProvider": Provider, "StorageJSON": rawCred})
	reply, err := svc.models(context.Background(), "model.for_auth", reqRaw, host.call)
	if err != nil {
		t.Fatalf("catalog must not fail when upstream /models is down: %v", err)
	}
	if len(reply.Models) != 2 || reply.Models[0].ID != "aw-cn/deepseek-flash" {
		t.Fatalf("unexpected fallback models: %+v", reply.Models)
	}
}

func TestExecuteRespectsMaxConcurrency(t *testing.T) {
	host := newFakeHost()
	var inFlight, peak int32
	host.http = func(req hostRequest) httpResponse {
		cur := atomic.AddInt32(&inFlight, 1)
		for {
			prev := atomic.LoadInt32(&peak)
			if cur <= prev || atomic.CompareAndSwapInt32(&peak, prev, cur) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		atomic.AddInt32(&inFlight, -1)
		return httpResponse{StatusCode: 200, Headers: map[string][]string{"Content-Type": {"application/json"}}, Body: []byte(`{"id":"ok"}`)}
	}
	svc := New()
	defer svc.Close()
	cfg := svc.Config()
	cfg.MaxConcurrency = 1
	svc.applyConfig(cfg)
	cred := testCredential()
	raw := executorRaw(t, cred, "aw-cn/glm-5.2", false, "")
	var wg sync.WaitGroup
	var failures atomic.Int32
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.execute(context.Background(), "executor.execute", raw, host.call); err != nil {
				failures.Add(1)
			}
		}()
	}
	wg.Wait()
	if failures.Load() != 0 {
		t.Fatalf("%d concurrent requests failed", failures.Load())
	}
	if got := atomic.LoadInt32(&peak); got != 1 {
		t.Fatalf("max_concurrency=1 must serialize upstream calls, peak in-flight=%d", got)
	}
}
