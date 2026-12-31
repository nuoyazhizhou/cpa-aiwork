package aiwork

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeHost emulates the CPA host callbacks used by the plugin.
type fakeHost struct {
	mu        sync.Mutex
	auths     map[string]fakeAuthRecord // auth_index -> record
	http      func(req hostRequest) httpResponse
	stream    func(req hostRequest) (streamOpen, []string)
	saved     []string
	httpCalls int
	saveErr   bool
	// streamChunks scripts host.http.stream_read responses; each Read pops one
	// entry and reports done when the queue becomes empty. When empty, a single
	// `data: ok` chunk is returned.
	streamChunks []string
	// callOverride intercepts any host method before the built-in behaviour.
	callOverride func(method string, raw []byte) ([]byte, bool)
}

type fakeAuthRecord struct {
	AuthIndex string
	Name      string
	JSON      []byte
}

func newFakeHost() *fakeHost {
	return &fakeHost{auths: map[string]fakeAuthRecord{}}
}

func (h *fakeHost) addAuth(index, name string, cred Credential) {
	raw, _ := marshalCredential(cred)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.auths[index] = fakeAuthRecord{AuthIndex: index, Name: name, JSON: raw}
}

func (h *fakeHost) call(method string, raw []byte) ([]byte, error) {
	if override := h.callOverride; override != nil {
		if reply, handled := override(method, raw); handled {
			return reply, nil
		}
	}
	switch method {
	case "host.auth.list":
		h.mu.Lock()
		entries := make([]map[string]any, 0, len(h.auths))
		for _, rec := range h.auths {
			entries = append(entries, map[string]any{
				"auth_index": rec.AuthIndex,
				"name":       rec.Name,
				"type":       Provider,
				"provider":   Provider,
			})
		}
		h.mu.Unlock()
		return okReply(map[string]any{"files": entries})
	case "host.auth.get":
		var req struct {
			AuthIndex string `json:"auth_index"`
		}
		_ = json.Unmarshal(raw, &req)
		h.mu.Lock()
		rec, found := h.auths[req.AuthIndex]
		h.mu.Unlock()
		if !found {
			return []byte(`{"ok":false,"error":{"code":"not_found","message":"no such auth"}}`), nil
		}
		return okReply(map[string]any{
			"auth_index": rec.AuthIndex,
			"name":       rec.Name,
			"json":       json.RawMessage(rec.JSON),
		})
	case "host.auth.save":
		var req struct {
			Name string          `json:"name"`
			JSON json.RawMessage `json:"json"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return []byte(`{"ok":false,"error":{"code":"invalid_request","message":"bad save request"}}`), nil
		}
		if h.saveErr {
			return []byte(`{"ok":false,"error":{"code":"save_failed","message":"disk full"}}`), nil
		}
		h.mu.Lock()
		h.saved = append(h.saved, req.Name)
		h.auths["saved:"+req.Name] = fakeAuthRecord{AuthIndex: "saved:" + req.Name, Name: req.Name, JSON: []byte(req.JSON)}
		h.mu.Unlock()
		return okReply(map[string]any{})
	case "host.http.do":
		var req hostRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return []byte(`{"ok":false,"error":{"code":"invalid_request","message":"bad http request"}}`), nil
		}
		h.mu.Lock()
		h.httpCalls++
		handler := h.http
		h.mu.Unlock()
		if handler == nil {
			return []byte(`{"ok":false,"error":{"code":"host_http_failed","message":"no http handler"}}`), nil
		}
		resp := handler(req)
		return okReply(resp)
	case "host.http.do_stream":
		var req hostRequest
		_ = json.Unmarshal(raw, &req)
		h.mu.Lock()
		handler := h.stream
		h.mu.Unlock()
		if handler == nil {
			return []byte(`{"ok":false,"error":{"code":"host_http_failed","message":"no stream handler"}}`), nil
		}
		opened, _ := handler(req)
		return okReply(opened)
	case "host.http.stream_read":
		h.mu.Lock()
		chunk, done := "data: ok\n\n", true
		if len(h.streamChunks) > 0 {
			chunk = h.streamChunks[0]
			h.streamChunks = h.streamChunks[1:]
			done = len(h.streamChunks) == 0
		}
		h.mu.Unlock()
		return okReply(map[string]any{"payload": []byte(chunk), "done": done})
	case "host.http.stream_close", "host.stream.emit", "host.stream.close", "host.log":
		return okReply(map[string]any{})
	default:
		return []byte(`{"ok":false,"error":{"code":"unknown_method","message":"unsupported host method"}}`), nil
	}
}

func okReply(result any) ([]byte, error) {
	raw, err := json.Marshal(map[string]any{"ok": true, "result": result})
	return raw, err
}

// testCredential builds a valid CN credential.
func testCredential() Credential {
	site, _ := SelectSite(SiteCN)
	cred := Credential{
		Schema:              SchemaV1,
		Provider:            Provider,
		Type:                Provider,
		CredentialType:      Provider,
		Version:             1,
		Site:                site.ID,
		ProductDistribution: site.Distribution,
		UID:                 "df0c7040-0346-11f2-8751-d738109cec04",
		DisplayName:         "Niu Ni",
		Email:               "uniu@example.com",
		BaseURL:             site.AuthBaseURL,
		WebURL:              site.WebURL,
		RouterBaseURL:       site.RouterBaseURL,
		Auth: CredentialAuth{
			ClientID:     "cid-1",
			AccessToken:  "at-old",
			RefreshToken: "rt-old",
			ExpiresIn:    7200,
			ExpiresAt:    "2027-01-31T12:00:00Z",
			RouterAPIKey: "rk-old",
		},
		Note:     "primary",
		Priority: 2,
		ProxyURL: "http://127.0.0.1:7890",
	}
	cred.SyncMeta()
	return cred
}

func decodeEnvelope(t *testing.T, raw []byte) (ok bool, result json.RawMessage, code string) {
	t.Helper()
	var env hostEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("invalid envelope: %v (%s)", err, raw)
	}
	if env.Error != nil {
		code = env.Error.Code
	}
	return env.OK, env.Result, code
}

func mustContain(t *testing.T, s, sub string) {
	t.Helper()
	if !strings.Contains(s, sub) {
		t.Fatalf("expected %q to contain %q", s, sub)
	}
}

func fixedNow(t time.Time) func() {
	prev := timeNow
	timeNow = func() time.Time { return t }
	return func() { timeNow = prev }
}
