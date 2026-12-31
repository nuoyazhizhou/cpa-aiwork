package aiwork

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

const maxStreamErrorBody = 8 << 10

// ExecutorResponse is the non-streaming executor.execute result.
type ExecutorResponse struct {
	Payload  []byte
	Headers  map[string][]string
	Metadata map[string]any
}

type executorStreamResponse struct {
	Headers map[string][]string `json:"headers"`
}

type executorRequest struct {
	AuthID          string
	AuthProvider    string
	Model           string
	Format          string
	SourceFormat    string
	Stream          bool
	Payload         []byte
	OriginalRequest []byte
	StorageJSON     []byte
	Headers         map[string][]string
	Metadata        map[string]any
	AuthMetadata    map[string]any
	HostCallbackID  string `json:"host_callback_id"`
	StreamID        string `json:"stream_id"`
}

// execute dispatches executor.* RPCs.
func (s *Service) execute(ctx context.Context, method string, raw []byte, call func(string, []byte) ([]byte, error)) (any, error) {
	if method == "executor.identifier" {
		return map[string]string{"identifier": Provider}, nil
	}
	if method == "executor.count_tokens" || method == "executor.http_request" {
		return nil, failure("unsupported_operation", "cpa-aiwork does not provide token counting or arbitrary HTTP forwarding", 501)
	}
	streaming := method == "executor.execute_stream"
	var req executorRequest
	if err := decodeObject(raw, &req); err != nil {
		return nil, err
	}
	if streaming && strings.TrimSpace(req.StreamID) == "" {
		return nil, failure("invalid_request", "streaming execution requires a host stream ID", 400)
	}
	if req.AuthProvider != "" && req.AuthProvider != Provider {
		return nil, failure("invalid_credentials", "executor requires AiWork credentials", 400)
	}
	cred, handled, err := credentialFromJSON(req.StorageJSON)
	if err != nil {
		return nil, err
	}
	if !handled {
		return nil, failure("invalid_credentials", "executor requires cpa-aiwork-account/v1 credentials", 400)
	}
	if err := cred.Validate(); err != nil {
		return nil, err
	}
	if req.AuthID != "" && req.AuthID != cred.ID() {
		return nil, failure("identity_mismatch", "credential scope does not match the selected account", 400)
	}
	site, ok := cred.SiteConfig()
	if !ok {
		return nil, failure("invalid_credentials", "unknown AiWork site", 400)
	}
	if strings.TrimSpace(req.Model) == "" {
		return nil, failure("invalid_request", "model is required", 400)
	}
	upstreamModel := stripModelPrefix(site, req.Model)
	body, err := rewriteChatBody(req.Payload, upstreamModel, streaming)
	if err != nil {
		return nil, err
	}

	if err := s.checkCreditGuard(ctx, cred, req.HostCallbackID, call); err != nil {
		return nil, err
	}

	release, err := s.acquireAccountSlot(ctx, cred.ID(), s.Config().MaxConcurrency)
	if err != nil {
		return nil, err
	}
	defer release()

	// At most one refresh-and-replay when the upstream rejects the router key.
	for attempt := 0; attempt < 2; attempt++ {
		result, err := s.forward(ctx, cred, site, upstreamModel, req, body, streaming, call)
		if err == nil {
			return result, nil
		}
		if attempt == 0 && isAuthFailure(err) {
			refreshed, refreshErr := s.refreshCredential(ctx, cred, req.HostCallbackID, call, true)
			if refreshErr == nil {
				// The rotation invalidated the stored refresh_token; persist the
				// new pair before replaying so a restart or the next refresh
				// does not resurrect the stale token. A save failure must not
				// block the replay: the in-memory credential is already valid.
				_ = saveCredentialToHost(call, refreshed, cred)
				cred = refreshed
				continue
			}
		}
		return nil, err
	}
	return nil, failure("upstream_error", "AiWork upstream request failed", 502)
}

func (s *Service) forward(ctx context.Context, cred Credential, site Site, upstreamModel string, req executorRequest, body []byte, streaming bool, call func(string, []byte) ([]byte, error)) (any, error) {
	headers := jsonRequestHeaders(map[string]string{
		"Authorization":   "Bearer " + cred.Auth.RouterAPIKey,
		"Accept-Language": site.AcceptLanguage,
		"User-Agent":      "cpa-aiwork/" + Version(),
	})
	if streaming {
		headers["Accept"] = []string{"text/event-stream"}
	}
	upstreamReq := hostRequest{
		Method:         http.MethodPost,
		URL:            strings.TrimRight(cred.RouterBaseURL, "/") + "/chat/completions",
		Headers:        headers,
		Body:           body,
		HostCallbackID: req.HostCallbackID,
	}
	if !streaming {
		resp, err := doHostHTTP(ctx, call, upstreamReq)
		if err != nil {
			return nil, err
		}
		if err := classifyUpstreamStatus(resp.StatusCode, resp.Headers, resp.Body); err != nil {
			return nil, err
		}
		return ExecutorResponse{
			Payload: resp.Body,
			Headers: passthroughResponseHeaders(resp.Headers),
			Metadata: map[string]any{
				"provider":       Provider,
				"site":           site.ID,
				"model":          req.Model,
				"upstream_model": upstreamModel,
			},
		}, nil
	}
	return s.forwardStream(ctx, upstreamReq, req.StreamID, req.Model, upstreamModel, site.ID, call)
}

func (s *Service) forwardStream(ctx context.Context, upstreamReq hostRequest, downstreamID, model, upstreamModel, siteID string, call func(string, []byte) ([]byte, error)) (any, error) {
	opened, err := openHostStream(ctx, call, upstreamReq)
	if err != nil {
		return nil, err
	}
	upstreamID := opened.StreamID
	downstreamClosed := false
	defer func() {
		_ = closeUpstreamStream(call, upstreamID)
		if !downstreamClosed {
			_ = closeDownstreamStream(call, downstreamID, "upstream closed unexpectedly")
		}
	}()

	if opened.StatusCode < 200 || opened.StatusCode >= 300 {
		// Drain a bounded error body so 401 can trigger a refresh.
		var body []byte
		for len(body) < maxStreamErrorBody {
			chunk, readErr := readHostStream(ctx, call, upstreamID)
			if readErr != nil {
				break
			}
			body = append(body, chunk.Payload...)
			if chunk.Done {
				break
			}
		}
		if err := classifyUpstreamStatus(opened.StatusCode, opened.Headers, body); err != nil {
			return nil, err
		}
	}
	for {
		chunk, readErr := readHostStream(ctx, call, upstreamID)
		if readErr != nil {
			_ = closeDownstreamStream(call, downstreamID, readErr.Error())
			downstreamClosed = true
			return nil, readErr
		}
		if len(chunk.Payload) > 0 {
			if err := emitHostChunk(call, downstreamID, chunk.Payload); err != nil {
				_ = closeDownstreamStream(call, downstreamID, err.Error())
				downstreamClosed = true
				return nil, err
			}
		}
		if chunk.Done {
			break
		}
	}
	if err := closeDownstreamStream(call, downstreamID, ""); err != nil {
		return nil, err
	}
	downstreamClosed = true
	return executorStreamResponse{Headers: passthroughResponseHeaders(opened.Headers)}, nil
}

// rewriteChatBody forces the upstream model name and stream flag into the
// OpenAI payload while preserving every other field byte-for-byte in meaning.
func rewriteChatBody(payload []byte, upstreamModel string, streaming bool) ([]byte, error) {
	if len(payload) == 0 {
		return nil, failure("invalid_request", "request payload is empty", 400)
	}
	var doc map[string]any
	if err := json.Unmarshal(payload, &doc); err != nil {
		return nil, failure("invalid_request", "request payload must be a JSON object", 400)
	}
	doc["model"] = upstreamModel
	if streaming {
		doc["stream"] = true
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, failure("internal_error", "cannot encode upstream request", 500)
	}
	return out, nil
}

// acquireAccountSlot bounds concurrent upstream requests per account.
func (s *Service) acquireAccountSlot(ctx context.Context, id string, max int) (func(), error) {
	if max < 1 {
		max = 1
	}
	s.slotMu.Lock()
	if s.accountSlots == nil {
		s.accountSlots = make(map[string]chan struct{})
	}
	ch := s.accountSlots[id]
	if ch == nil {
		ch = make(chan struct{}, max)
		s.accountSlots[id] = ch
	}
	s.slotMu.Unlock()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, failure("request_cancelled", "request was cancelled or timed out", 408)
	}
}

func isAuthFailure(err error) bool {
	detail := asError(err)
	return detail != nil && (detail.HTTPStatus == 401 || detail.HTTPStatus == 403)
}

// classifyUpstreamStatus converts an upstream HTTP status into a typed error.
func classifyUpstreamStatus(status int, headers map[string][]string, body []byte) error {
	if status >= 200 && status < 300 {
		return nil
	}
	if status == http.StatusTooManyRequests {
		err := failure("rate_limited", "AiWork upstream rate limit reached", 429)
		if retry := firstHeader(headers, "Retry-After"); retry != "" {
			err.RetryAfter = retry
		} else {
			err.RetryAfter = "60"
		}
		err.CredentialScoped = credentialWideQuotaMessage(body)
		return err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		err := failure("reauth_required", "AiWork rejected the router API key", 401)
		err.UpstreamCode = "http_401"
		return err
	}
	err := failure("upstream_error", "AiWork upstream returned an error", 502)
	err.UpstreamCode = "http_" + itoa(status)
	return err
}

func credentialWideQuotaMessage(body []byte) bool {
	lower := strings.ToLower(string(body))
	for _, marker := range []string{"quota", "credit", "insufficient", "balance"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func passthroughResponseHeaders(in map[string][]string) map[string][]string {
	out := map[string][]string{}
	if ct := firstHeader(in, "Content-Type"); ct != "" {
		out["Content-Type"] = []string{ct}
	} else {
		out["Content-Type"] = []string{"application/json"}
	}
	if ra := firstHeader(in, "Retry-After"); ra != "" {
		out["Retry-After"] = []string{ra}
	}
	return out
}

// retryAfterSeconds parses Retry-After in delta-seconds form; 0 if absent.
func retryAfterSeconds(value string) int64 {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	var n int64
	for _, r := range value {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int64(r-'0')
		if n > 86400 {
			return 86400
		}
	}
	return n
}
