package aiwork

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
)

// hostRequest is the CPA host.http.* request contract.
type hostRequest struct {
	Method         string              `json:"method"`
	URL            string              `json:"url"`
	Headers        map[string][]string `json:"headers"`
	Body           []byte              `json:"body,omitempty"`
	HostCallbackID string              `json:"host_callback_id,omitempty"`
}

// httpResponse is the CPA host.http.do result.
//
// The live host marshals pluginapi.HTTPResponse, which carries no JSON tags, so
// the wire keys are the Go field names (StatusCode/Headers/Body). Older builds
// and hand-written callers may send snake_case; both shapes are accepted.
type httpResponse struct {
	StatusCode int                 `json:"StatusCode"`
	Headers    map[string][]string `json:"Headers"`
	Body       []byte              `json:"Body"`
}

// UnmarshalJSON accepts both the host's default (StatusCode) and snake_case
// (status_code) field spellings so a host-side rename cannot zero the status.
func (r *httpResponse) UnmarshalJSON(raw []byte) error {
	var wire struct {
		StatusCode      *int                `json:"StatusCode"`
		Headers         map[string][]string `json:"Headers"`
		Body            []byte              `json:"Body"`
		StatusCodeSnake *int                `json:"status_code"`
		HeadersSnake    map[string][]string `json:"headers"`
		BodySnake       []byte              `json:"body"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return err
	}
	r.StatusCode, r.Headers, r.Body = 0, nil, nil
	if wire.StatusCode != nil {
		r.StatusCode = *wire.StatusCode
	} else if wire.StatusCodeSnake != nil {
		r.StatusCode = *wire.StatusCodeSnake
	}
	if wire.Headers != nil {
		r.Headers = wire.Headers
	} else {
		r.Headers = wire.HeadersSnake
	}
	if wire.Body != nil {
		r.Body = wire.Body
	} else {
		r.Body = wire.BodySnake
	}
	return nil
}

type streamOpen struct {
	StatusCode int                 `json:"status_code"`
	Headers    map[string][]string `json:"headers"`
	StreamID   string              `json:"stream_id"`
}

type streamChunk struct {
	Payload []byte `json:"payload"`
	Error   string `json:"error"`
	Done    bool   `json:"done"`
}

// hostGuard enforces the outbound domain whitelist before any request leaves
// the plugin: https only, no userinfo, exact host match, no custom port.
func hostGuard(req hostRequest) error {
	u, err := url.Parse(strings.TrimSpace(req.URL))
	if err != nil || u.Hostname() == "" {
		return failure("blocked_endpoint", "outbound request URL is invalid", 400)
	}
	if !Allowed(req.URL) {
		return failure("blocked_endpoint", "outbound request host is not on the AiWork allowlist", 403)
	}
	return nil
}

// safeRedirect rejects any redirect response: redirects are never followed, and
// a Location pointing off the allowlist is treated as an attack attempt rather
// than an ordinary HTTP failure. Credentials are thus never replayed to a
// third-party origin.
func safeRedirect(resp httpResponse, requestURL string) error {
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return nil
	}
	location := firstHeader(resp.Headers, "Location")
	if location == "" {
		return failure("unexpected_redirect", "AiWork endpoint returned a redirect without a Location header", 502)
	}
	base, err := url.Parse(requestURL)
	if err != nil {
		return failure("unexpected_redirect", "AiWork endpoint returned an unexpected redirect", 502)
	}
	target, err := base.Parse(location)
	if err != nil || !Allowed(target.String()) || !sameOrigin(base, target) {
		return failure("blocked_redirect", "AiWork endpoint redirected to an untrusted location; request aborted", 502)
	}
	return failure("unexpected_redirect", "AiWork endpoint returned an unexpected redirect", 502)
}

func firstHeader(headers map[string][]string, name string) string {
	for key, values := range headers {
		if strings.EqualFold(key, name) && len(values) > 0 {
			return strings.TrimSpace(values[0])
		}
	}
	return ""
}

// doHostHTTP performs one whitelisted request through CPA's host HTTP proxy.
func doHostHTTP(ctx context.Context, call func(string, []byte) ([]byte, error), req hostRequest) (httpResponse, error) {
	if err := ctx.Err(); err != nil {
		return httpResponse{}, failure("request_cancelled", "request was cancelled or timed out", 408)
	}
	if err := hostGuard(req); err != nil {
		return httpResponse{}, err
	}
	var resp httpResponse
	if err := hostRPC(call, "host.http.do", req, &resp); err != nil {
		return httpResponse{}, err
	}
	if resp.StatusCode < 100 || resp.StatusCode > 599 {
		return httpResponse{}, failure("host_callback_failed", "CPA host returned an invalid HTTP status", 502)
	}
	if err := safeRedirect(resp, req.URL); err != nil {
		return httpResponse{}, err
	}
	return resp, nil
}

// openHostStream opens a streaming upstream request through the CPA host.
func openHostStream(ctx context.Context, call func(string, []byte) ([]byte, error), req hostRequest) (streamOpen, error) {
	if err := ctx.Err(); err != nil {
		return streamOpen{}, failure("request_cancelled", "request was cancelled or timed out", 408)
	}
	if err := hostGuard(req); err != nil {
		return streamOpen{}, err
	}
	var opened streamOpen
	if err := hostRPC(call, "host.http.do_stream", req, &opened); err != nil {
		return streamOpen{}, err
	}
	if opened.StreamID == "" {
		return streamOpen{}, failure("host_callback_failed", "CPA host returned no upstream stream ID", 502)
	}
	if err := safeRedirect(httpResponse{StatusCode: opened.StatusCode, Headers: opened.Headers}, req.URL); err != nil {
		_ = hostRPC(call, "host.http.stream_close", map[string]string{"stream_id": opened.StreamID}, nil)
		return streamOpen{}, err
	}
	return opened, nil
}

// readHostStream reads the next chunk of an upstream stream.
func readHostStream(ctx context.Context, call func(string, []byte) ([]byte, error), streamID string) (streamChunk, error) {
	if err := ctx.Err(); err != nil {
		return streamChunk{}, failure("request_cancelled", "request was cancelled or timed out", 408)
	}
	var chunk streamChunk
	if err := hostRPC(call, "host.http.stream_read", map[string]string{"stream_id": streamID}, &chunk); err != nil {
		return streamChunk{}, err
	}
	if chunk.Error != "" {
		return streamChunk{}, failure("upstream_stream_failed", "AiWork response stream failed", 502)
	}
	return chunk, nil
}

func closeUpstreamStream(call func(string, []byte) ([]byte, error), streamID string) error {
	if streamID == "" {
		return nil
	}
	return hostRPC(call, "host.http.stream_close", map[string]string{"stream_id": streamID}, nil)
}

// emitHostChunk forwards one SSE chunk to the CPA downstream stream.
func emitHostChunk(call func(string, []byte) ([]byte, error), downstreamID string, payload []byte) error {
	return hostRPC(call, "host.stream.emit", map[string]any{"stream_id": downstreamID, "payload": payload}, nil)
}

// closeDownstreamStream closes the CPA downstream stream, optionally with an error.
func closeDownstreamStream(call func(string, []byte) ([]byte, error), downstreamID string, errText string) error {
	if downstreamID == "" {
		return nil
	}
	ref := map[string]string{"stream_id": downstreamID}
	if errText != "" {
		ref["error"] = errText
	}
	return hostRPC(call, "host.stream.close", ref, nil)
}

// jsonRequestHeaders builds JSON request headers for an allowed endpoint.
func jsonRequestHeaders(extra map[string]string) map[string][]string {
	headers := map[string][]string{
		"Content-Type": {"application/json"},
		"Accept":       {"application/json"},
	}
	for k, v := range extra {
		headers[k] = []string{v}
	}
	return headers
}

func tryDecodeJSON(body []byte, target any) error {
	if len(body) == 0 {
		return failure("invalid_upstream", "AiWork returned an empty response", 502)
	}
	if err := json.Unmarshal(body, target); err != nil {
		return failure("invalid_upstream", "AiWork returned an invalid JSON response", 502)
	}
	return nil
}
