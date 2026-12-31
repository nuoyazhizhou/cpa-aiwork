package aiwork

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

func decodeObject(raw []byte, target any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return failure("invalid_request", "request must be a JSON object", 400)
	}
	if err := json.Unmarshal(trimmed, target); err != nil {
		return failure("invalid_request", "invalid request JSON", 400)
	}
	return nil
}

// hostEnvelope is the JSON shape used by every CPA host callback.
type hostEnvelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// hostRPC invokes one CPA host callback and decodes its result when target is
// non-nil. Messages from the host are never echoed verbatim to callers.
func hostRPC(call func(string, []byte) ([]byte, error), method string, request any, target any) error {
	if call == nil {
		return failure("host_unavailable", "CPA host callback is unavailable", 503)
	}
	var raw []byte
	if request != nil {
		encoded, err := json.Marshal(request)
		if err != nil {
			return failure("internal_error", "cannot encode host callback request", 500)
		}
		raw = encoded
	} else {
		raw = []byte("{}")
	}
	reply, err := call(method, raw)
	if err != nil {
		return failure("host_callback_failed", "CPA host callback failed", 502)
	}
	var env hostEnvelope
	if json.Unmarshal(reply, &env) != nil || !env.OK {
		return failure("host_callback_failed", "CPA host rejected the callback", 502)
	}
	if target != nil && len(bytes.TrimSpace(env.Result)) > 0 && !bytes.Equal(bytes.TrimSpace(env.Result), []byte("null")) {
		if err := json.Unmarshal(env.Result, target); err != nil {
			return failure("host_callback_failed", "CPA host returned an invalid callback payload", 502)
		}
	}
	return nil
}

// asError converts any error into *Error when possible.
func asError(err error) *Error {
	if err == nil {
		return nil
	}
	var detail *Error
	if errors.As(err, &detail) {
		return detail
	}
	return failure("request_failed", fmt.Sprintf("%s request failed", "AiWork"), 502)
}
