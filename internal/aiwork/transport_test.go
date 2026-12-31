package aiwork

import (
	"context"
	"errors"
	"testing"
)

// TestHTTPResponseAcceptsHostDefaultKeys locks the live CPA wire shape:
// pluginapi.HTTPResponse has no JSON tags, so host.http.do answers with
// StatusCode/Headers/Body. A snake_case-only decoder reads StatusCode=0 and
// turns every forwarded request into "CPA host returned an invalid HTTP status".
func TestHTTPResponseAcceptsHostDefaultKeys(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want int
		body string
	}{
		{
			name: "host default field names",
			raw:  `{"ok":true,"result":{"StatusCode":200,"Headers":{"Content-Type":["application/json"]},"Body":"aGVsbG8="}}`,
			want: 200,
			body: "hello",
		},
		{
			name: "snake case fallback",
			raw:  `{"ok":true,"result":{"status_code":201,"headers":{"Content-Type":["application/json"]},"body":"aGVsbG8="}}`,
			want: 201,
			body: "hello",
		},
		{
			name: "host default with headers only",
			raw:  `{"ok":true,"result":{"StatusCode":204,"Headers":{"X-Trace":["t1"]}}}`,
			want: 204,
			body: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			call := func(method string, request []byte) ([]byte, error) {
				if method != "host.http.do" {
					t.Fatalf("unexpected host method %q", method)
				}
				return []byte(tc.raw), nil
			}
			resp, err := doHostHTTP(context.Background(), call, hostRequest{
				Method: "POST",
				URL:    "https://aiwork-api.dtagi.cn/v1/chat/completions",
				Body:   []byte(`{"model":"glm-5.3-flash"}`),
			})
			if err != nil {
				t.Fatalf("doHostHTTP: %v", err)
			}
			if resp.StatusCode != tc.want {
				t.Fatalf("status code = %d, want %d", resp.StatusCode, tc.want)
			}
			if string(resp.Body) != tc.body {
				t.Fatalf("body = %q, want %q", string(resp.Body), tc.body)
			}
		})
	}
}

// TestHTTPResponseRejectsMissingStatus guards the validation branch: a result
// without any status field must still fail loudly rather than pass as 0.
func TestHTTPResponseRejectsMissingStatus(t *testing.T) {
	call := func(string, []byte) ([]byte, error) {
		return []byte(`{"ok":true,"result":{"Headers":{},"Body":""}}`), nil
	}
	_, err := doHostHTTP(context.Background(), call, hostRequest{
		Method: "POST",
		URL:    "https://aiwork-api.dtagi.cn/v1/chat/completions",
	})
	if err == nil {
		t.Fatal("expected an error for a response without a status code")
	}
	var e *Error
	if !errors.As(err, &e) || e.Code != "host_callback_failed" {
		t.Fatalf("unexpected error: %v", err)
	}
}
