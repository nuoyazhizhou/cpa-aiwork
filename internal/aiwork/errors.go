package aiwork

// Error is safe to return across the plugin RPC boundary. Messages must never
// contain access_token, refresh_token, router_api_key or identity_proof_secret.
type Error struct {
	Code         string
	Message      string
	HTTPStatus   int
	UpstreamCode string
	RetryAfter   string
	// CredentialScoped marks failures that exhaust the whole credential
	// (for example account-wide credit exhaustion) instead of only one model.
	CredentialScoped bool
}

func (e *Error) Error() string { return e.Message }

func failure(code, message string, status int) *Error {
	return &Error{Code: code, Message: message, HTTPStatus: status}
}
