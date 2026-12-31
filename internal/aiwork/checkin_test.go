package aiwork

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestFlexInt64ToleratesStringsAndNull(t *testing.T) {
	var doc struct {
		A flexInt64 `json:"a"`
		B flexInt64 `json:"b"`
		C flexInt64 `json:"c"`
		D flexInt64 `json:"d"`
	}
	if err := json.Unmarshal([]byte(`{"a":"0","b":42,"c":"17","d":null}`), &doc); err != nil {
		t.Fatalf("unexpected decode error: %v", err)
	}
	if doc.A != 0 || doc.B != 42 || doc.C != 17 || doc.D != 0 {
		t.Fatalf("unexpected values: %+v", doc)
	}
}

func TestParseCheckinStatusJSON(t *testing.T) {
	// Quoted numbers and camelCase must both decode.
	status, err := parseCheckinStatusJSON([]byte(`{"data":{"checked_in":true,"today_credits":"12.5","message":"ok"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !status.CheckedIn || status.TodayPoints != 12.5 || status.Message != "ok" {
		t.Fatalf("unexpected status: %+v", status)
	}
	status2, err := parseCheckinStatusJSON([]byte(`{"signedIn":false,"todayPoints":"0"}`))
	if err != nil || status2.CheckedIn || status2.TodayPoints != 0 {
		t.Fatalf("unexpected status2: %+v err=%v", status2, err)
	}
}

func TestParseQuotaSnapshotJSON(t *testing.T) {
	snap, err := parseQuotaSnapshotJSON([]byte(`{"data":{"total_credits":"100","used_credits":40,"remaining_credits":60,"awarded_credits":"5","estimated_credits":2,"ide_quota_status":"ok"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if snap.Total != 100 || snap.Used != 40 || snap.Remaining != 60 || snap.Awarded != 5 || snap.Estimated != 2 || snap.IDEQuota != "ok" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if snap.FetchedAt.IsZero() {
		t.Fatal("snapshot must carry fetched_at")
	}
	// total/used without remaining is derived.
	snap2, err := parseQuotaSnapshotJSON([]byte(`{"total_credits":50,"used_credits":20}`))
	if err != nil || snap2.Remaining != 30 {
		t.Fatalf("expected derived remaining=30: %+v err=%v", snap2, err)
	}
	if _, err := parseQuotaSnapshotJSON([]byte(`{"foo":1}`)); err == nil {
		t.Fatal("a snapshot without credit fields must be rejected")
	}
}

func TestClassifyCheckinCode(t *testing.T) {
	if already, err := classifyCheckinCode(0); err != nil || already {
		t.Fatalf("code 0 must be success: already=%v err=%v", already, err)
	}
	_, err := classifyCheckinCode(9074)
	if e := asError(err); e == nil || e.Code != "checkin_rate_limited" || e.HTTPStatus != 429 {
		t.Fatalf("9074 must map to device rate limiting, got %v", err)
	}
	_, err = classifyCheckinCode(12345)
	if e := asError(err); e == nil || e.Code != "checkin_failed" || e.UpstreamCode != "12345" {
		t.Fatalf("unknown code must surface upstream code, got %+v", e)
	}
}

func TestUncertainErrorClassification(t *testing.T) {
	uncertainStatuses := []int{408, 500, 502, 504}
	for _, s := range uncertainStatuses {
		if !uncertainError(failure("x", "x", s)) {
			t.Errorf("status %d must be treated as uncertain", s)
		}
	}
	if uncertainError(failure("transport_unverified", "x", 501)) {
		t.Error("501 means the request was never sent and must not be uncertain")
	}
	if uncertainError(failure("reauth_required", "x", 401)) {
		t.Error("401 must not be uncertain")
	}
}

func TestShippedTransportsAreHonestAboutUnverifiedContract(t *testing.T) {
	// ACP is still unverified (T0-2): it must fail with 501 and an explanatory
	// message instead of fabricating success.
	_, err := acpTransport().Claim(context.Background(), testCredential())
	e := asError(err)
	if e == nil || e.HTTPStatus != 501 || !strings.Contains(e.Message, "not verified") {
		t.Fatalf("acp transport must fail with 501 and an explanatory message, got %v", err)
	}
	// The HTTP transport is verified but must still fail loudly when the CPA
	// host callback is missing (it can never invent a check-in result).
	_, err = httpTransport().Claim(context.Background(), testCredential())
	e = asError(err)
	if e == nil || e.Code != "host_callback_unavailable" || e.HTTPStatus != 500 {
		t.Fatalf("http transport without a host callback must fail loudly, got %v", err)
	}
}
