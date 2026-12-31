package aiwork

import (
	"context"
	"encoding/json"
	"testing"
)

func TestQuotaDescribeAndFetch(t *testing.T) {
	transport := &fakeTransport{snap: QuotaSnapshot{Total: 30, Used: 12, Remaining: 18}}
	svc := New()
	defer svc.Close()
	svc.newTransport = transport

	reply, err := svc.Handle(context.Background(), "quota.identifier", []byte(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := reply.(map[string]string)["identifier"]; got != Provider {
		t.Fatalf("unexpected quota identifier: %q", got)
	}
	descReply, err := svc.Handle(context.Background(), "quota.describe", []byte(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	desc := descReply.(QuotaDescribeResponse)
	if len(desc.SupportedProviders) != 1 || desc.SupportedProviders[0] != Provider || desc.SupportsReset {
		t.Fatalf("unexpected quota.describe: %+v", desc)
	}

	cred := testCredential()
	rawCred, _ := marshalCredential(cred)
	reqRaw, _ := json.Marshal(map[string]any{
		"auth_id":      cred.ID(),
		"provider":     Provider,
		"storage_json": rawCred,
	})
	fetchReply, err := svc.Handle(context.Background(), "quota.fetch", reqRaw, nil)
	if err != nil {
		t.Fatalf("quota.fetch failed: %v", err)
	}
	resp := fetchReply.(QuotaFetchResponse)
	values := map[string]float64{}
	for _, metric := range resp.Summary {
		values[metric.Key] = metric.Value
	}
	if values["remaining"] != 18 || values["total"] != 30 || values["used"] != 12 {
		t.Fatalf("unexpected quota summary: %+v", resp.Summary)
	}

	// A foreign provider must be rejected.
	badReq, _ := json.Marshal(map[string]any{"provider": "workbuddy", "storage_json": rawCred})
	if _, err := svc.Handle(context.Background(), "quota.fetch", badReq, nil); err == nil {
		t.Fatal("foreign provider must be rejected")
	}
}
