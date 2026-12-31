package aiwork

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeTransport is a scripted CheckinTransport.
type fakeTransport struct {
	mu        sync.Mutex
	status    CheckinStatus
	statusErr error
	claim     CheckinResult
	claimErr  error
	snap      QuotaSnapshot
	snapErr   error
	claims    int
	statuses  int
	snapshots int
}

func (f *fakeTransport) Name() string { return "fake" }

func (f *fakeTransport) Status(context.Context, Credential) (CheckinStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statuses++
	return f.status, f.statusErr
}

func (f *fakeTransport) Claim(context.Context, Credential) (CheckinResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claims++
	return f.claim, f.claimErr
}

func (f *fakeTransport) Snapshot(context.Context, Credential) (QuotaSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snapshots++
	if f.snapErr != nil {
		return QuotaSnapshot{}, f.snapErr
	}
	return f.snap, nil
}

func (f *fakeTransport) claimCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.claims
}

func (f *fakeTransport) statusCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.statuses
}

func shanghaiTime(t *testing.T, year int, month time.Month, day, hour, min int) time.Time {
	t.Helper()
	return time.Date(year, month, day, hour, min, 0, 0, shanghaiLocation())
}

func TestCheckinWindowUsesShanghaiDay(t *testing.T) {
	loc := shanghaiLocation()
	// Host in PST would see 2026-12-30 08:00 as "yesterday"; UTC+8 says 2026-12-31.
	now := time.Date(2026, 12, 30, 16, 30, 0, 0, time.UTC) // 2026-12-31 00:30 SH
	if got := businessDay(now, loc); got != "2026-12-31" {
		t.Fatalf("business day: want 2026-12-31 got %s", got)
	}
	start, end := checkinWindow(now, 9, 0, loc)
	if !start.Equal(shanghaiTime(t, 2026, 12, 31, 6, 0)) {
		t.Fatalf("window start: %v", start)
	}
	if !end.Equal(shanghaiTime(t, 2026, 12, 31, 12, 0)) {
		t.Fatalf("window end: %v", end)
	}
	if end.Sub(start) != 6*time.Hour {
		t.Fatalf("window must be ±3h, got %v", end.Sub(start))
	}
}

func TestPlanSlotsStaggeredInsideWindow(t *testing.T) {
	loc := shanghaiLocation()
	now := shanghaiTime(t, 2026, 12, 31, 8, 0)
	_, end := checkinWindow(now, 9, 0, loc)
	ids := []string{"a", "b", "c", "d", "e", "f"}
	mid := func(n int64) int64 { return n / 2 }
	slots := planSlots(ids, now, shanghaiTime(t, 2026, 12, 31, 6, 0), end, mid)
	if len(slots) != len(ids) {
		t.Fatalf("expected %d slots, got %d", len(ids), len(slots))
	}
	seen := map[string]bool{}
	prev := now
	for i, s := range slots {
		if s.At.Before(now) || s.At.After(end) {
			t.Fatalf("slot %d outside window: %v", i, s.At)
		}
		if s.At.Before(prev) {
			t.Fatalf("slots must be chronological and staggered: %v before %v", s.At, prev)
		}
		if i > 0 && s.At.Sub(prev) < time.Second {
			t.Fatalf("consecutive slots must be at least 1s apart: %v vs %v", s.At, prev)
		}
		prev = s.At
		seen[s.AuthID] = true
	}
	for _, id := range ids {
		if !seen[id] {
			t.Fatalf("account %s missing from plan", id)
		}
	}
}

func TestPlanSlotsNoCatchUpAfterWindow(t *testing.T) {
	loc := shanghaiLocation()
	now := shanghaiTime(t, 2026, 12, 31, 12, 30) // after 12:00 window end
	start, end := checkinWindow(now, 9, 0, loc)
	if slots := planSlots([]string{"a"}, now, start, end, func(int64) int64 { return 0 }); slots != nil {
		t.Fatalf("a missed window must never be backfilled: %+v", slots)
	}
}

func newSchedulerService(t *testing.T, transport CheckinTransport) (*Service, *fakeHost) {
	t.Helper()
	svc := New()
	svc.newTransport = transport
	svc.SetConfigPath(t.TempDir() + "/config.json")
	host := newFakeHost()
	credA := testCredential()
	credA.UID = "uid-a"
	credB := testCredential()
	credB.UID = "uid-b"
	credB.Site = SiteOverseas
	credB.BaseURL = "https://aiwork.dtagi.ai"
	credB.RouterBaseURL = "https://aiwork-api.dtagi.ai/v1"
	host.addAuth("idx-a", "a.json", credA)
	host.addAuth("idx-b", "b.json", credB)
	return svc, host
}

func TestSchedulerSubmitsOncePerBusinessDay(t *testing.T) {
	transport := &fakeTransport{claim: CheckinResult{Awarded: 5}}
	svc, host := newSchedulerService(t, transport)
	defer svc.Close()

	now := shanghaiTime(t, 2026, 12, 31, 8, 0)
	if err := svc.runSchedulerTick(context.Background(), host.call, now); err != nil {
		t.Fatalf("tick 1: %v", err)
	}
	if got := transport.claimCount(); got > 2 {
		t.Fatalf("tick 1 submitted too many claims: %d", got)
	}
	// Within the window but late enough that every planned slot is due.
	late := shanghaiTime(t, 2026, 12, 31, 11, 59)
	if err := svc.runSchedulerTick(context.Background(), host.call, late); err != nil {
		t.Fatalf("tick 2: %v", err)
	}
	// Only the CN account is eligible: the Overseas site has no check-in.
	if got := transport.claimCount(); got != 1 {
		t.Fatalf("expected exactly 1 claim (CN only), got %d", got)
	}
	state := svc.loadSchedulerState()
	if len(state.Handled) != 1 {
		t.Fatalf("expected 1 handled record, got %+v", state.Handled)
	}
	for id, rec := range state.Handled {
		if rec.Result != "done" || rec.WindowDay != "2026-12-31" || rec.SubmissionDay != "2026-12-31" {
			t.Fatalf("unexpected record for %s: %+v", id, rec)
		}
	}
	// Another tick on the same day must not resubmit.
	if err := svc.runSchedulerTick(context.Background(), host.call, late); err != nil {
		t.Fatalf("tick 3: %v", err)
	}
	if got := transport.claimCount(); got != 1 {
		t.Fatalf("same-day retry must be blocked, claims=%d", got)
	}
}

func TestSchedulerNextDayResets(t *testing.T) {
	transport := &fakeTransport{claim: CheckinResult{}}
	svc, host := newSchedulerService(t, transport)
	defer svc.Close()
	// Plan in the morning; every slot is due by 11:45 (window closes 12:00).
	for _, day := range []struct {
		y int
		m time.Month
		d int
	}{{2026, 12, 31}, {2027, 1, 1}} {
		if err := svc.runSchedulerTick(context.Background(), host.call, shanghaiTime(t, day.y, day.m, day.d, 8, 0)); err != nil {
			t.Fatal(err)
		}
		if err := svc.runSchedulerTick(context.Background(), host.call, shanghaiTime(t, day.y, day.m, day.d, 11, 45)); err != nil {
			t.Fatal(err)
		}
	}
	first := 1
	after := transport.claimCount()
	if after <= first {
		t.Fatalf("a new business day must allow a fresh claim, before=%d after=%d", first, after)
	}
	state := svc.loadSchedulerState()
	if state.PlanDay != "2027-01-01" {
		t.Fatalf("plan day not reset: %+v", state)
	}
}

func TestUncertainSubmissionBlocksSameDayRetry(t *testing.T) {
	transport := &fakeTransport{claimErr: failure("upstream_timeout", "AiWork check-in response timed out", 504)}
	svc, host := newSchedulerService(t, transport)
	defer svc.Close()
	if err := svc.runSchedulerTick(context.Background(), host.call, shanghaiTime(t, 2026, 12, 31, 8, 0)); err != nil {
		t.Fatal(err)
	}
	late := shanghaiTime(t, 2026, 12, 31, 11, 45)
	if err := svc.runSchedulerTick(context.Background(), host.call, late); err != nil {
		t.Fatal(err)
	}
	if got := transport.claimCount(); got != 1 {
		t.Fatalf("expected 1 claim attempt (CN only), got %d", got)
	}
	state := svc.loadSchedulerState()
	for id, rec := range state.Handled {
		if rec.Result != "uncertain" || !rec.Uncertain || rec.SubmissionDay != "2026-12-31" {
			t.Fatalf("expected uncertain record for %s, got %+v", id, rec)
		}
	}
	// A later tick in the same day/window must not retry these accounts.
	retry := shanghaiTime(t, 2026, 12, 31, 11, 50)
	if err := svc.runSchedulerTick(context.Background(), host.call, retry); err != nil {
		t.Fatal(err)
	}
	if got := transport.claimCount(); got != 1 {
		t.Fatalf("uncertain submissions must never be retried the same day, claims=%d", got)
	}
}

func TestRateLimitedClaimIsNotSuccess(t *testing.T) {
	transport := &fakeTransport{claimErr: failure("checkin_rate_limited", "device rate limited", 429)}
	svc, host := newSchedulerService(t, transport)
	defer svc.Close()
	late := shanghaiTime(t, 2026, 12, 31, 11, 59)
	if err := svc.runSchedulerTick(context.Background(), host.call, late); err != nil {
		t.Fatal(err)
	}
	for id, rec := range svc.loadSchedulerState().Handled {
		if rec.Result != "rate_limited" || rec.Uncertain {
			t.Fatalf("rate limit must be recorded as failure for %s: %+v", id, rec)
		}
	}
}

func TestAlreadyCheckedInSkipsClaim(t *testing.T) {
	transport := &fakeTransport{status: CheckinStatus{CheckedIn: true}}
	svc, _ := newSchedulerService(t, transport)
	defer svc.Close()
	cred := testCredential()
	rec := svc.submitCheckin(context.Background(), cred, "2026-12-31", shanghaiTime(t, 2026, 12, 31, 9, 0))
	if rec.Result != "already" {
		t.Fatalf("expected already, got %+v", rec)
	}
	if transport.claimCount() != 0 {
		t.Fatal("an already checked-in account must not call Claim")
	}
	if rec.SubmissionDay != "" {
		t.Fatal("no claim was submitted, so no submission day should be recorded")
	}
}

func TestStatusProbeFailureDoesNotBlockClaim(t *testing.T) {
	transport := &fakeTransport{
		statusErr: failure("probe_failed", "status probe failed transiently", 502),
		claim:     CheckinResult{},
	}
	svc := New()
	svc.newTransport = transport
	defer svc.Close()
	cred := testCredential()
	rec := svc.submitCheckin(context.Background(), cred, "2026-12-31", shanghaiTime(t, 2026, 12, 31, 9, 0))
	if rec.Result != "done" || transport.claimCount() != 1 {
		t.Fatalf("a failed status pre-check must not block the claim: %+v claims=%d", rec, transport.claimCount())
	}
	if transport.snapshots != 1 {
		t.Fatalf("a successful claim must refresh the quota snapshot, snapshots=%d", transport.snapshots)
	}
}

func TestUnverifiedTransportIsNotUncertain(t *testing.T) {
	// The ACP transport is unverified (T0-2): claiming must fail loudly with
	// 501 and must not be recorded as an uncertain submission.
	svc := New()
	svc.newTransport = acpTransport()
	defer svc.Close()
	cred := testCredential()
	rec := svc.submitCheckin(context.Background(), cred, "2026-12-31", shanghaiTime(t, 2026, 12, 31, 9, 0))
	if rec.Result != "failed" || rec.Uncertain {
		t.Fatalf("unverified transport must be a plain failure: %+v", rec)
	}
	if rec.Message == "" {
		t.Fatal("failure must carry an explanatory message")
	}
}

func TestSchedulerSkipsOverseasAccounts(t *testing.T) {
	transport := &fakeTransport{claim: CheckinResult{Awarded: 5}}
	svc, host := newSchedulerService(t, transport)
	defer svc.Close()

	now := shanghaiTime(t, 2026, 12, 31, 8, 0)
	if err := svc.runSchedulerTick(context.Background(), host.call, now); err != nil {
		t.Fatal(err)
	}
	late := shanghaiTime(t, 2026, 12, 31, 11, 59)
	if err := svc.runSchedulerTick(context.Background(), host.call, late); err != nil {
		t.Fatal(err)
	}
	cn := testCredential()
	cn.UID = "uid-a"
	ov := testCredential()
	ov.UID = "uid-b"
	ov.Site = SiteOverseas
	state := svc.loadSchedulerState()
	if _, ok := state.Handled[ov.ID()]; ok {
		t.Fatalf("Overseas account must never be scheduled or claimed: %+v", state.Handled)
	}
	if _, ok := state.Plan[ov.ID()]; ok {
		t.Fatalf("Overseas account must never get a plan slot: %+v", state.Plan)
	}
	if len(state.Handled) != 1 || state.Handled[cn.ID()].Result != "done" {
		t.Fatalf("CN account must still be handled: %+v", state.Handled)
	}
	if transport.claimCount() != 1 {
		t.Fatalf("expected only the CN claim, got %d", transport.claimCount())
	}
}

func TestSubmitCheckinRejectsUnsupportedSite(t *testing.T) {
	transport := &fakeTransport{claim: CheckinResult{Awarded: 5}}
	svc := New()
	svc.newTransport = transport
	defer svc.Close()
	cred := testCredential()
	cred.Site = SiteOverseas
	cred.BaseURL = "https://aiwork.dtagi.ai"
	cred.RouterBaseURL = "https://aiwork-api.dtagi.ai/v1"
	rec := svc.submitCheckin(context.Background(), cred, "2026-12-31", shanghaiTime(t, 2026, 12, 31, 9, 0))
	if rec.Result != "unsupported" || rec.SubmissionDay != "" {
		t.Fatalf("overseas submitCheckin must short-circuit as unsupported: %+v", rec)
	}
	if transport.claimCount() != 0 || transport.statusCount() != 0 {
		t.Fatalf("unsupported site must not reach the transport: claims=%d status=%d", transport.claimCount(), transport.statusCount())
	}
}

func TestSchedulerSkipsExpiredCredentials(t *testing.T) {
	transport := &fakeTransport{claim: CheckinResult{Awarded: 5}}
	svc, host := newSchedulerService(t, transport)
	defer svc.Close()

	// Expire the CN credential before the scheduling moment. addAuth takes
	// the host lock itself, so it must not be called under host.mu.
	expired := testCredential()
	expired.UID = "uid-a"
	expired.Auth.ExpiresAt = "2026-12-30T00:00:00Z"
	host.addAuth("idx-a", "a.json", expired)

	now := shanghaiTime(t, 2026, 12, 31, 9, 30)
	if err := svc.runSchedulerTick(context.Background(), host.call, now); err != nil {
		t.Fatal(err)
	}
	state := svc.loadSchedulerState()
	cn := testCredential()
	cn.UID = "uid-a"
	if _, ok := state.Plan[cn.ID()]; ok {
		t.Fatalf("expired credential must not get a plan slot: %+v", state.Plan)
	}
	if _, ok := state.Handled[cn.ID()]; ok {
		t.Fatalf("expired credential must not be claimed: %+v", state.Handled)
	}
	if transport.claimCount() != 0 {
		t.Fatalf("expired credential must not reach the transport, claims=%d", transport.claimCount())
	}
}

func TestSubmitCheckinExpiredTokenFailsFast(t *testing.T) {
	transport := &fakeTransport{claim: CheckinResult{Awarded: 5}}
	svc := New()
	svc.newTransport = transport
	defer svc.Close()
	cred := testCredential()
	cred.Auth.ExpiresAt = "2026-12-30T00:00:00Z"
	rec := svc.submitCheckin(context.Background(), cred, "2026-12-31", shanghaiTime(t, 2026, 12, 31, 9, 0))
	if rec.Result != "failed" || rec.SubmissionDay != "" {
		t.Fatalf("expired submitCheckin must fail fast without persisting: %+v", rec)
	}
	if !strings.Contains(rec.Message, "过期") {
		t.Fatalf("expected actionable expiry message, got %q", rec.Message)
	}
	if transport.claimCount() != 0 || transport.statusCount() != 0 {
		t.Fatalf("expired credential must not reach the transport: claims=%d status=%d", transport.claimCount(), transport.statusCount())
	}
}
