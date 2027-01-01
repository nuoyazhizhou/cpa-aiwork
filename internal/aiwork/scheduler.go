package aiwork

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	shanghaiTZ            = "Asia/Shanghai"
	checkinJitter         = 3 * time.Hour
	schedulerTickInterval = 30 * time.Second
)

// shanghaiLocation returns Asia/Shanghai. On Windows hosts without tzdata the
// lookup can fail; Asia/Shanghai has no DST so a fixed UTC+8 zone is exact.
func shanghaiLocation() *time.Location {
	if loc, err := time.LoadLocation(shanghaiTZ); err == nil {
		return loc
	}
	return time.FixedZone("CST", 8*3600)
}

// businessDay returns the Asia/Shanghai date (YYYY-MM-DD) for now.
func businessDay(now time.Time, loc *time.Location) string {
	return now.In(loc).Format("2006-01-02")
}

// checkinWindow returns the execution window for the UTC+8 business day that
// contains now: [anchor-3h, anchor+3h] where anchor is HH:MM on that day in loc.
func checkinWindow(now time.Time, anchorHour, anchorMinute int, loc *time.Location) (start, end time.Time) {
	local := now.In(loc)
	anchor := time.Date(local.Year(), local.Month(), local.Day(), anchorHour, anchorMinute, 0, 0, loc)
	return anchor.Add(-checkinJitter), anchor.Add(checkinJitter)
}

// scheduledSlot is one account's planned execution time.
type scheduledSlot struct {
	AuthID string
	At     time.Time
}

// randSource returns a uniform integer in [0, upperBound). Injectable for tests.
type randSource func(upperBound int64) int64

func cryptoRandIntn(upperBound int64) int64 {
	if upperBound <= 1 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(upperBound))
	if err != nil {
		return 0
	}
	return n.Int64()
}

// planSlots assigns each account a staggered random execution time inside the
// remaining part of [start, end]. It implements the cpa-workbuddy strategy:
// shuffle accounts, split the remaining window into equal segments, pick a
// uniform instant inside the middle 50% of each segment, and keep consecutive
// accounts 1s-60s apart. Accounts whose turn already passed are excluded by the
// caller (now > end yields no slots: a missed window is never backfilled).
func planSlots(ids []string, now, start, end time.Time, intn randSource) []scheduledSlot {
	if len(ids) == 0 {
		return nil
	}
	if !now.Before(end) {
		return nil
	}
	order := make([]string, len(ids))
	copy(order, ids)
	for i := len(order) - 1; i > 0; i-- {
		j := int(intn(int64(i + 1)))
		order[i], order[j] = order[j], order[i]
	}
	from := now
	if from.Before(start) {
		from = start
	}
	if !from.Before(end) {
		return nil
	}
	span := end.Sub(from)
	seg := span / time.Duration(len(order))
	if seg <= 0 {
		seg = time.Nanosecond
	}
	slots := make([]scheduledSlot, 0, len(order))
	var prev time.Time
	for i, id := range order {
		segStart := from.Add(time.Duration(i) * seg)
		midStart := segStart.Add(seg / 4)
		width := int64(seg / 2)
		at := midStart
		if width > 0 {
			at = midStart.Add(time.Duration(intn(width)))
		}
		if !prev.IsZero() {
			gap := time.Second + time.Duration(intn(60))*time.Second
			if at.Before(prev.Add(gap)) {
				at = prev.Add(gap)
			}
		}
		if at.After(end) {
			at = end
		}
		if i > 0 && at.Before(prev) {
			at = prev
		}
		slots = append(slots, scheduledSlot{AuthID: id, At: at})
		prev = at
	}
	return slots
}

// checkinRecord is the per-account daily state persisted to scheduler.json.
type checkinRecord struct {
	WindowDay     string `json:"window_day"`
	SubmissionDay string `json:"submission_day,omitempty"`
	Uncertain     bool   `json:"uncertain,omitempty"`
	Result        string `json:"result,omitempty"` // done | already | uncertain | rate_limited | failed
	Message       string `json:"message,omitempty"`
	At            string `json:"at,omitempty"`
}

// schedulerState is the persisted scheduler state. Handled is keyed by the
// account identity id (aiwork-<hash>) and, together with Plan, guarantees an
// account never submits Claim twice in one UTC+8 business day.
type schedulerState struct {
	Handled   map[string]checkinRecord `json:"handled"`
	PlanDay   string                   `json:"plan_day,omitempty"`
	Plan      map[string]string        `json:"plan,omitempty"` // auth id -> RFC3339 execution time
	LastRunAt string                   `json:"last_run_at,omitempty"`
}

func newSchedulerState() *schedulerState {
	return &schedulerState{Handled: map[string]checkinRecord{}, Plan: map[string]string{}}
}

func (st *schedulerState) handledOn(id, day string) bool {
	rec, ok := st.Handled[id]
	return ok && rec.WindowDay == day
}

// resetIfNewDay drops stale plan entries from previous business days.
func (st *schedulerState) resetIfNewDay(day string) {
	if st.PlanDay != day {
		st.PlanDay = day
		st.Plan = map[string]string{}
	}
	if st.Handled == nil {
		st.Handled = map[string]checkinRecord{}
	}
}

// schedulerStatePath resolves data/cpa-aiwork/scheduler.json next to the config file.
func (s *Service) schedulerStatePath() string {
	s.cfgMu.RLock()
	cfgPath := s.configPath
	s.cfgMu.RUnlock()
	if strings.TrimSpace(cfgPath) != "" {
		return filepath.Join(filepath.Dir(cfgPath), "scheduler.json")
	}
	return filepath.Join("data", "cpa-aiwork", "scheduler.json")
}

func (s *Service) loadSchedulerState() *schedulerState {
	raw, err := os.ReadFile(s.schedulerStatePath())
	if err != nil {
		return newSchedulerState()
	}
	st := newSchedulerState()
	if json.Unmarshal(raw, st) != nil {
		return newSchedulerState()
	}
	if st.Handled == nil {
		st.Handled = map[string]checkinRecord{}
	}
	if st.Plan == nil {
		st.Plan = map[string]string{}
	}
	return st
}

func (s *Service) saveSchedulerState(st *schedulerState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.schedulerStatePath(), raw, 0o600)
}

// hostAuthEntry mirrors one entry of the CPA host.auth.list result.
type hostAuthEntry struct {
	ID        string `json:"id,omitempty"`
	AuthIndex string `json:"auth_index,omitempty"`
	Name      string `json:"name"`
	Type      string `json:"type,omitempty"`
	Provider  string `json:"provider,omitempty"`
	Label     string `json:"label,omitempty"`
	Status    string `json:"status,omitempty"`
	Disabled  bool   `json:"disabled,omitempty"`
}

func (e hostAuthEntry) isAiWork() bool {
	return e.Provider == Provider || e.Type == Provider
}

func hostAuthList(call func(string, []byte) ([]byte, error)) ([]hostAuthEntry, error) {
	var result struct {
		Files []hostAuthEntry `json:"files"`
	}
	if err := hostRPC(call, "host.auth.list", map[string]any{}, &result); err != nil {
		return nil, err
	}
	out := make([]hostAuthEntry, 0, len(result.Files))
	for _, entry := range result.Files {
		if entry.isAiWork() {
			out = append(out, entry)
		}
	}
	return out, nil
}

// hostAuthLoad loads one credential from the CPA host by auth_index.
func hostAuthLoad(call func(string, []byte) ([]byte, error), authIndex string) (Credential, error) {
	var result struct {
		AuthIndex string          `json:"auth_index"`
		Name      string          `json:"name"`
		Path      string          `json:"path"`
		JSON      json.RawMessage `json:"json"`
	}
	if err := hostRPC(call, "host.auth.get", map[string]string{"auth_index": authIndex}, &result); err != nil {
		return Credential{}, err
	}
	cred, handled, err := credentialFromJSON(result.JSON)
	if err != nil {
		return Credential{}, err
	}
	if !handled {
		return Credential{}, failure("invalid_credentials", "host auth entry is not an AiWork credential", 400)
	}
	return cred, nil
}

// runSchedulerTick performs one scheduler pass: plan slots for the current
// UTC+8 business day, then execute every slot that is due.
func (s *Service) runSchedulerTick(ctx context.Context, call func(string, []byte) ([]byte, error), now time.Time) error {
	cfg := s.Config()
	if !cfg.AutoCheckinEnabled {
		return nil
	}
	ctx = withHostCall(ctx, call)
	loc := shanghaiLocation()
	hour, minute, err := parseClockHHMM(cfg.AutoCheckinTime)
	if err != nil {
		return err
	}
	start, end := checkinWindow(now, hour, minute, loc)
	if !now.Before(end) {
		return nil // window closed for today: never backfill
	}
	day := businessDay(now, loc)

	st := s.loadSchedulerState()
	st.resetIfNewDay(day)

	entries, err := hostAuthList(call)
	if err != nil {
		return err
	}
	creds := make(map[string]Credential, len(entries))
	for _, entry := range entries {
		if entry.Disabled {
			continue
		}
		cred, loadErr := hostAuthLoad(call, entry.AuthIndex)
		if loadErr != nil {
			continue
		}
		if cred.Disabled || st.handledOn(cred.ID(), day) {
			continue
		}
		if site, ok := cred.SiteConfig(); ok && s.desktopOwnsCredential(cred, site) {
			continue
		}
		// Sites without a check-in feature (Overseas) are never planned.
		if !CheckinSupported(cred.Site) {
			continue
		}
		// Credentials with an expired access token cannot check in; scheduling
		// them would only burn requests and record noise failures.
		if credentialExpired(cred, now) {
			continue
		}
		creds[cred.ID()] = cred
	}

	// Drop plan entries for accounts that disappeared or were disabled.
	for id := range st.Plan {
		if _, ok := creds[id]; !ok {
			delete(st.Plan, id)
		}
	}
	// Plan any account that has no slot yet.
	var unplanned []string
	for id := range creds {
		if _, ok := st.Plan[id]; !ok {
			unplanned = append(unplanned, id)
		}
	}
	if len(unplanned) > 0 {
		for _, slot := range planSlots(unplanned, now, start, end, cryptoRandIntn) {
			st.Plan[slot.AuthID] = slot.At.UTC().Format(time.RFC3339)
		}
	}

	// Execute due slots in chronological order.
	due := make([]scheduledSlot, 0, len(st.Plan))
	for id, rawAt := range st.Plan {
		at, parseErr := time.Parse(time.RFC3339, rawAt)
		if parseErr != nil {
			delete(st.Plan, id)
			continue
		}
		if !at.After(now) {
			due = append(due, scheduledSlot{AuthID: id, At: at})
		}
	}
	sortSlots(due)
	for _, slot := range due {
		cred, ok := creds[slot.AuthID]
		if !ok {
			delete(st.Plan, slot.AuthID)
			continue
		}
		rec := s.submitCheckin(ctx, cred, day, now)
		st.Handled[slot.AuthID] = rec
		delete(st.Plan, slot.AuthID)
	}
	st.LastRunAt = now.UTC().Format(time.RFC3339)
	return s.saveSchedulerState(st)
}

func sortSlots(slots []scheduledSlot) {
	for i := 1; i < len(slots); i++ {
		for j := i; j > 0 && slots[j].At.Before(slots[j-1].At); j-- {
			slots[j], slots[j-1] = slots[j-1], slots[j]
		}
	}
}

// submitCheckin runs one account's check-in with all idempotency guards:
//   - status pre-check: a checked-in account is recorded as already (no claim);
//     a failed pre-check never blocks the claim (avoids missing the day);
//   - single-flight per account so manual and scheduled runs never race;
//   - uncertain submission (timeout/5xx/disconnect) is recorded as uncertain
//     and never retried automatically on the same day;
//   - after a successful claim the quota snapshot is refreshed.
func (s *Service) submitCheckin(ctx context.Context, cred Credential, day string, now time.Time) checkinRecord {
	rec := checkinRecord{WindowDay: day, At: now.UTC().Format(time.RFC3339)}
	if !CheckinSupported(cred.Site) {
		rec.Result = "unsupported"
		rec.Message = checkinUnsupportedMessage
		return rec
	}
	if credentialExpired(cred, now) {
		// Fail fast with actionable guidance instead of a raw upstream 401;
		// the record is not persisted (no SubmissionDay) so a later renew
		// followed by another attempt still works the same day.
		rec.Result = "failed"
		rec.Message = "访问令牌已过期，请先续期或重新登录后再签到"
		return rec
	}
	transport := s.transportFor()

	gate := s.checkinGateFor(cred.ID())
	select {
	case gate <- struct{}{}:
		defer func() { <-gate }()
	default:
		rec.Result = "skipped"
		rec.Message = "another check-in for this account is already running"
		return rec
	}

	if status, err := transport.Status(ctx, cred); err == nil && status.CheckedIn {
		rec.Result = "already"
		rec.Message = "already checked in today"
		s.recordDailyStatus(cred.ID(), dailyCheckinStatus{Day: day, Outcome: "already", Message: rec.Message, At: rec.At})
		return rec
	}

	// The claim is about to be submitted: record the submission day on every
	// path from here on, so an uncertain outcome also blocks a retry.
	rec.SubmissionDay = day
	result, err := transport.Claim(ctx, cred)
	if err != nil {
		if uncertainError(err) {
			rec.Result = "uncertain"
			rec.Uncertain = true
			rec.Message = asError(err).Message
			s.recordDailyStatus(cred.ID(), dailyCheckinStatus{Day: day, Outcome: "uncertain", Message: rec.Message, At: rec.At, Uncertain: true})
			return rec
		}
		detail := asError(err)
		rec.Result = "failed"
		if detail.Code == "checkin_rate_limited" {
			rec.Result = "rate_limited"
		}
		rec.Message = detail.Message
		s.recordDailyStatus(cred.ID(), dailyCheckinStatus{Day: day, Outcome: rec.Result, Message: rec.Message, At: rec.At})
		return rec
	}
	if result.Uncertain {
		rec.Result = "uncertain"
		rec.Uncertain = true
		rec.Message = result.Message
		s.recordDailyStatus(cred.ID(), dailyCheckinStatus{Day: day, Outcome: "uncertain", Message: rec.Message, At: rec.At, Uncertain: true})
		return rec
	}
	if result.AlreadyCheckedIn {
		rec.Result = "already"
		rec.Message = result.Message
		s.recordDailyStatus(cred.ID(), dailyCheckinStatus{Day: day, Outcome: "already", Message: rec.Message, At: rec.At})
		return rec
	}
	rec.Result = "done"
	rec.Message = result.Message
	s.recordDailyStatus(cred.ID(), dailyCheckinStatus{Day: day, Outcome: "done", Credit: result.Awarded, Message: rec.Message, At: rec.At})
	// Refresh the quota snapshot so the dashboard reflects awarded credits.
	_, _ = transport.Snapshot(ctx, cred)
	return rec
}

// uncertainError reports whether a Claim error leaves the outcome unknown.
// 501 (unverified transport) means the request was never sent, so it is not
// uncertain; 408, 502, 504 and other 5xx mean it may have been applied.
func uncertainError(err error) bool {
	detail := asError(err)
	if detail == nil {
		return false
	}
	switch detail.HTTPStatus {
	case 408, 502, 504:
		return true
	case 501:
		return false
	}
	return detail.HTTPStatus >= 500 && detail.HTTPStatus < 600
}

func (s *Service) checkinGateFor(id string) chan struct{} {
	s.schedMu.Lock()
	defer s.schedMu.Unlock()
	if s.checkinGates == nil {
		s.checkinGates = make(map[string]chan struct{})
	}
	gate, ok := s.checkinGates[id]
	if !ok {
		gate = make(chan struct{}, 1)
		s.checkinGates[id] = gate
	}
	return gate
}

// EnsureScheduler starts the background scheduler loop once.
func (s *Service) EnsureScheduler(call func(string, []byte) ([]byte, error)) {
	s.schedOnce.Do(func() {
		ctx, cancel := context.WithCancel(context.Background())
		s.schedCancel = cancel
		s.schedWake = make(chan struct{}, 1)
		go func() {
			ticker := time.NewTicker(schedulerTickInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				case <-s.schedWake:
				}
				tickCtx, tickCancel := context.WithTimeout(ctx, 2*time.Minute)
				_ = s.runSchedulerTick(tickCtx, call, timeNow())
				tickCancel()
			}
		}()
	})
}

// wakeScheduler nudges the loop (config change, manual check-in).
func (s *Service) wakeScheduler() {
	if s.schedWake == nil {
		return
	}
	select {
	case s.schedWake <- struct{}{}:
	default:
	}
}

// stopScheduler stops the background loop.
func (s *Service) stopScheduler() {
	if s.schedCancel != nil {
		s.schedCancel()
	}
}
