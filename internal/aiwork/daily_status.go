package aiwork

import (
	"sort"
	"strings"
	"time"
)

// dailyCheckinStatus is the dashboard-facing summary of today's check-in for
// one account. Outcome values: done | already | pending | failed | uncertain |
// rate_limited | skipped | unsupported | unknown.
type dailyCheckinStatus struct {
	Day       string  `json:"day,omitempty"`
	Outcome   string  `json:"outcome"`
	Credit    float64 `json:"credit,omitempty"`
	Message   string  `json:"message,omitempty"`
	At        string  `json:"at,omitempty"`
	Uncertain bool    `json:"uncertain,omitempty"`
}

// unsupportedDailyStatus is the synthetic daily status used for accounts on
// sites that have no check-in feature (Overseas). It deliberately overrides any
// persisted probe/claim record so the panel never shows a stale failure.
func unsupportedDailyStatus(day string, now time.Time) dailyCheckinStatus {
	return dailyCheckinStatus{Day: day, Outcome: "unsupported", Message: checkinUnsupportedMessage, At: now.UTC().Format(time.RFC3339)}
}

func dailyStatusCompleted(outcome string) bool {
	return outcome == "done" || outcome == "already" || outcome == "claimed"
}

func (s *Service) recordDailyStatus(id string, st dailyCheckinStatus) {
	if strings.TrimSpace(id) == "" || st.Day == "" || st.Outcome == "" {
		return
	}
	s.dailyMu.Lock()
	if s.dailyStatus == nil {
		s.dailyStatus = make(map[string]dailyCheckinStatus)
	}
	s.dailyStatus[id] = st
	s.dailyMu.Unlock()
}

// recordProbeStatus stores a live Status probe result without downgrading a
// completed check-in recorded earlier today (e.g. "done +5" stays as is).
func (s *Service) recordProbeStatus(id, day string, checkedIn bool, message string, now time.Time) {
	st := dailyCheckinStatus{Day: day, Outcome: "pending", Message: message, At: now.UTC().Format(time.RFC3339)}
	if checkedIn {
		st.Outcome = "already"
		if strings.TrimSpace(st.Message) == "" {
			st.Message = "already checked in today"
		}
	}
	if strings.TrimSpace(st.Message) == "" {
		st.Message = "待签到"
	}
	s.dailyMu.Lock()
	if s.dailyStatus == nil {
		s.dailyStatus = make(map[string]dailyCheckinStatus)
	}
	prev, ok := s.dailyStatus[id]
	if ok && prev.Day == day && dailyStatusCompleted(prev.Outcome) && !checkedIn {
		// A stale/failed probe must never hide a completed check-in.
		s.dailyMu.Unlock()
		return
	}
	if ok && prev.Day == day && dailyStatusCompleted(prev.Outcome) && checkedIn {
		st = prev
		st.Message = firstNonEmpty(prev.Message, st.Message)
		st.At = firstNonEmpty(prev.At, st.At)
	}
	s.dailyStatus[id] = st
	s.dailyMu.Unlock()
}

func (s *Service) lookupDailyStatus(id, day string) (dailyCheckinStatus, bool) {
	s.dailyMu.Lock()
	defer s.dailyMu.Unlock()
	st, ok := s.dailyStatus[id]
	if !ok || st.Day != day {
		return dailyCheckinStatus{}, false
	}
	return st, true
}

// dailyStatusFromRecord maps a persisted scheduler record onto the dashboard
// status shape. Records from another business day are ignored.
func dailyStatusFromRecord(rec checkinRecord, day string) (dailyCheckinStatus, bool) {
	if rec.WindowDay != day && rec.SubmissionDay != day {
		return dailyCheckinStatus{}, false
	}
	outcome := strings.TrimSpace(rec.Result)
	if outcome == "" {
		return dailyCheckinStatus{}, false
	}
	return dailyCheckinStatus{
		Day:       day,
		Outcome:   outcome,
		Message:   rec.Message,
		At:        rec.At,
		Uncertain: rec.Uncertain || outcome == "uncertain",
	}, true
}

// resolveDailyStatus prefers the in-memory (live-probed or just-submitted)
// status, then falls back to today's persisted scheduler record, then pending.
func (s *Service) resolveDailyStatus(id string, st *schedulerState, day string, now time.Time) dailyCheckinStatus {
	if cached, ok := s.lookupDailyStatus(id, day); ok {
		return cached
	}
	if st != nil {
		if rec, ok := st.Handled[id]; ok {
			if status, ok := dailyStatusFromRecord(rec, day); ok {
				return status
			}
		}
	}
	return dailyCheckinStatus{Day: day, Outcome: "pending", Message: "待签到", At: now.UTC().Format(time.RFC3339)}
}

// schedulerView renders the scheduler snapshot consumed by the panel's
// overview strip and configuration tab.
func (s *Service) schedulerView(st *schedulerState, now time.Time) map[string]any {
	cfg := s.Config()
	loc := shanghaiLocation()
	hour, minute, err := parseClockHHMM(cfg.AutoCheckinTime)
	if err != nil {
		hour, minute = 9, 0
	}
	start, end := checkinWindow(now, hour, minute, loc)
	day := businessDay(now, loc)
	plan := map[string]string{}
	if st != nil && st.PlanDay == day {
		for id, at := range st.Plan {
			plan[id] = at
		}
	}
	nextSlot := ""
	if len(plan) > 0 {
		times := make([]string, 0, len(plan))
		for _, at := range plan {
			times = append(times, at)
		}
		sort.Strings(times)
		nextSlot = times[0]
	}
	lastRun := ""
	if st != nil {
		lastRun = st.LastRunAt
	}
	return map[string]any{
		"enabled":       cfg.AutoCheckinEnabled,
		"anchor":        cfg.AutoCheckinTime,
		"timezone":      shanghaiTZ,
		"day":           day,
		"window_start":  start.UTC().Format(time.RFC3339),
		"window_end":    end.UTC().Format(time.RFC3339),
		"in_window":     !now.Before(start) && now.Before(end),
		"last_run_at":   lastRun,
		"plan":          plan,
		"planned_count": len(plan),
		"next_slot_at":  nextSlot,
	}
}

// statusSnapshotView mirrors the legacy /status payload used by the panel.
func (s *Service) statusPayload(pluginVersion string) map[string]any {
	cfg := s.Config()
	return map[string]any{
		"name":           Provider,
		"version":        pluginVersion,
		"abi_version":    1,
		"schema_version": 10,
		"transport":      cfg.CheckinTransport,
		"scheduler": map[string]any{
			"enabled":  cfg.AutoCheckinEnabled,
			"anchor":   cfg.AutoCheckinTime,
			"timezone": shanghaiTZ,
		},
		"desktop_switch":     s.desktopSwitchStatusView(),
		"desktop_token_sync": s.desktopSyncStatusView(),
	}
}
