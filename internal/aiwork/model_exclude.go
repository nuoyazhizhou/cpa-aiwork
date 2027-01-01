package aiwork

import (
	"path"
	"strings"
)

// parseExcludeModelPatterns splits the comma-separated exclude_models setting
// into normalized lowercase patterns. Empty entries are ignored.
func parseExcludeModelPatterns(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\t'
	})
	out := make([]string, 0, len(fields))
	for _, field := range fields {
		pattern := strings.ToLower(strings.TrimSpace(field))
		if pattern != "" {
			out = append(out, pattern)
		}
	}
	return out
}

// matchesExcludeModelPattern reports whether a lowercase model identifier
// matches one of the lowercase patterns (exact or * wildcard).
func matchesExcludeModelPattern(lower string, patterns []string) bool {
	for _, pattern := range patterns {
		if pattern == lower {
			return true
		}
		if strings.ContainsAny(pattern, "*?[") {
			if ok, err := path.Match(pattern, lower); err == nil && ok {
				return true
			}
		}
	}
	return false
}

// isModelExcluded checks both the raw catalog ID and the prefixed ID so that
// exclude_models works regardless of whether prefixes are enabled.
func isModelExcluded(rawID, prefix string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(rawID))
	prefixed := strings.ToLower(prefix) + lower
	return matchesExcludeModelPattern(lower, patterns) || (prefixed != lower && matchesExcludeModelPattern(prefixed, patterns))
}
