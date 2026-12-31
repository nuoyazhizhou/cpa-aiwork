package aiwork

import (
	"os"
	"testing"
)

// TestMain isolates every test from the developer's real ~/.agentix state:
// the token write-back resolves its home from CPA_AIWORK_DESKTOP_HOME, so the
// package suite is pointed at a throwaway directory instead of the real one.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "cpa-aiwork-test-home-")
	if err == nil {
		_ = os.Setenv(DesktopHomeEnv, home)
	}
	code := m.Run()
	if home != "" {
		_ = os.RemoveAll(home)
	}
	os.Exit(code)
}
