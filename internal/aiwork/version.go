package aiwork

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var versionFile string

// Version returns the plugin release version embedded from VERSION.
func Version() string {
	return strings.TrimSpace(versionFile)
}
