package config

import (
	"os"
	"strings"
	"testing"
)

// TestMain clears SWITCHPOST_* variables, so no result depends on the
// invoking environment even where a test reads the real one.
func TestMain(m *testing.M) {
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "SWITCHPOST_") {
			_ = os.Unsetenv(name)
		}
	}

	os.Exit(m.Run())
}
