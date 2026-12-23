package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/config"
)

const fixture = "../config/testdata/valid.yaml"

func runConfig(t *testing.T, role string, args ...string) (int, string, string) {
	t.Helper()

	// The result must not depend on the invoking environment.
	t.Setenv(config.EnvVariable, "")

	for _, o := range config.Overrides() {
		if o.Env != "" {
			t.Setenv(o.Env, "")
		}
	}

	var called bool

	root := newTestRoot(t, nil, &called)
	AddConfigCommands(root, role)

	var stdout, stderr bytes.Buffer

	code := Run(root, args, &stdout, &stderr)

	if called {
		t.Fatal("config command started the service")
	}

	return code, stdout.String(), stderr.String()
}

func TestConfigCheckValid(t *testing.T) {
	code, out, _ := runConfig(t, "receive", "config", "check", "--config", fixture)
	if code != ExitOK || !strings.Contains(out, "configuration valid ("+config.CandidateNotice+"); findings: 0") {
		t.Fatalf("code %d out %q", code, out)
	}
}

func TestConfigCheckInvalid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(path, []byte("logging.format: xml\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, _ := runConfig(t, "receive", "config", "check", "--config", path)
	if code != ExitFailure || !strings.Contains(out, "error: bad.yaml:1:17: invalid_value at logging.format") ||
		!strings.Contains(out, "configuration invalid") {
		t.Fatalf("code %d out %q", code, out)
	}

	code, out, _ = runConfig(t, "receive", "config", "check", "--json", "--config", path)

	var res config.JSONOutput
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != ExitFailure || res.Valid || len(res.Diagnostics) == 0 {
		t.Fatalf("json code %d: %v %q", code, err, out)
	}
}

func TestConfigShowRoleView(t *testing.T) {
	code, out, _ := runConfig(t, "deliver", "config", "show", "--config", fixture, "--provenance")
	if code != ExitOK || !strings.Contains(out, "view: deliver") || !strings.Contains(out, "smtp.ehlo_name") ||
		strings.Contains(out, "smtpd.max_connections") || !strings.Contains(out, "file valid.yaml:") {
		t.Fatalf("code %d out %q", code, out)
	}

	code, out, _ = runConfig(t, "queue", "config", "show", "--config", fixture, "core.instances", "mx.Kunde.example", "queue.store")
	if code != ExitOK || !strings.Contains(out, "queue.store/queue.type = \"file\"") {
		t.Fatalf("prefix: code %d out %q", code, out)
	}

	for l := range strings.Lines(out) {
		if l[0] != '#' && !strings.HasPrefix(l, "core.instances/mx.Kunde.example/queue.store/") {
			t.Errorf("outside the prefix: %s", l)
		}
	}
}

func TestConfigShowUnknownPrefixIsUsageError(t *testing.T) {
	code, _, errOut := runConfig(t, "receive", "config", "show", "--config", fixture, "queue.store")
	if code != ExitUsage || !strings.Contains(errOut, "no value of this role's view below queue.store") {
		t.Fatalf("code %d err %q", code, errOut)
	}
}

func TestConfigUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"config", "check", "extra"},
		{"config", "check", "--unknown"},
	} {
		if code, _, _ := runConfig(t, "receive", args...); code != ExitUsage {
			t.Errorf("%v: code %d", args, code)
		}
	}
}

func TestConfigUnreadableFile(t *testing.T) {
	code, out, _ := runConfig(t, "queue", "config", "check", "--config", filepath.Join(t.TempDir(), "missing.yaml"))
	if code != ExitFailure || !strings.Contains(out, "file_unreadable") {
		t.Fatalf("code %d out %q", code, out)
	}
}

func TestConfigOverrideOption(t *testing.T) {
	code, out, _ := runConfig(t, "deliver", "config", "show", "--config", fixture, "--log-format", "text", "--provenance", "logging.format")
	if code != ExitOK || !strings.Contains(out, `logging.format = "text"  # reload restart, option --log-format, replaces valid.yaml:3:17`) {
		t.Fatalf("code %d out %q", code, out)
	}

	// An option that is not given changes nothing.
	code, out, _ = runConfig(t, "deliver", "config", "show", "--config", fixture, "logging.format")
	if code != ExitOK || !strings.Contains(out, `logging.format = "json"`) {
		t.Fatalf("code %d out %q", code, out)
	}

	code, out, _ = runConfig(t, "deliver", "config", "check", "--config", fixture, "--log-level", "loud")
	if code != ExitFailure || !strings.Contains(out, "error: option --log-level: invalid_value at logging.level (expected one of") {
		t.Fatalf("code %d out %q", code, out)
	}
}

// The config commands add no run hook, so a root hook still runs and the
// options still apply.
func TestConfigKeepsRootHook(t *testing.T) {
	t.Setenv("SWITCHPOST_LOGGING_FORMAT", "")

	var called, hooked bool

	root := newTestRoot(t, nil, &called)
	root.PersistentPreRunE = func(*cobra.Command, []string) error { hooked = true; return nil }
	AddConfigCommands(root, "receive")

	var stdout, stderr bytes.Buffer

	code := Run(root, []string{"config", "show", "--config", fixture, "--log-format", "text", "logging.format"}, &stdout, &stderr)
	if code != ExitOK || !hooked || !strings.Contains(stdout.String(), `logging.format = "text"`) {
		t.Fatalf("code %d hooked %v out %q", code, hooked, stdout.String())
	}
}

// TestDetailed: the error a caller without the role's stderr gets names
// the first diagnostics by code and path, bounded, never a configured
// value; any other error passes unchanged.
func TestDetailed(t *testing.T) {
	const value = "very-secret-value"

	dir := t.TempDir()
	path := filepath.Join(dir, "broken.yaml")

	src := "core.postmaster: \"" + value + "\"\n"
	for i := range 7 {
		src += fmt.Sprintf("unknown%d.field: %s\n", i, value)
	}

	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := &cobra.Command{}
	cmd.SetErr(io.Discard)

	sf := &ServeFlags{flags: configFlags{path: path, offline: true}}

	_, err := sf.Load(cmd, "queue")
	if err == nil || err.Error() != "configuration invalid" {
		t.Fatalf("load: %v", err)
	}

	text := Detailed(err).Error()
	if !strings.Contains(text, "unknown_module at unknown0.field") || !strings.Contains(text, " more") || strings.Contains(text, value) || !errors.Is(Detailed(err), errInvalidConfig) {
		t.Fatalf("detailed: %q", text)
	}

	if other := errors.New("other"); !errors.Is(Detailed(other), other) || Detailed(other).Error() != "other" {
		t.Fatal("another error changed")
	}
}
