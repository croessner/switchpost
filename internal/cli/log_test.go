package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/config"
)

// TestLogRendering (M16.4): both formats give a time as a number in the unit its name
// says, a line stays one line whatever a peer sends, and bytes that are no text come
// back from base64.
func TestLogRendering(t *testing.T) {
	const peer = "a\nlevel=INFO msg=\"forged\"\t\"quoted\" \x1b[2J ü"

	raw := "\xff\xfe\x00z"

	for unit, want := range map[string]any{"us": 1500500.0, "ms": 1500.5, "s": 1.5005} {
		var b bytes.Buffer

		Logger(&b, "json", "info", unit).Info("m", "took", 1500500*time.Microsecond, "reply", peer, "bytes", raw)

		if n := strings.Count(b.String(), "\n"); n != 1 {
			t.Fatalf("%d lines: %s", n, b.String())
		}

		var v map[string]any
		if err := json.Unmarshal(b.Bytes(), &v); err != nil {
			t.Fatal(err)
		}

		back, err := base64.StdEncoding.DecodeString(v["bytes_base64"].(string))
		if v["took_"+unit] != want || v["reply"] != peer || err != nil || string(back) != raw {
			t.Errorf("%s: %v", unit, v)
		}
	}

	var b bytes.Buffer

	Logger(&b, "text", "info", "ms").Info("m", "took", 20*time.Millisecond, "reply", peer)

	if out := b.String(); strings.Count(out, "\n") != 1 || !strings.Contains(out, "took_ms=20 ") || strings.Contains(out, "\x1b") {
		t.Errorf("text: %q", out)
	}
}

// TestLogFile (M16.4): a role's file is named after instance and role, and a line
// after a rotation starts a new one; a line that cannot be written shows up on
// standard error.
func TestLogFile(t *testing.T) {
	dir := t.TempDir()

	var stderr bytes.Buffer

	cmd := &cobra.Command{}
	cmd.SetErr(&stderr)

	w, err := LogOutput(cmd, config.Config{LogOutput: dir}, "queue", "mx1")
	if err != nil {
		t.Fatal(err)
	}

	f := w.(*logFile)
	path := filepath.Join(dir, "mx1-queue.log")

	say := func(s string) {
		t.Helper()

		f.looked = time.Time{}

		if _, err := io.WriteString(w, s); err != nil {
			t.Fatal(err)
		}
	}

	say("one\n")

	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}

	say("two\n")

	for name, want := range map[string]string{path: "two\n", path + ".1": "one\n"} {
		if b, err := os.ReadFile(name); err != nil || string(b) != want {
			t.Errorf("%s: %q %v", name, b, err)
		}
	}

	if err := f.f.Close(); err != nil {
		t.Fatal(err)
	}

	f.looked = time.Now()

	if _, err := io.WriteString(w, "three\n"); err != nil || !strings.HasSuffix(stderr.String(), "three\n") {
		t.Errorf("unwritable: %v, %q", err, stderr.String())
	}

	if _, err := LogOutput(cmd, config.Config{LogOutput: filepath.Join(dir, "none")}, "queue", ""); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no directory: %v", err)
	}

	if w, err := LogOutput(cmd, config.Config{LogOutput: "stderr"}, "queue", "mx1"); err != nil || w != cmd.ErrOrStderr() {
		t.Errorf("standard error: %v", err)
	}
}
