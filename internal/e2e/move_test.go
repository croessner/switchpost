//go:build e2e && unix

package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestMoveStore (M15.5): with every role stopped the queue moves from PostgreSQL
// to files by the command an operator runs; the instance goes on there, delivers
// what waited, and the store it left refuses to start.
func TestMoveStore(t *testing.T) {
	if os.Getenv("SWITCHPOST_E2E_STORE") != "postgresql" {
		t.Skip("moves from PostgreSQL: contrib/pgtest/run.sh")
	}

	e := start(t)
	bin := build(t)

	e.kill("deliver")

	for _, s := range []string{"one", "two", "three"} {
		expect(t, e.sendTo(t, "user@example.test", s), "250 ")
	}

	old, err := os.ReadFile(e.config)
	if err != nil {
		t.Fatal(err)
	}

	stopRoles(t, e, "receive", "cleanup", "queue")

	files := filepath.Join(e.dir, "files.yaml")
	block := "      queue.type: file\n      queue.directory: \"" + e.dir + "/spool\"\n"

	if err := os.WriteFile(files, []byte(strings.Replace(string(old), e.store.block, block, 1)), 0o600); err != nil {
		t.Fatal(err)
	}

	move := func() (string, error) {
		out, err := exec.Command(filepath.Join(bin, "switchpost-queue"), "move-store", "--from-config", e.config, "--to-config", files, "--instance", "mx1").CombinedOutput()

		return string(out), err
	}

	out, err := move()
	if err != nil || !strings.Contains(out, "jobs: 3 (0 finished), recipients: 3 (3 open, 0 held)") {
		t.Fatalf("move: %v\n%s", err, out)
	}

	if out, err := move(); err == nil || !strings.Contains(out, "moved away already") {
		t.Errorf("moved twice: %v\n%s", err, out)
	}

	left := exec.Command(filepath.Join(bin, "switchpost-queue"), "--config", e.config, "--instance", "mx1")
	if out, err := left.CombinedOutput(); err == nil || !strings.Contains(string(out), "part of a move") {
		t.Errorf("the old store starts: %v\n%s", err, out)
	}

	e.writeConfig(t, strings.Replace(string(old), e.store.block, block, 1))

	for _, r := range []string{"queue", "cleanup", "receive", "deliver"} {
		e.run(bin, r)
	}

	e.lmtp.waitSubjects(t, map[string]bool{"one": true, "two": true, "three": true})

	if n, twice := e.lmtp.subjects(); len(n) != 3 || twice != 0 {
		t.Errorf("delivered %v, %d twice", n, twice)
	}
}

func stopRoles(t *testing.T, e *env, names ...string) {
	t.Helper()

	for _, r := range names {
		if _, err := e.stop(r); err != nil {
			t.Fatal(err)
		}
	}
}
