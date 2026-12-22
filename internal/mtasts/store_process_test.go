package mtasts

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The environment of a writer process: its number and the reference time
// in Unix seconds. It works in the state directory.
const (
	writerEnv      = "SWITCHPOST_TEST_STS_WRITER"
	writerStartEnv = "SWITCHPOST_TEST_STS_START"
)

const (
	writers      = 4
	writerRounds = 150
	sharedLimit  = 3
)

func writerID(writer, round int) string { return fmt.Sprintf("w%dr%d", writer, round) }

// writerFetched spreads the fetch times so that no process always holds
// the newest policy and no two policies share one.
func writerFetched(start time.Time, writer, round int) time.Time {
	return start.Add(time.Duration((round*7%writerRounds)*writers+writer) * time.Second)
}

// TestStoreWriterProcess is the body of a writer process, not a test of
// its own.
func TestStoreWriterProcess(t *testing.T) {
	if os.Getenv(writerEnv) == "" {
		t.Skip("runs as a process of TestStoreProcesses")
	}

	writer, _ := strconv.Atoi(os.Getenv(writerEnv))
	sec, _ := strconv.ParseInt(os.Getenv(writerStartEnv), 10, 64)
	start := time.Unix(sec, 0).UTC()

	st, err := OpenDirStore(".")
	if err != nil {
		t.Fatal(err)
	}

	st.Now, st.MaxEntries = func() time.Time { return start }, sharedLimit

	for round := range writerRounds {
		s := Stored{Policy: Policy{Mode: ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: 24 * time.Hour, ID: writerID(writer, round)},
			Fetched: writerFetched(start, writer, round)}
		s.Expires = s.Fetched.Add(24 * time.Hour)

		kept, err := st.Save("shared.test", s)
		if err != nil || kept.Fetched.Before(s.Fetched) {
			t.Fatalf("round %d: kept %v for %v: %v", round, kept.Fetched, s.Fetched, err)
		}

		if got, ok, err := st.Load("shared.test"); err != nil || !ok || got.Fetched.Before(kept.Fetched) {
			t.Fatalf("round %d: loaded %v after %v: %t %v", round, got.Fetched, kept.Fetched, ok, err)
		}

		if _, err := st.Save(fmt.Sprintf("own%d-%d.test", writer, round), s); err != nil && !errors.Is(err, ErrFull) {
			t.Fatalf("round %d: %v", round, err)
		}
	}
}

// startWriter starts writer process w on dir.
func startWriter(t *testing.T, dir string, w int, start time.Time) (*exec.Cmd, *strings.Builder) {
	t.Helper()

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	out := &strings.Builder{}

	cmd := exec.Command(self, "-test.run=^TestStoreWriterProcess$", "-test.v")
	cmd.Dir = dir

	cmd.Env = append(os.Environ(), writerEnv+"="+strconv.Itoa(w), writerStartEnv+"="+strconv.FormatInt(start.Unix(), 10))
	cmd.Stdout = out
	cmd.Stderr = out

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	return cmd, out
}

// awaitPolicy waits until a process stored the shared policy.
func awaitPolicy(t *testing.T, st *DirStore) {
	t.Helper()

	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if _, ok, _ := st.Load("shared.test"); ok {
			return
		}
	}

	t.Fatal("no process stored a policy")
}

// TestStoreProcesses (release gate 18): separate processes share one
// state directory. None reads a broken record or sees the policy go back,
// the newest fetch wins whatever the order of the writes, the limit holds
// for all of them together, and a process killed while it writes blocks
// nobody.
func TestStoreProcesses(t *testing.T) {
	dir := t.TempDir()
	start := time.Now().UTC().Truncate(time.Second)

	st, err := OpenDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	st.Now, st.MaxEntries = func() time.Time { return start }, sharedLimit

	// The victim holds the oldest policy of each round, so the outcome
	// does not depend on how far it came.
	victim, _ := startWriter(t, dir, 0, start)
	awaitPolicy(t, st)

	cmds, outs := make([]*exec.Cmd, writers), make([]*strings.Builder, writers)
	for w := 1; w < writers; w++ {
		cmds[w], outs[w] = startWriter(t, dir, w, start)
	}

	_ = victim.Process.Kill()
	_ = victim.Wait()

	for w := 1; w < writers; w++ {
		if err := cmds[w].Wait(); err != nil || !strings.Contains(outs[w].String(), "--- PASS: TestStoreWriterProcess") {
			t.Errorf("writer %d: %v\n%s", w, err, outs[w])
		}
	}

	var newest time.Time

	for round := range writerRounds {
		if f := writerFetched(start, writers-1, round); f.After(newest) {
			newest = f
		}
	}

	if s, ok, err := st.Load("shared.test"); err != nil || !ok || !s.Fetched.Equal(newest) {
		t.Fatalf("stored fetch %v, want %v (%t, %v)", s.Fetched, newest, ok, err)
	}

	if n, err := st.count(); err != nil || n > sharedLimit {
		t.Fatalf("%d records under a shared limit of %d: %v", n, sharedLimit, err)
	}
}
