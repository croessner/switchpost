package filestore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// TestLeftoverContent: content an abort could not remove goes with a later sweep.
func TestLeftoverContent(t *testing.T) {
	f := newFixture(t)
	_ = f.s.Close()

	s, err := Open(f.config(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	acc := queue.NewAcceptanceID()

	qid, err := s.Prepare(acc, start.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	// A directory with a file in it stands for a file that cannot be removed.
	path := s.partPath(string(qid))
	if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := s.Abort(acc, start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	if _, err := s.PrepareAs(queue.NewAcceptanceID(), qid, start.Add(time.Hour)); !errors.Is(err, queue.ErrConflict) {
		t.Errorf("the ID of a file still to be removed: %v", err)
	}

	if err := os.Remove(filepath.Join(path, "x")); err != nil {
		t.Fatal(err)
	}

	if err := s.Sweep(); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(path); !os.IsNotExist(err) || len(s.leftover) != 0 {
		t.Errorf("still there: %v, %v", err, s.leftover)
	}
}

// TestReportRepeat: a repeated publication of a report is the same one, whether or not
// its original's record still names a session.
func TestReportRepeat(t *testing.T) {
	first := queue.Envelope{Report: &queue.ReportOf{QueueID: "Q"}, Provenance: "session"}
	repeat, mail := first, first
	repeat.Provenance = ""
	mail.Report = nil

	other := mail
	other.Provenance = ""

	if envSum(&first) != envSum(&repeat) {
		t.Error("a repeated report is another one")
	}

	if envSum(&mail) == envSum(&other) {
		t.Error("the provenance of other mail does not count")
	}
}
