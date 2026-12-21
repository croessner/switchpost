package cleanup

import (
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

// TestStagingMinFree: below cleanup.staging.min_free_bytes a message is
// refused as full before any content, an unreadable file system as
// unavailable, and enough space lets it start (Postfix queue_minfree).
func TestStagingMinFree(t *testing.T) {
	dir := shortDir(t)
	qs, _ := realQueue(t, dir)

	type answer struct {
		free int64
		err  error
	}

	var cur atomic.Pointer[answer]

	f := newCleanup(t, dir, qs, func(c *Config) {
		c.StagingMinFree = 1 << 20
		c.FreeBytes = func(string) (int64, error) { a := cur.Load(); return a.free, a.err }
	})

	for _, tc := range []struct {
		name string
		free int64
		err  error
		want string
	}{
		{"short", 1<<20 - 1, nil, cleanupwire.CodeFull},
		{"unreadable", 1 << 30, errors.New("statfs"), cleanupwire.CodeUnavailable},
		{"enough", 1 << 20, nil, ""},
	} {
		cur.Store(&answer{tc.free, tc.err})

		r := f.dial()
		r.send(cleanupwire.OpBegin, begin("a@example.test"))

		m := r.read()
		if tc.want == "" {
			if m.Op != cleanupwire.OpReady {
				t.Errorf("%s: %q", tc.name, m.Op)
			}

			continue
		}

		if code := r.errCode(m); code != tc.want {
			t.Errorf("%s: code %q", tc.name, code)
		}
	}

	if n, err := statfsFree(dir); err != nil || n <= 0 {
		t.Errorf("statfs: %d %v", n, err)
	}
}

// TestPrependFields: receive's PREPEND fields land below the Received
// field; a field that could end the header or smuggle another one, or
// too many, refuse the Begin.
func TestPrependFields(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, nil)

	for name, fields := range map[string][]string{
		"line break": {"X-A: v\r\nBcc: x@example.test"},
		"no name":    {": v"},
		"too many":   slices.Repeat([]string{"X-N: v"}, maxPrepend+1),
		"too wide":   slices.Repeat([]string{"X-W: " + strings.Repeat(`"`, 990)}, 17),
		"blind copy": {"resent-bcc: x@example.test"},
	} {
		r := f.dial()
		b := begin("a@example.test")
		b.Prepend = fields
		b.NoBcc = name == "blind copy"
		r.send(cleanupwire.OpBegin, b)

		if code := r.errCode(r.read()); code != cleanupwire.CodeProtocol {
			t.Errorf("%s: code %q", name, code)
		}
	}

	// A report the queue manager submits has no session and no fields.
	if sessionless(cleanupwire.Begin{Prepend: []string{"X-A: v"}}) || !sessionless(cleanupwire.Begin{}) {
		t.Error("PREPEND fields on a sessionless Begin")
	}

	r := f.dial()
	b := begin("a@example.test")
	b.Prepend = []string{"X-Account: u-1", "X-Sender-ID: s-1"}
	r.send(cleanupwire.OpBegin, b)

	if m := r.read(); m.Op != cleanupwire.OpReady {
		t.Fatalf("begin: %q", m.Op)
	}

	r.content(message, 0)

	var rel cleanupwire.Released
	if m := r.read(); m.Op != cleanupwire.OpReleased || ipc.DecodeBody(m, &rel) != nil {
		t.Fatalf("outcome %q", m.Op)
	}

	got := readAll(t, st, rel.QueueID)
	if i := strings.Index(got, "\r\nX-Account: u-1\r\nX-Sender-ID: s-1\r\n"); i < 0 || !strings.HasPrefix(got, "Received: ") || !strings.HasSuffix(got, message) {
		t.Errorf("stored %q", got)
	}
}

// TestPrependSeparation: content that starts with a space or tab is
// body, so an empty line keeps it from continuing the last generated
// field; an empty message still gets its trace header.
func TestPrependSeparation(t *testing.T) {
	dir := shortDir(t)
	qs, st := realQueue(t, dir)
	f := newCleanup(t, dir, qs, nil)

	for _, lead := range []string{" ", "\t", ""} {
		r := f.dial()
		b := begin("a@example.test")
		b.Prepend = []string{"X-Account: u-1"}
		r.send(cleanupwire.OpBegin, b)

		if m := r.read(); m.Op != cleanupwire.OpReady {
			t.Fatalf("begin: %q", m.Op)
		}

		body := lead + "TLS-Required: No\r\n"
		if lead == "" {
			body = "" // an empty message still gets its trace header
		}

		r.content(body, 0)

		var rel cleanupwire.Released
		if m := r.read(); m.Op != cleanupwire.OpReleased || ipc.DecodeBody(m, &rel) != nil {
			t.Fatalf("outcome %q", m.Op)
		}

		want := "\r\nX-Account: u-1\r\n\r\n" + body
		if lead == "" {
			want = "\r\nX-Account: u-1\r\n"
		}

		if got := readAll(t, st, rel.QueueID); !strings.HasPrefix(got, "Received: ") || !strings.HasSuffix(got, want) {
			t.Errorf("stored %q", got)
		}
	}
}
