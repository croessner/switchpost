package metrics

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTextFormat(t *testing.T) {
	r := New(0)
	c := r.Counter("switchpost_test_total", "Events.", "route", "outcome")
	h := r.Histogram("switchpost_test_seconds", "Durations.", []float64{0.1, 1}, "route")

	c.Inc("mx", "delivered")
	c.Add(2, "mx", "delivered")
	h.Observe(0.05, "mx")
	h.Observe(5, "mx")

	var b bytes.Buffer
	if err := r.WriteText(&b); err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"# TYPE switchpost_test_total counter\n",
		`switchpost_test_total{route="mx",outcome="delivered"} 3` + "\n",
		`switchpost_test_total{route="overflow",outcome="overflow"} 0` + "\n",
		"# TYPE switchpost_test_seconds histogram\n",
		`switchpost_test_seconds_bucket{route="mx",le="0.1"} 1` + "\n",
		`switchpost_test_seconds_bucket{route="mx",le="1"} 1` + "\n",
		`switchpost_test_seconds_bucket{route="mx",le="+Inf"} 2` + "\n",
		`switchpost_test_seconds_sum{route="mx"} 5.05` + "\n",
		`switchpost_test_seconds_count{route="mx"} 2` + "\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in\n%s", want, b.String())
		}
	}
}

// Values that are not bounded keys never become labels; a spent budget
// routes new combinations to the overflow series.
func TestBoundedLabels(t *testing.T) {
	r := New(4) // overflow + 3 series
	c := r.Counter("switchpost_bound_total", "Bounded.", "route")

	c.Inc("anna@example.net")
	c.Inc("Relay")
	c.Inc("a")
	c.Inc("b")
	c.Inc("c") // over budget

	var b bytes.Buffer

	_ = r.WriteText(&b)
	out := b.String()

	if strings.Contains(out, "example") || strings.Contains(out, "Relay") {
		t.Fatalf("raw value became a label:\n%s", out)
	}

	for _, want := range []string{`route="invalid"} 2`, `route="a"} 1`, `route="b"} 1`, `route="overflow"} 1`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}

	if strings.Contains(out, `route="c"`) {
		t.Fatal("series beyond the budget")
	}
}

func TestRegistrationErrors(t *testing.T) {
	for name, fn := range map[string]func(r *Registry){
		"duplicate": func(r *Registry) { r.Counter("x_total", ""); r.Counter("x_total", "") },
		"bad name":  func(r *Registry) { r.Counter("X-total", "") },
		"le label":  func(r *Registry) { r.Histogram("h", "", []float64{1}, "le") },
		"buckets":   func(r *Registry) { r.Histogram("h", "", []float64{2, 1}) },
		"no budget": func(*Registry) { New(2).Histogram("h", "", []float64{1}) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()

			fn(New(0))
		}()
	}
}

func TestWriteFile(t *testing.T) {
	r := New(0)
	r.Counter("switchpost_file_total", "File.").Inc()

	path := filepath.Join(t.TempDir(), "switchpost.prom")
	if err := r.WriteFile(path); err != nil {
		t.Fatal(err)
	}

	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), "switchpost_file_total 1\n") {
		t.Fatalf("file %q %v", b, err)
	}

	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("temporary file left: %v", entries)
	}
}

// A gauge appears once set, keeps its last value and shares the series
// budget, with overflow beyond it.
func TestGauge(t *testing.T) {
	r := New(3) // two gauge overflow series + 1
	g := r.Gauge("switchpost_test_pending_bytes", "Pending.")
	l := r.Gauge("switchpost_test_level", "Level.", "route")

	text := func() string {
		var b bytes.Buffer

		_ = r.WriteText(&b)

		return b.String()
	}

	if out := text(); !strings.Contains(out, "# TYPE switchpost_test_pending_bytes gauge\n") || strings.Contains(out, "\nswitchpost_test_pending_bytes ") {
		t.Fatalf("unset gauge:\n%s", out)
	}

	g.Set(5)
	g.Set(0)
	l.Set(2, "a")
	l.Set(3, "b") // over budget

	out := text()
	for _, want := range []string{"switchpost_test_pending_bytes 0\n", `switchpost_test_level{route="a"} 2`, `switchpost_test_level{route="overflow"} 3`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}

	if strings.Contains(out, `route="b"`) {
		t.Fatal("gauge series beyond the budget")
	}
}

// stalled is a writer that blocks until released, like a stalled disk.
type stalled struct{ entered, release chan struct{} }

func (s stalled) Write(p []byte) (int, error) {
	close(s.entered)
	<-s.release

	return len(p), nil
}

// TestStalledWriterDoesNotBlock (M3.6 WP-5): while a write of the text
// format hangs, observations and registrations go on.
func TestStalledWriterDoesNotBlock(t *testing.T) {
	r := New(0)
	c := r.Counter("switchpost_test_total", "Test.", "kind")
	s := stalled{entered: make(chan struct{}), release: make(chan struct{})}

	done := make(chan error, 1)

	go func() { done <- r.WriteText(s) }()

	<-s.entered

	observed := make(chan struct{})

	go func() {
		c.Inc("a")
		r.Gauge("switchpost_test_gauge", "Test.").Set(1)
		close(observed)
	}()

	select {
	case <-observed:
	case <-time.After(5 * time.Second):
		t.Fatal("an observation waited for the stalled writer")
	}

	close(s.release)

	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
