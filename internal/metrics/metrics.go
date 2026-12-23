// Package metrics holds bounded Prometheus counters and histograms and
// writes them in the Prometheus text exposition format (version 0.0.4).
//
// Every process has a series budget. A family reserves one overflow
// series when it is created; once the budget is spent, observations with
// a new label combination go to that overflow series (telemetry
// contract, initial profile). Label values are restricted to short
// lower-case keys, so an address, a host name or peer text can never
// become a label: such a value is recorded as "invalid".
package metrics

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// DefaultBudget is the series budget per process (telemetry contract).
const DefaultBudget = 10000

const (
	overflow = "overflow"
	invalid  = "invalid"
	maxValue = 64
)

// Registry owns the families of one process.
type Registry struct {
	// Short and Long replace the boundaries of the histograms of short
	// operations and of the time in the queue (Profile); nil keeps them.
	Short, Long []float64

	mu       sync.Mutex
	budget   int
	used     int
	families []*family
	names    map[string]bool
}

// New returns a registry with the given series budget; zero or less
// means DefaultBudget.
func New(budget int) *Registry {
	if budget <= 0 {
		budget = DefaultBudget
	}

	return &Registry{budget: budget, names: map[string]bool{}}
}

type kind int

const (
	counter kind = iota
	histogram
	gauge
)

type family struct {
	name, help string
	kind       kind
	labels     []string
	buckets    []float64
	cost       int // series per label combination
	series     map[string]*series
}

type series struct {
	values []string
	count  float64   // counter value, or histogram count
	sum    float64   // histogram sum
	bucket []float64 // cumulative histogram counts per bucket
	// set marks a gauge series that has a value; a gauge never written is
	// omitted rather than shown as zero.
	set bool
}

// Counter is a family of monotonic counters.
type Counter struct {
	r *Registry
	f *family
}

// Histogram is a family of histograms with fixed buckets.
type Histogram struct {
	r *Registry
	f *family
}

// Gauge is a family of current values.
type Gauge struct {
	r *Registry
	f *family
}

// Gauge registers a gauge family. A series appears once it is set, so an
// unknown value is absent, never zero.
func (r *Registry) Gauge(name, help string, labels ...string) *Gauge {
	return &Gauge{r: r, f: r.register(name, help, gauge, nil, labels)}
}

// Set sets the gauge with the label values to v.
func (g *Gauge) Set(v float64, values ...string) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}

	g.r.mu.Lock()
	defer g.r.mu.Unlock()

	s := g.r.get(g.f, values)
	s.count, s.set = v, true
}

// Counter registers a counter family. It panics on a programming error:
// a duplicate or malformed name or label, or no budget for the overflow
// series.
func (r *Registry) Counter(name, help string, labels ...string) *Counter {
	return &Counter{r: r, f: r.register(name, help, counter, nil, labels)}
}

// Profile is the operator's boundaries where there are some, else own. A registry
// that is nil has none.
func Profile(own, set []float64) []float64 {
	if len(set) > 0 {
		return set
	}

	return own
}

// Histogram registers a histogram family with ascending finite buckets.
func (r *Registry) Histogram(name, help string, buckets []float64, labels ...string) *Histogram {
	prev := math.Inf(-1)

	for _, b := range buckets {
		if math.IsInf(b, 0) || math.IsNaN(b) || b <= prev {
			panic("metrics: buckets must be finite and ascending: " + name)
		}

		prev = b
	}

	return &Histogram{r: r, f: r.register(name, help, histogram, append([]float64(nil), buckets...), labels)}
}

func (r *Registry) register(name, help string, k kind, buckets []float64, labels []string) *family {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !validName(name) || r.names[name] {
		panic("metrics: invalid or duplicate family " + name)
	}

	for _, l := range labels {
		if !validName(l) || strings.HasPrefix(l, "__") || l == "le" {
			panic("metrics: invalid label " + l)
		}
	}

	f := &family{name: name, help: help, kind: k, labels: labels, buckets: buckets, cost: 1, series: map[string]*series{}}
	if k == histogram {
		f.cost = len(buckets) + 3 // buckets, +Inf, sum, count
	}

	// The overflow series is reserved up front.
	if r.used+f.cost > r.budget {
		panic("metrics: no budget for family " + name)
	}

	r.used += f.cost
	f.series[f.key(overflowValues(len(labels)))] = f.newSeries(overflowValues(len(labels)))
	r.families = append(r.families, f)
	r.names[name] = true

	return f
}

func overflowValues(n int) []string {
	v := make([]string, n)
	for i := range v {
		v[i] = overflow
	}

	return v
}

func (f *family) key(values []string) string { return strings.Join(values, "\x00") }

func (f *family) newSeries(values []string) *series {
	s := &series{values: values}
	if f.kind == histogram {
		s.bucket = make([]float64, len(f.buckets))
	}

	return s
}

// get returns the series for values, the overflow series when the budget
// is spent. The caller holds r.mu.
func (r *Registry) get(f *family, values []string) *series {
	if len(values) != len(f.labels) {
		panic("metrics: wrong label count for " + f.name)
	}

	clean := make([]string, len(values))
	for i, v := range values {
		clean[i] = Value(v)
	}

	k := f.key(clean)
	if s, ok := f.series[k]; ok {
		return s
	}

	if r.used+f.cost > r.budget {
		return f.series[f.key(overflowValues(len(f.labels)))]
	}

	r.used += f.cost
	s := f.newSeries(clean)
	f.series[k] = s

	return s
}

// Add adds v (at least zero) to the counter with the label values.
func (c *Counter) Add(v float64, values ...string) {
	if v < 0 || math.IsNaN(v) {
		return
	}

	c.r.mu.Lock()
	defer c.r.mu.Unlock()

	c.r.get(c.f, values).count += v
}

// Inc adds one.
func (c *Counter) Inc(values ...string) { c.Add(1, values...) }

// Observe records v in the histogram with the label values.
func (h *Histogram) Observe(v float64, values ...string) {
	if math.IsNaN(v) {
		return
	}

	h.r.mu.Lock()
	defer h.r.mu.Unlock()

	s := h.r.get(h.f, values)
	s.count++
	s.sum += v

	for i, b := range h.f.buckets {
		if v <= b {
			s.bucket[i]++
		}
	}
}

// Value returns v when it is a bounded label value: 1 to 64 octets of
// a-z, 0-9, '_', '.' and '-'. Anything else, such as an address, becomes
// "invalid".
func Value(v string) string {
	if v == "" || len(v) > maxValue {
		return invalid
	}

	for i := range len(v) {
		c := v[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '.' && c != '-' {
			return invalid
		}
	}

	return v
}

func validName(s string) bool {
	if s == "" {
		return false
	}

	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && c != '_' && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}

	return true
}

// WriteText writes all families in the text exposition format, in
// registration order with series sorted by label values.
func (r *Registry) WriteText(w io.Writer) error {
	// The text is rendered under the lock and written after it, so a slow
	// or stalled destination never blocks an observation on the mail
	// path (M3.6 WP-5, telemetry failure isolation).
	var buf bytes.Buffer

	r.render(&buf)

	_, err := w.Write(buf.Bytes())

	return err
}

// render writes every family to bw under the registry lock.
func (r *Registry) render(buf *bytes.Buffer) {
	r.mu.Lock()
	defer r.mu.Unlock()

	bw := bufio.NewWriter(buf)

	for _, f := range r.families {
		typ := [...]string{counter: "counter", histogram: "histogram", gauge: "gauge"}[f.kind]

		fmt.Fprintf(bw, "# HELP %s %s\n# TYPE %s %s\n", f.name, escapeHelp(f.help), f.name, typ)

		keys := make([]string, 0, len(f.series))
		for k := range f.series {
			keys = append(keys, k)
		}

		sort.Strings(keys)

		for _, k := range keys {
			f.write(bw, f.series[k])
		}
	}

	_ = bw.Flush() // a bytes.Buffer never fails
}

func (f *family) write(w *bufio.Writer, s *series) {
	switch {
	case f.kind == gauge && !s.set:
		return
	case f.kind != histogram:
		fmt.Fprintf(w, "%s%s %s\n", f.name, labels(f.labels, s.values, ""), num(s.count))

		return
	}

	for i, b := range f.buckets {
		fmt.Fprintf(w, "%s_bucket%s %s\n", f.name, labels(f.labels, s.values, num(b)), num(s.bucket[i]))
	}

	fmt.Fprintf(w, "%s_bucket%s %s\n", f.name, labels(f.labels, s.values, "+Inf"), num(s.count))
	fmt.Fprintf(w, "%s_sum%s %s\n", f.name, labels(f.labels, s.values, ""), num(s.sum))
	fmt.Fprintf(w, "%s_count%s %s\n", f.name, labels(f.labels, s.values, ""), num(s.count))
}

// labels renders a label set; values are already bounded keys, so no
// escaping is needed.
func labels(names, values []string, le string) string {
	if len(names) == 0 && le == "" {
		return ""
	}

	parts := make([]string, 0, len(names)+1)
	for i, n := range names {
		parts = append(parts, n+`="`+values[i]+`"`)
	}

	if le != "" {
		parts = append(parts, `le="`+le+`"`)
	}

	return "{" + strings.Join(parts, ",") + "}"
}

func num(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }

func escapeHelp(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(s)
}

// WriteFile writes the registry atomically to path for a textfile
// collector: a temporary file in the same directory, then renamed.
func (r *Registry) WriteFile(path string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}

	defer func() { _ = os.Remove(tmp.Name()) }()

	if err := r.WriteText(tmp); err != nil {
		_ = tmp.Close()

		return err
	}

	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()

		return err
	}

	if err := tmp.Close(); err != nil {
		return err
	}

	return os.Rename(tmp.Name(), path)
}
