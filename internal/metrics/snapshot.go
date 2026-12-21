package metrics

import "sort"

// Kind names a family's type in a snapshot: counter, gauge or histogram.
type Kind string

// The kinds of a snapshot.
const (
	KindCounter   Kind = "counter"
	KindGauge     Kind = "gauge"
	KindHistogram Kind = "histogram"
)

// Family is one metric family in a snapshot.
type Family struct {
	Name, Help string
	Kind       Kind
	Labels     []string
	// Buckets are a histogram's finite upper bounds.
	Buckets []float64
	Series  []Series
}

// Series is one label combination of a family in a snapshot.
type Series struct {
	Values []string
	// Value is a counter's or gauge's value, a histogram's count.
	Value float64
	// Sum and Cumulative are a histogram's sum and cumulative counts per
	// finite bucket.
	Sum        float64
	Cumulative []float64
}

// Snapshot copies every family under the registry lock, as WriteText
// renders it: a gauge never set is left out (M4.5 WP-4d, OTLP export).
func (r *Registry) Snapshot() []Family {
	r.mu.Lock()
	defer r.mu.Unlock()

	out := make([]Family, 0, len(r.families))

	for _, f := range r.families {
		fam := Family{
			Name: f.name, Help: f.help, Labels: append([]string(nil), f.labels...),
			Kind:    [...]Kind{counter: KindCounter, histogram: KindHistogram, gauge: KindGauge}[f.kind],
			Buckets: append([]float64(nil), f.buckets...),
		}

		keys := make([]string, 0, len(f.series))
		for k := range f.series {
			keys = append(keys, k)
		}

		sort.Strings(keys)

		for _, k := range keys {
			s := f.series[k]
			if f.kind == gauge && !s.set {
				continue
			}

			fam.Series = append(fam.Series, Series{
				Values: append([]string(nil), s.values...), Value: s.count, Sum: s.sum,
				Cumulative: append([]float64(nil), s.bucket...),
			})
		}

		out = append(out, fam)
	}

	return out
}
