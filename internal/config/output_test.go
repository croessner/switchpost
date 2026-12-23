package config

import (
	"slices"
	"testing"
)

// TestOutput (M16.4): the log goes to a place that exists by its form, and histogram
// boundaries are ascending numbers.
func TestOutput(t *testing.T) {
	src := readFixture(t, "valid.yaml")

	for text, want := range map[string]string{
		"logging.output: stdout": "", "logging.output: \"/var/log/switchpost\"": "", "logging.output: syslog": "logging.output", "logging.output: \"/var/log/\"": "logging.output",
		"logging.timing_unit: ms": "", "logging.timing_unit: min": "logging.timing_unit", "metrics.series_budget: 10": "metrics.series_budget",
		"metrics.buckets_seconds: [0.005, 1, 2.5]": "", "metrics.buckets_seconds: [1, 1]": "metrics.buckets_seconds/1", "metrics.buckets_seconds: [0]": "metrics.buckets_seconds/0",
		"metrics.queue_buckets_seconds: [60, 5]": "metrics.queue_buckets_seconds/1", "metrics.queue_buckets_seconds: [soon]": "metrics.queue_buckets_seconds/0",
	} {
		g, diags := compileString(src + "\n" + text + "\n")

		if want == "" && g == nil {
			t.Errorf("%s: %v", text, diags)
		}

		if want != "" && (g != nil || !slices.ContainsFunc(diags, func(d Diagnostic) bool { return d.Path.String() == want })) {
			t.Errorf("%s: %v, want a refusal at %s", text, diags, want)
		}
	}

	if got := Seconds([]string{"0.005", "2.5"}); !slices.Equal(got, []float64{0.005, 2.5}) {
		t.Errorf("%v", got)
	}
}
