package config

import (
	"path/filepath"
	"strconv"
)

// validateOutput checks where the log goes and that histogram boundaries ascend.
func validateOutput(c *Config, fail func(Code, Path, string, ...Source)) {
	if o := c.LogOutput; o != "stderr" && o != "stdout" && (!filepath.IsAbs(o) || filepath.Clean(o) != o) {
		fail(CodeInvalidValue, Path{"logging.output"}, "stderr, stdout or a clean absolute directory")
	}

	for key, list := range map[string][]string{"metrics.buckets_seconds": c.Buckets, "metrics.queue_buckets_seconds": c.QueueBuckets} {
		last := 0.0

		for i, v := range Seconds(list) {
			if v <= last {
				fail(CodeInvalidValue, Path{key, strconv.Itoa(i)}, "more than the boundary before it")

				break
			}

			last = v
		}
	}
}

// Seconds are the numbers of a list of boundaries, nil for an empty one.
func Seconds(list []string) []float64 {
	var out []float64

	for _, s := range list {
		// Checked as the format "seconds".
		if v, err := strconv.ParseFloat(s, 64); err == nil {
			out = append(out, v)
		}
	}

	return out
}
