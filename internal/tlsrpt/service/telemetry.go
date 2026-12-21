package service

import (
	"strings"

	"github.com/croessner/switchpost/internal/metrics"
)

// Telemetry holds the reporting service's families (M4.5 WP-4b). Labels
// are configured organization names and fixed words only, never policy
// domains or report targets. A nil Telemetry records nothing.
type Telemetry struct {
	batches *metrics.Counter
	reports *metrics.Counter
}

// NewTelemetry registers the families in reg; nil without one.
func NewTelemetry(reg *metrics.Registry) *Telemetry {
	if reg == nil {
		return nil
	}

	return &Telemetry{
		batches: reg.Counter("switchpost_tlsrpt_batches_total", "Result batches from deliver roles, by organization and result (accepted, duplicate, conflict, failed).", "organization", "result"),
		reports: reg.Counter("switchpost_tlsrpt_report_attempts_total", "Report delivery attempts by organization and resulting state (delivered, pending, no_record, no_https, failed).", "organization", "status"),
	}
}

func (t *Telemetry) batch(org, result string) {
	if t != nil {
		t.batches.Inc(metrics.Value(strings.ToLower(org)), result)
	}
}

func (t *Telemetry) report(org, status string) {
	if t != nil {
		t.reports.Inc(metrics.Value(strings.ToLower(org)), status)
	}
}
