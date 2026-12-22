package config

import "regexp"

// otelAttr bounds resource attribute names (OpenTelemetry semantic
// convention spelling: lower-case dotted words).
var otelAttr = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$`)

// OTelOwnAttributes are the resource attributes the exporter sets
// itself; otel.resource cannot repeat or replace them.
var OTelOwnAttributes = map[string]bool{
	"service.name": true, "service.version": true, "service.instance.id": true,
	"switchpost.role": true, "switchpost.instance": true,
}

// validateOTel checks OTLP export (M4.5 WP-4d, M7.1): an enabled
// signal needs its endpoint, a batch fits the buffer, resource names follow the semantic convention spelling, and a TLS profile must
// exist.
func validateOTel(c *Config, fail func(Code, Path, string, ...Source)) {
	if c.OTelTraces && c.OTelTracesEndpoint == "" {
		fail(CodeRequired, Path{"otel.traces_endpoint"}, "the collector's OTLP/HTTP traces URL when otel.traces is true")
	}

	if c.OTelLogs && c.OTelLogsEndpoint == "" {
		fail(CodeRequired, Path{"otel.logs_endpoint"}, "the collector's OTLP/HTTP logs URL when otel.logs is true")
	}

	if c.OTelBatch.BatchSpans > c.OTelBatch.BufferSpans {
		fail(CodeConflict, Path{"otel.traces_batch", "otel.batch_spans"}, "at most otel.buffer_spans")
	}

	if c.OTelMetrics && c.OTelEndpoint == "" {
		fail(CodeRequired, Path{"otel.endpoint"}, "the collector's OTLP/HTTP metrics URL when otel.metrics is true")
	}

	for name := range c.OTelResource {
		if !otelAttr.MatchString(name) || OTelOwnAttributes[name] {
			fail(CodeInvalidValue, Path{"otel.resource", name}, "a lower-case dotted attribute name the exporter does not set itself (service.name, service.version, service.instance.id, switchpost.role, switchpost.instance)")
		}
	}

	if ref := string(c.OTelTLS.TLSProfile); ref != "" {
		if _, ok := c.TLS[ref]; !ok {
			fail(CodeUnknownReference, Path{"otel.tls", "otel.tls_profile_ref"}, "the name of a tls.profiles entry")
		}
	}
}
