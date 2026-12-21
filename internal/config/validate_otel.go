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

// validateOTel checks OTLP export (M4.5 WP-4d): enabled metrics need an
// endpoint, trace and log export are not implemented (M7.1), resource
// names follow the semantic convention spelling, and a TLS profile must
// exist.
func validateOTel(c *Config, fail func(Code, Path, string, ...Source)) {
	if c.OTelTraces {
		fail(CodeValueNotImplemented, Path{"otel.traces"}, "false; trace export follows in M7.1")
	}

	if c.OTelLogs {
		fail(CodeValueNotImplemented, Path{"otel.logs"}, "false; the operational log stays local, log export follows in M7.1")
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
