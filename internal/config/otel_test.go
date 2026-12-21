package config

import (
	"testing"
	"time"
)

// TestOTelConfig (M4.5 WP-4d): enabled OTLP metrics compile, every role
// view carries them, cleanup included, and OTelProfiles hands the
// referenced client profile to a role whose view holds no TLS profiles.
func TestOTelConfig(t *testing.T) {
	src := validWith(t, "logging.format: json", `logging.format: json
tls.profiles:
  otlp: {}
otel.metrics: true
otel.interval: "15s"
otel.endpoint: "https://collector.example.test:4318/v1/metrics"
otel.resource: {deployment.environment.name: test, host.name: host-a}
otel.tls: {otel.tls_profile_ref: otlp}`)
	g := mustCompile(t, src)

	for _, role := range []string{"receive", "cleanup", "queue", "deliver", "tlsrpt"} {
		v := g.View(role)
		if !v.OTelMetrics || v.OTelEndpoint != "https://collector.example.test:4318/v1/metrics" || time.Duration(v.OTelInterval) != 15*time.Second ||
			v.OTelServiceName != "switchpost" || v.OTelResource["host.name"] != "host-a" || v.OTelTLS.TLSProfile != "otlp" {
			t.Fatalf("%s view: %+v", role, v)
		}
	}

	if _, ok := g.OTelProfiles()["otlp"]; !ok || len(g.OTelProfiles()) != 1 {
		t.Fatalf("profiles %v", g.OTelProfiles())
	}

	if g := mustCompile(t, readFixture(t, "valid.yaml")); g.OTelProfiles() != nil || g.View("deliver").OTelMetrics {
		t.Fatal("OTLP export on by default")
	}
}
