package config

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/yamlsrc"
)

const marker = "Zq7xSecretMarker"

func readFixture(t *testing.T, name string) string {
	t.Helper()

	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

func noEnv(string) string { return "" }

func compileString(src string) (*Generation, Diagnostics) {
	return compileBytes("test.yaml", []byte(src), Options{Getenv: noEnv})
}

func mustCompile(t *testing.T, src string) *Generation {
	t.Helper()

	g, diags := compileString(src)
	if g == nil || len(diags) > 0 {
		t.Fatalf("compile: %v", diags)
	}

	return g
}

func showText(t *testing.T, g *Generation, o ShowOptions) string {
	t.Helper()

	var b bytes.Buffer
	if err := g.WriteText(&b, o); err != nil {
		t.Fatal(err)
	}

	return b.String()
}

func TestValidFixture(t *testing.T) {
	g := mustCompile(t, readFixture(t, "valid.yaml"))
	in := g.model.Instances["mx.Kunde.example"]

	if in.Hostname != "mx.example.test" || in.Listeners["test"].Port != 2525 || len(in.InboundDomains) != 2 {
		t.Fatalf("instance %+v", in)
	}

	// Defaults apply to absent fields.
	if in.Limits.MaxAcceptedRecipients != 100 || in.Timeouts.Handshake.Std().String() != "30s" || in.RelayDefault != "reject" {
		t.Fatalf("defaults %+v %+v", in.Limits, in.Timeouts)
	}

	checkAdmissionDefaults(t, in.Admission)

	if g.model.Routes["relay.example.test"].NextHop != "[2001:db8::25]:2525" || !g.model.Routes["mailbox"].FinalDelivery {
		t.Fatalf("routes %+v", g.model.Routes)
	}
}

// checkAdmissionDefaults: a missing smtpd.admission block still bounds
// every counter.
func checkAdmissionDefaults(t *testing.T, ad Admission) {
	t.Helper()

	if ad.Window.Std() != time.Minute || ad.MaxConnectionsPerIP != 50 || ad.MaxConnectionStarts != 600 || ad.MaxTLSStarts != 600 ||
		ad.MaxAuthAttempts != 120 || ad.MaxRcptAttempts != 3000 || ad.MaxRcptRejections != 30 || ad.MaxClientEntries != 50000 ||
		ad.MaxSessionErrors != 10 || ad.MaxNonprogressCommands != 20 || ad.MinDataBytesPerSecond != 100 || ad.ProgressGrace.Std() != 30*time.Second {
		t.Fatalf("admission defaults %+v", ad)
	}
}

func TestDottedAndNestedSpellingCompileIdentically(t *testing.T) {
	dotted := mustCompile(t, readFixture(t, "valid.yaml"))
	nested := mustCompile(t, readFixture(t, "valid-nested.yaml"))

	if a, b := showText(t, dotted, ShowOptions{}), showText(t, nested, ShowOptions{}); a != b {
		t.Fatalf("dotted and nested differ:\n%s\n---\n%s", a, b)
	}

	if !reflect.DeepEqual(dotted.model, nested.model) {
		t.Fatal("models differ")
	}
}

func TestFreeNamesStayLiteral(t *testing.T) {
	g := mustCompile(t, readFixture(t, "valid.yaml"))
	out := showText(t, g, ShowOptions{})

	for _, want := range []string{
		"core.instances/mx.Kunde.example/core.hostname = \"mx.example.test\"",
		"routing.routes/relay.example.test/smtp.next_hop = \"[2001:db8::25]:2525\"",
		"core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.addresses = [\"127.0.0.1\", \"::1\"]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

func TestShowIsDeterministicAndLabelled(t *testing.T) {
	src := readFixture(t, "valid.yaml")
	a := showText(t, mustCompile(t, src), ShowOptions{Provenance: true})
	b := showText(t, mustCompile(t, src), ShowOptions{Provenance: true})

	if a != b {
		t.Fatal("output differs between runs")
	}

	if !strings.HasPrefix(a, "# SwitchPost configuration: "+CandidateNotice+"\n# schema "+SchemaVersion) {
		t.Fatalf("header: %q", a[:120])
	}

	if !strings.Contains(a, "smtpd.port = 2525  # reload next_session, file test.yaml:21:") ||
		!strings.Contains(a, "smtpd.tls_handshake = 30s  # reload next_session, default (built-in)") ||
		!strings.Contains(a, "logging.level = \"info\"  # reload next_session, default") {
		t.Fatalf("provenance missing:\n%s", a)
	}
}

func TestRoleViews(t *testing.T) {
	g := mustCompile(t, readFixture(t, "valid.yaml"))

	recv := g.View("receive")
	ri := recv.Instances["mx.Kunde.example"]

	if ri.Store.Directory != "" || ri.EHLOName != "" || ri.Retry.MaxAttempts != 0 {
		t.Fatalf("receive view leaks queue or delivery settings: %+v", ri)
	}

	receiveRoutesOnlyOriginalTo(t, recv.Routes)

	if ri.Listeners["test"].Port != 2525 || ri.Hostname == "" || recv.Postmaster == "" || ri.Staging.Directory != "" {
		t.Fatalf("receive view misses its settings: %+v", ri)
	}

	queue := g.View("queue")
	qi := queue.Instances["mx.Kunde.example"]

	if qi.Listeners != nil || qi.Staging.Directory != "" || queue.Postmaster != "" {
		t.Fatalf("queue view leaks receive settings: %+v", qi)
	}

	// The queue routes its failure reports, so it sees the served domains
	// (M3.5 WP-2).
	if qi.Store.Directory == "" || queue.Routes["mailbox"].NextHop == "" || len(qi.InboundDomains) == 0 {
		t.Fatalf("queue view misses its settings: %+v", qi)
	}
}

// receiveRoutesOnlyOriginalTo: of the routes, receive sees only
// smtp.x_original_to (M4.1 WP-3), the transport and the srsmail mode,
// marker field, next hop and instance, its egress identity (M6.1).
func receiveRoutesOnlyOriginalTo(t *testing.T, routes map[string]Route) {
	t.Helper()

	for name, r := range routes {
		if !reflect.DeepEqual(r, Route{Transport: r.Transport, DeliveryHeaders: DeliveryHeaders{XOriginalTo: r.DeliveryHeaders.XOriginalTo}, NextHop: r.NextHop,
			SRSMail: SRSMailRoute{Mode: r.SRSMail.Mode, MarkerField: r.SRSMail.MarkerField, Instance: r.SRSMail.Instance}}) {
			t.Fatalf("receive view leaks route %s: %+v", name, r)
		}
	}
}

// TestReceiveHandoffView: receive sets cleanup's handoff deadline, so it
// sees queue.handoff_timeout.
func TestReceiveHandoffView(t *testing.T) {
	g := mustCompile(t, readFixture(t, "valid.yaml"))

	if d := g.View("receive").Instances["mx.Kunde.example"].HandoffTimeout.Std(); d != 10*time.Second {
		t.Fatalf("receive view handoff timeout %v", d)
	}
}

func TestRoleViewOutput(t *testing.T) {
	g := mustCompile(t, readFixture(t, "valid.yaml"))

	if out := showText(t, g, ShowOptions{Role: "receive"}); strings.Contains(out, "queue.directory") || strings.Contains(out, "smtp.ehlo_name") {
		t.Fatalf("receive show leaks:\n%s", out)
	}

	_ = g.View("deliver")

	// The model itself is not changed by a view.
	if g.model.Instances["mx.Kunde.example"].Store.Directory == "" {
		t.Fatal("view modified the generation")
	}
}

type errCase struct {
	name string
	old  string // text in valid.yaml to replace
	new  string
	code Code
	path string // rendered path of the first error with code
	line int
}

func TestInvalidConfigurations(t *testing.T) {
	cases := []errCase{
		{"unknown module", "logging.format: json", "logging.format: json\nfoo.bar: 1", CodeUnknownModule, "foo.bar", 4},
		{"admin user", "logging.format: json", "logging.format: json\nadmin.roles:\n  ops:\n    admin.permissions: [inspect]\n    admin.users: [\"Root Op\"]", CodeInvalidValue, "admin.roles/ops/admin.users/0", 7},
		{"admin instance", "logging.format: json", "logging.format: json\nadmin.roles:\n  ops:\n    admin.permissions: [inspect]\n    admin.users: [ops]\n    admin.instances: [mx9]", CodeUnknownReference, "admin.roles/ops/admin.instances/0", 8},
		{"admin unknown permission", "logging.format: json", "logging.format: json\nadmin.roles:\n  ops:\n    admin.permissions: [deploy]\n    admin.users: [ops]", CodeInvalidValue, "admin.roles/ops/admin.permissions/0", 6},
		{"admin remote instance", "logging.format: json", "logging.format: json\ntls.profiles:\n  adm: {}\nadmin.remote:\n  mx9:\n    admin.listen: \"127.0.0.1:9444\"\n    admin.tls_profile_ref: adm", CodeUnknownReference, "admin.remote/mx9", 8},
		{"admin remote profile", "logging.format: json", "logging.format: json\ntls.profiles:\n  adm: {}\nadmin.remote:\n  mx.Kunde.example:\n    admin.listen: \"127.0.0.1:9444\"\n    admin.tls_profile_ref: adm", CodeConflict, "admin.remote/mx.Kunde.example/admin.tls_profile_ref", 9},
		{"admin remote unknown profile", "logging.format: json", "logging.format: json\nadmin.remote:\n  mx.Kunde.example:\n    admin.listen: \"127.0.0.1:9444\"\n    admin.tls_profile_ref: adm", CodeUnknownReference, "admin.remote/mx.Kunde.example/admin.tls_profile_ref", 7},
		{"admin remote permission", "logging.format: json", "logging.format: json\ntls.profiles:\n  adm: {}\nadmin.remote:\n  mx.Kunde.example:\n    admin.listen: \"127.0.0.1:9444\"\n    admin.tls_profile_ref: adm\n    admin.permissions: [root]", CodeInvalidValue, "admin.remote/mx.Kunde.example/admin.permissions/0", 10},
		{"admin remote without client auth", "logging.format: json", "logging.format: json\ntls.profiles: {adm: {tls.certificates: [{tls.chain: \"${file:/etc/ssl/c.pem}\", tls.private_key: \"${file:/etc/ssl/k.pem}\"}]}}\nadmin.remote: {mx.Kunde.example: {admin.listen: \"127.0.0.1:9444\", admin.tls_profile_ref: adm}}", CodeConflict, "admin.remote/mx.Kunde.example/admin.tls_profile_ref", 0},
		{"admin remote listen overlaps smtp", "logging.format: json", "logging.format: json\ntls.profiles:\n  adm: {}\nadmin.remote:\n  mx.Kunde.example:\n    admin.listen: \"0.0.0.0:2525\"\n    admin.tls_profile_ref: adm", CodeConflict, "admin.remote/mx.Kunde.example/admin.listen", 0},
		{"prometheus listeners overlap", "    core.hostname: \"mx.example.test\"", "    core.hostname: \"mx.example.test\"\n    prometheus.listeners:\n      prometheus.queue: \"127.0.0.1:9464\"\n      prometheus.deliver: \"[::]:9464\"", CodeConflict, "core.instances/mx.Kunde.example/prometheus.listeners/prometheus.deliver", 0},
		{"recipient delimiter dot", "    core.hostname: \"mx.example.test\"", "    core.hostname: \"mx.example.test\"\n    lookup.recipient_delimiter: \"+.\"", CodeInvalidValue, "core.instances/mx.Kunde.example/lookup.recipient_delimiter", 0},
		{"recipient delimiter at", "    core.hostname: \"mx.example.test\"", "    core.hostname: \"mx.example.test\"\n    lookup.recipient_delimiter: \"@\"", CodeInvalidValue, "core.instances/mx.Kunde.example/lookup.recipient_delimiter", 0},
		{"prometheus host name on a bound port", "    core.hostname: \"mx.example.test\"", "    core.hostname: \"mx.example.test\"\n    prometheus.listeners:\n      prometheus.queue: \"localhost:2525\"", CodeConflict, "core.instances/mx.Kunde.example/prometheus.listeners/prometheus.queue", 0},
		{"prometheus tls without client auth", "logging.format: json", "logging.format: json\ntls.profiles:\n  scrape: {}\nprometheus.scrape:\n  prometheus.tls_profile_ref: scrape", CodeConflict, "prometheus.scrape/prometheus.tls_profile_ref", 0},
		{"otel traces without endpoint", "logging.format: json", "logging.format: json\notel.traces: true", CodeRequired, "otel.traces_endpoint", 0},
		{"otel logs without endpoint", "logging.format: json", "logging.format: json\notel.logs: true", CodeRequired, "otel.logs_endpoint", 0},
		{"otel sample rate", "logging.format: json", "logging.format: json\notel.sample_rate: \"1.5\"", CodeInvalidValue, "otel.sample_rate", 0},
		{"otel batch over buffer", "logging.format: json", "logging.format: json\notel.traces_batch: {otel.buffer_spans: 16}", CodeConflict, "otel.traces_batch/otel.batch_spans", 0},
		{"otel metrics without endpoint", "logging.format: json", "logging.format: json\notel.metrics: true", CodeRequired, "otel.endpoint", 0},
		{"otel plaintext endpoint", "logging.format: json", "logging.format: json\notel.endpoint: \"http://127.0.0.1:4318/v1/metrics\"", CodeInvalidValue, "otel.endpoint", 0},
		{"otel resource name", "logging.format: json", "logging.format: json\notel.resource: {\"Node ID\": n1}", CodeInvalidValue, "otel.resource/\"Node ID\"", 0},
		{"otel resource service name", "logging.format: json", "logging.format: json\notel.resource: {service.name: other}", CodeInvalidValue, "otel.resource/service.name", 0},
		{"otel resource own attribute", "logging.format: json", "logging.format: json\notel.resource: {switchpost.role: queue}", CodeInvalidValue, "otel.resource/switchpost.role", 0},
		{"otel unknown tls profile", "logging.format: json", "logging.format: json\notel.tls: {otel.tls_profile_ref: missing}", CodeUnknownReference, "otel.tls/otel.tls_profile_ref", 0},
		{"otel sampler unknown", "logging.format: json", "logging.format: json\notel.sampler: always_on", CodeInvalidValue, "otel.sampler", 0},
		{"otel interval range", "logging.format: json", "logging.format: json\notel.interval: \"100ms\"", CodeOutOfRange, "otel.interval", 0},
		{"prometheus unknown tls profile", "logging.format: json", "logging.format: json\nprometheus.scrape:\n  prometheus.tls_profile_ref: missing", CodeUnknownReference, "prometheus.scrape/prometheus.tls_profile_ref", 0},
		{"admin principal comma", "logging.format: json", "logging.format: json\nadmin.roles:\n  ops:\n    admin.permissions: [inspect]\n    admin.principals: [\"ops,deploy\"]", CodeInvalidValue, "admin.roles/ops/admin.principals/0", 0},
		{"admin principal", "logging.format: json", "logging.format: json\nadmin.roles:\n  ops:\n    admin.permissions: [inspect]\n    admin.principals: [\"ops example\"]", CodeInvalidValue, "admin.roles/ops/admin.principals/0", 7},
		{"admin no users", "logging.format: json", "logging.format: json\nadmin.roles:\n  ops:\n    admin.permissions: [inspect]", CodeRequired, "admin.roles/ops/admin.users", 6},
		{"unknown field", "logging.format: json", "logging.format: json\nlogging.colour: true", CodeUnknownField, "logging.colour", 4},
		{"misspelled nested field", "    smtp.ehlo_name:", "    smtp:\n      ehlo_nmea: x\n    smtp.ehlo_name:", CodeUnknownField, "core.instances/mx.Kunde.example/smtp.ehlo_nmea", 38},
		{"mixed spelling", "logging.format: json", "logging.format: json\nlogging:\n  level: info", CodeMixedSpelling, "logging", 4},
		{"undeclared environment", "logging.format: json", "logging.format: json\ncore.env_ref: test", CodeUnknownEnvironment, "core.env_ref", 4},
		{"environment name", "logging.format: json", "logging.format: json\ncore.env_ref: \"a b\"", CodeInvalidValue, "core.env_ref", 4},
		{"include list type", "logging.format: json", "logging.format: json\ncore.includes: {core.required: x.yaml}", CodeWrongType, "core.includes/core.required", 4},
		{"include unknown field", "logging.format: json", "logging.format: json\ncore.includes: {core.mandatory: [x.yaml]}", CodeUnknownField, "core.includes/core.mandatory", 4},
		{"include missing", "logging.format: json", "logging.format: json\ncore.includes: {core.required: [absent.yaml]}", CodeIncludeMissing, "core.includes/core.required/0", 4},
		{"patch not a list", "logging.format: json", "logging.format: json\ncore.patch: {}", CodeWrongType, "core.patch", 4},
		{"wrong enum", "logging.format: json", "logging.format: xml", CodeInvalidValue, "logging.format", 3},
		{"value not implemented", "queue.type: file", "queue.type: redis", CodeValueNotImplemented, "core.instances/mx.Kunde.example/queue.store/queue.type", 33},
		{"postgresql store with a directory", "queue.type: file", "queue.type: postgresql", CodeConflict, "core.instances/mx.Kunde.example/queue.store/queue.directory", 34},
		{"postgresql store without a profile", "queue.type: file", "queue.type: postgresql", CodeUnknownReference, "core.instances/mx.Kunde.example/queue.store/queue.profile_ref", 33},
		{"file store with a namespace", "queue.type: file", "queue.type: file\n      queue.namespace: ns", CodeConflict, "core.instances/mx.Kunde.example/queue.store/queue.namespace", 34},
		{"tcp endpoint without a password", "logging.format: json", "logging.format: json\ntls.profiles: {t: {tls.min_version: \"1.2\"}}\npostgresql.profiles:\n  db:\n    postgresql.endpoint: \"db.example.test:5432\"\n    postgresql.tls_profile_ref: t\n    postgresql.database: sp\n    postgresql.username: sp", CodeRequired, "postgresql.profiles/db/postgresql.password", 0},
		{"tls on a socket", "logging.format: json", "logging.format: json\ntls.profiles: {t: {tls.min_version: \"1.2\"}}\npostgresql.profiles:\n  db:\n    postgresql.endpoint: /run/postgresql/.s.PGSQL.5432\n    postgresql.tls_profile_ref: t\n    postgresql.database: sp\n    postgresql.username: sp", CodeConflict, "postgresql.profiles/db/postgresql.tls_profile_ref", 0},
		{"tcp endpoint without TLS", "logging.format: json", "logging.format: json\npostgresql.profiles:\n  db:\n    postgresql.endpoint: \"db.example.test:5432\"\n    postgresql.database: sp\n    postgresql.username: sp", CodeRequired, "postgresql.profiles/db/postgresql.tls_profile_ref", 0},
		{"endpoint not a socket file", "logging.format: json", "logging.format: json\npostgresql.profiles:\n  db:\n    postgresql.endpoint: \"/run/postgresql/socket\"\n    postgresql.database: sp\n    postgresql.username: sp", CodeInvalidValue, "postgresql.profiles/db/postgresql.endpoint", 6},
		{"relay permit without a relay host", "    smtp.ehlo_name:", "    smtpd.relay_default: permit\n    smtp.ehlo_name:", CodeRequired, "core.instances/mx.Kunde.example/smtpd.relay_default", 37},
		{"grpc transport without a host", "routing.transport: smtp", "routing.transport: grpc", CodeConflict, "routing.routes/relay.example.test/smtp.next_hop", 0},
		{"string needs quotes", "core.hostname: \"mx.example.test\"", "core.hostname: 2026-01-01", CodeQuoteValue, "core.instances/mx.Kunde.example/core.hostname", 16},
		{"bool as string", "smtp.final_delivery: true", "smtp.final_delivery: \"true\"", CodeWrongType, "routing.routes/mailbox/smtp.final_delivery", 9},
		{"bool yes", "smtp.final_delivery: true", "smtp.final_delivery: yes", CodeWrongType, "routing.routes/mailbox/smtp.final_delivery", 9},
		{"octal int", "smtpd.port: 2525", "smtpd.port: 0o14", CodeWrongType, "core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.port", 21},
		{"float int", "smtpd.port: 2525", "smtpd.port: 1e3", CodeWrongType, "core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.port", 21},
		{"quoted int", "smtpd.port: 2525", "smtpd.port: \"2525\"", CodeWrongType, "core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.port", 21},
		{"port range", "smtpd.port: 2525", "smtpd.port: 65536", CodeOutOfRange, "core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.port", 21},
		{"fractional duration", "queue.initial_interval: \"1m\"", "queue.initial_interval: \"1.5m\"", CodeInvalidValue, "core.instances/mx.Kunde.example/queue.retry/queue.initial_interval", 36},
		{"zero duration", "queue.initial_interval: \"1m\"", "queue.initial_interval: \"0s\"", CodeInvalidValue, "core.instances/mx.Kunde.example/queue.retry/queue.initial_interval", 36},
		{"null not allowed", "logging.format: json", "logging.format:", CodeNullNotAllowed, "logging.format", 3},
		{"missing required", "    core.hostname: \"mx.example.test\"\n", "", CodeRequired, "core.instances/mx.Kunde.example/core.hostname", 16},
		{"empty list", "smtpd.addresses: [\"127.0.0.1\", \"::1\"]", "smtpd.addresses: []", CodeEmptyList, "core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.addresses", 20},
		{"bad address", "\"::1\"]", "\"::1%lo0\"]", CodeInvalidValue, "core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.addresses/1", 20},
		{"relative path", "\"/var/spool/switchpost-test/queue\"", "\"spool/queue\"", CodeInvalidValue, "core.instances/mx.Kunde.example/queue.store/queue.directory", 34},
		{"bad postmaster", "\"postmaster@example.test\"", "\"postmaster\"", CodeInvalidValue, "core.postmaster", 2},
		{"postmaster with name", "\"postmaster@example.test\"", "\"Ops <ops@example.test>\"", CodeInvalidValue, "core.postmaster", 2},
		{"postmaster domain literal", "\"postmaster@example.test\"", "\"ops@[192.0.2.1]\"", CodeInvalidValue, "core.postmaster", 2},
		{"bad next hop", "\"[2001:db8::25]:2525\"", "\"mx.example.test\"", CodeInvalidValue, "routing.routes/relay.example.test/smtp.next_hop", 12},
		{"return path without final delivery", "    smtp.final_delivery: true", "    smtp.delivery_headers: {smtp.return_path: true}", CodeConflict, "routing.routes/mailbox/smtp.delivery_headers/smtp.return_path", 0},
		{"remove a signature", "    smtp.final_delivery: true", "    smtp.final_delivery: true\n    smtp.delivery_headers: {smtp.remove: [X-Internal, DKIM-Signature]}", CodeConflict, "routing.routes/mailbox/smtp.delivery_headers/smtp.remove/1", 0},
		{"remove message instance", "    smtp.final_delivery: true", "    smtp.final_delivery: true\n    smtp.delivery_headers: {smtp.remove: [message-INSTANCE]}", CodeConflict, "routing.routes/mailbox/smtp.delivery_headers/smtp.remove/0", 0},
		{"remove twice", "    smtp.final_delivery: true", "    smtp.final_delivery: true\n    smtp.delivery_headers: {smtp.remove: [X-Internal, x-internal]}", CodeConflict, "routing.routes/mailbox/smtp.delivery_headers/smtp.remove/1", 0},
		{"remove a bad name", "    smtp.final_delivery: true", "    smtp.final_delivery: true\n    smtp.delivery_headers: {smtp.remove: [\"X Internal\"]}", CodeInvalidValue, "routing.routes/mailbox/smtp.delivery_headers/smtp.remove/0", 0},
		{"delivery header typo", "    smtp.final_delivery: true", "    smtp.final_delivery: true\n    smtp.delivery_headers: {smtp.delivered_too: true}", CodeUnknownField, "routing.routes/mailbox/smtp.delivery_headers/smtp.delivered_too", 0},
		{"tls on a unix socket", "smtp.final_delivery: true", "smtp.final_delivery: true\n    smtp.tls_policy: may", CodeConflict, "routing.routes/mailbox/smtp.tls_policy", 0},
		{"auth without verify", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.auth: {smtp.mechanism: plain, smtp.username: u, smtp.password: \"${file:/run/secrets/p}\"}", CodeConflict, "routing.routes/relay.example.test/smtp.auth", 0},
		{"auth on lmtp", "routing.transport: smtp\n    smtp.next_hop: \"[2001:db8::25]:2525\"", "routing.transport: lmtp\n    smtp.next_hop: \"[2001:db8::25]:2525\"\n    smtp.tls_policy: verify\n    smtp.auth: {smtp.mechanism: plain, smtp.username: u, smtp.password: \"${file:/run/secrets/p}\"}", CodeConflict, "routing.routes/relay.example.test/smtp.auth", 0},
		{"empty auth block", "smtp.next_hop: \"[2001:db8::25]:2525\"", "smtp.next_hop: \"[2001:db8::25]:2525\"\n    smtp.tls_policy: verify\n    smtp.auth: {}", CodeRequired, "routing.routes/relay.example.test/smtp.auth/smtp.mechanism", 0},
		{"auth on a socket", "smtp.final_delivery: true", "smtp.final_delivery: true\n    smtp.auth: {smtp.mechanism: plain, smtp.username: u, smtp.password: \"${file:/run/secrets/p}\"}", CodeConflict, "routing.routes/mailbox/smtp.auth", 0},
		{"auth without password", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.tls_policy: verify\n    smtp.auth: {smtp.mechanism: plain, smtp.username: u}", CodeRequired, "routing.routes/relay.example.test/smtp.auth/smtp.password", 0},
		{"auth without mechanism", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.tls_policy: verify\n    smtp.auth: {smtp.username: u, smtp.password: \"${file:/run/secrets/p}\"}", CodeRequired, "routing.routes/relay.example.test/smtp.auth/smtp.mechanism", 0},
		{"auth user name", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.tls_policy: verify\n    smtp.auth: {smtp.mechanism: plain, smtp.username: \"\", smtp.password: \"${file:/run/secrets/p}\"}", CodeInvalidValue, "routing.routes/relay.example.test/smtp.auth/smtp.username", 0},
		{"auth mechanism login", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.tls_policy: verify\n    smtp.auth: {smtp.mechanism: login, smtp.username: u, smtp.password: \"${file:/run/secrets/p}\"}", CodeInvalidValue, "routing.routes/relay.example.test/smtp.auth/smtp.mechanism", 0},
		{"tls profile without verify", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.tls_profile_ref: mail", CodeConflict, "routing.routes/relay.example.test/smtp.tls_profile_ref", 0},
		{"tlsrpt unknown organization", "    smtp.ehlo_name: \"mx.example.test\"", "    smtp.ehlo_name: \"mx.example.test\"\n    tlsrpt.organization_ref: nothing", CodeUnknownReference, "core.instances/mx.Kunde.example/tlsrpt.organization_ref", 0},
		{"tlsrpt profile without a client certificate", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"reports.example.test:9443\", tlsrpt.tls_profile_ref: ca}}", CodeConflict, "tlsrpt.organizations/example/tlsrpt.tls_profile_ref", 0},
		{"tlsrpt batch above the buffer", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"reports.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.max_batch_bytes: 2097152, tlsrpt.max_pending_bytes: 1048576}}", CodeConflict, "tlsrpt.organizations/example/tlsrpt.max_batch_bytes", 0},
		{"tlsrpt service without client auth", "logging.format: json", "logging.format: json\ntls.profiles: {srv: {tls.certificates: [{tls.chain: \"${file:/etc/ssl/c.pem}\", tls.private_key: \"${file:/etc/ssl/k.pem}\"}]}}\ndns.profiles: {r: {dns.servers: [127.0.0.1], dns.transport: udp}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\", tlsrpt.tls_profile_ref: srv, tlsrpt.dns_profile_ref: r}", CodeConflict, "tlsrpt.service/tlsrpt.tls_profile_ref", 0},
		{"tlsrpt service organization without sources", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.sender: \"r@example.test\", tlsrpt.directory: /var/lib/r}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\"}", CodeRequired, "tlsrpt.organizations/example/tlsrpt.sources", 0},
		{"tlsrpt retention shorter than the retry", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.sender: \"r@example.test\", tlsrpt.sources: [mx], tlsrpt.directory: /var/lib/r, tlsrpt.retention: 48h, tlsrpt.retry_window: 72h}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\"}", CodeConflict, "tlsrpt.organizations/example/tlsrpt.retention", 0},
		{"quota same window twice", "logging.format: json", "logging.format: json\nsmtpd.rate_limits: {a: {smtpd.key: client_ip, smtpd.windows: [{smtpd.window: 1h, smtpd.max_messages: 5}, {smtpd.window: 60m, smtpd.max_final_recipients: 9}]}}", CodeConflict, "smtpd.rate_limits/a/smtpd.windows/1/smtpd.window", 0},
		{"quota window without limit", "logging.format: json", "logging.format: json\nsmtpd.rate_limits: {a: {smtpd.key: client_ip, smtpd.windows: [{smtpd.window: 1h}]}}", CodeRequired, "smtpd.rate_limits/a/smtpd.windows/0", 0},
		{"quota unknown reference", "    core.hostname: \"mx.example.test\"", "    core.hostname: \"mx.example.test\"\n    smtpd.rate_limits_ref: [none]", CodeUnknownReference, "core.instances/mx.Kunde.example/smtpd.rate_limits_ref/0", 0},
		{"quota two of one key type", "    smtp.next_hop: \"[2001:db8::25]:2525\"\n\ncore.instances:\n  \"mx.Kunde.example\":\n    core.hostname: \"mx.example.test\"", "    smtp.next_hop: \"[2001:db8::25]:2525\"\nsmtpd.rate_limits: {a: {smtpd.key: client_ip, smtpd.windows: [{smtpd.window: 1h, smtpd.max_messages: 5}]}, b: {smtpd.key: client_ip, smtpd.windows: [{smtpd.window: 1m, smtpd.max_messages: 1}]}}\n\ncore.instances:\n  \"mx.Kunde.example\":\n    core.hostname: \"mx.example.test\"\n    smtpd.rate_limits_ref: [a, b]", CodeConflict, "core.instances/mx.Kunde.example/smtpd.rate_limits_ref/1", 0},
		{"budget unknown default profile", "    smtp.next_hop: \"[2001:db8::25]:2525\"", "    smtp.next_hop: \"[2001:db8::25]:2525\"\n    smtp.default_destination_limit_ref: none", CodeUnknownReference, "routing.routes/relay.example.test/smtp.default_destination_limit_ref", 0},
		{"budget map value unknown", "    smtp.next_hop: \"[2001:db8::25]:2525\"", "    smtp.next_hop: \"[2001:db8::25]:2525\"\n    smtp.destination_limit_map_ref: limits\n    smtp.default_destination_limit_ref: std\nsmtp.rate_limits: {std: {smtp.windows: [{smtp.window: 1m, smtp.max_recipient_attempts: 10}]}}", CodeUnknownReference, "routing.routes/relay.example.test/smtp.destination_limit_map_ref", 0},
		{"budget source not canonical", "    core.hostname: \"mx.example.test\"", "    core.hostname: \"mx.example.test\"\n    smtp.rate_state_directory: /var/lib/r\n    smtp.source_ip_limits: {\"2001:DB8::10\": {smtp.window: 1h, smtp.max_recipient_attempts: 10}}", CodeInvalidValue, "core.instances/mx.Kunde.example/smtp.source_ip_limits/2001:DB8::10", 0},
		{"budget map spellings", "    smtp.next_hop: \"[2001:db8::25]:2525\"\n\ncore.instances:\n  \"mx.Kunde.example\":\n    core.hostname: \"mx.example.test\"", "    smtp.next_hop: \"[2001:db8::25]:2525\"\n    smtp.destination_limit_map_ref: limits\n    smtp.default_destination_limit_ref: std\nsmtp.rate_limits: {std: {smtp.windows: [{smtp.window: 1m, smtp.max_recipient_attempts: 10}]}}\n\ncore.instances:\n  \"mx.Kunde.example\":\n    core.hostname: \"mx.example.test\"\n    smtp.rate_state_directory: /var/lib/r\n    lookup.maps: {limits: {lookup.type: static, lookup.entries: {\"bücher.example\": std, \"XN--BCHER-KVA.example.\": std}}}", CodeConflict, "core.instances/mx.Kunde.example/lookup.maps/limits/lookup.entries/bücher.example", 0},
		{"budget map full stop", "    smtp.next_hop: \"[2001:db8::25]:2525\"\n\ncore.instances:\n  \"mx.Kunde.example\":\n    core.hostname: \"mx.example.test\"", "    smtp.next_hop: \"[2001:db8::25]:2525\"\n    smtp.destination_limit_map_ref: limits\n    smtp.default_destination_limit_ref: std\nsmtp.rate_limits: {std: {smtp.windows: [{smtp.window: 1m, smtp.max_recipient_attempts: 10}]}}\n\ncore.instances:\n  \"mx.Kunde.example\":\n    core.hostname: \"mx.example.test\"\n    smtp.rate_state_directory: /var/lib/r\n    lookup.maps: {limits: {lookup.type: static, lookup.entries: {\"bücher.example\": std, \"bücher.example。\": std}}}", CodeConflict, "core.instances/mx.Kunde.example/lookup.maps/limits/lookup.entries/bücher.example。", 0},
		{"budget without counters", "    core.hostname: \"mx.example.test\"", "    core.hostname: \"mx.example.test\"\n    smtp.source_ip_limits: {\"192.0.2.10\": {smtp.window: 1h, smtp.max_recipient_attempts: 10}}", CodeRequired, "core.instances/mx.Kunde.example/smtp.rate_state_directory", 0},
		{"tlsrpt mail without a key", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.transports: [https, mailto], tlsrpt.dkim_selector: s}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\", tlsrpt.submission: \"127.0.0.1:25\"}", CodeRequired, "tlsrpt.organizations/example/tlsrpt.dkim_key", 0},
		{"tlsrpt mail without a server", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.transports: [mailto], tlsrpt.dkim_selector: s, tlsrpt.dkim_key: \"${file:/run/secrets/dkim}\"}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\"}", CodeRequired, "tlsrpt.service/tlsrpt.submission", 0},
		{"tlsrpt mail in cleartext", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.transports: [mailto], tlsrpt.dkim_selector: s, tlsrpt.dkim_key: \"${file:/run/secrets/dkim}\"}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\", tlsrpt.submission: \"mail.example.test:25\"}", CodeRequired, "tlsrpt.service/tlsrpt.submission_tls_profile_ref", 0},
		{"tlsrpt database missing", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.storage: postgresql}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\"}", CodeRequired, "tlsrpt.organizations/example/tlsrpt.storage_profile_ref", 0},
		{"tlsrpt database unknown", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.storage: postgresql, tlsrpt.storage_profile_ref: nope}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\"}", CodeUnknownReference, "tlsrpt.organizations/example/tlsrpt.storage_profile_ref", 0},
		{"tlsrpt database and directory", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.storage: postgresql, tlsrpt.storage_profile_ref: nope, tlsrpt.directory: /var/lib/r}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\"}", CodeConflict, "tlsrpt.organizations/example/tlsrpt.directory", 0},
		{"tlsrpt journal with a database", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.storage_profile_ref: nope, tlsrpt.directory: /var/lib/r}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\"}", CodeConflict, "tlsrpt.organizations/example/tlsrpt.storage_profile_ref", 0},
		{"tlsrpt reports into the journal", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.directory: /var/lib/r, tlsrpt.receive_reports: true, tlsrpt.receive_domains: [example.test], tlsrpt.receive_directory: /var/lib/r}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\"}", CodeConflict, "tlsrpt.organizations/example/tlsrpt.receive_directory", 0},
		{"tlsrpt reports without a listener", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.directory: /var/lib/r, tlsrpt.receive_reports: true, tlsrpt.receive_domains: [example.test], tlsrpt.receive_directory: /var/lib/in}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\"}", CodeRequired, "tlsrpt.service/tlsrpt.receive_listen", 0},
		{"tlsrpt reports without a certificate", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.directory: /var/lib/r, tlsrpt.receive_reports: true, tlsrpt.receive_domains: [example.test], tlsrpt.receive_directory: /var/lib/in}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\", tlsrpt.receive_listen: \"192.0.2.1:443\", tlsrpt.receive_tls_profile_ref: ca}", CodeRequired, "tlsrpt.service/tlsrpt.receive_tls_profile_ref", 0},
		{"tlsrpt domains without reports", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.directory: /var/lib/r, tlsrpt.receive_domains: [example.test]}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\"}", CodeConflict, "tlsrpt.organizations/example/tlsrpt.receive_reports", 0},
		{"tlsrpt submission without the service", "logging.format: json", "logging.format: json\ntlsrpt.service: {tlsrpt.submission: \"127.0.0.1:25\"}", CodeRequired, "tlsrpt.service/tlsrpt.listen", 0},
		{"tlsrpt reports asking for certificates", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}, web: {tls.client_auth: request, tls.certificates: [{tls.chain: \"${file:/c}\", tls.private_key: \"${file:/k}\"}]}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.receive_reports: true, tlsrpt.receive_domains: [example.test], tlsrpt.receive_directory: /var/lib/in}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\", tlsrpt.receive_listen: \"192.0.2.1:443\", tlsrpt.receive_tls_profile_ref: web}", CodeConflict, "tlsrpt.service/tlsrpt.receive_tls_profile_ref", 0},
		{"tlsrpt key without mail", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: \"r.example.test:9443\", tlsrpt.tls_profile_ref: ca, tlsrpt.dkim_selector: s}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\"}", CodeConflict, "tlsrpt.organizations/example/tlsrpt.transports", 0},
		{"tlsrpt endpoint without a port", "logging.format: json", "logging.format: json\ntls.profiles: {ca: {tls.ca_file: /etc/ssl/ca.pem}}\ntlsrpt.organizations: {example: {tlsrpt.endpoint: reports.example.test, tlsrpt.tls_profile_ref: ca}}", CodeInvalidValue, "tlsrpt.organizations/example/tlsrpt.endpoint", 0},
		{"unknown tls profile", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.tls_policy: verify\n    smtp.tls_profile_ref: nothing", CodeUnknownReference, "routing.routes/relay.example.test/smtp.tls_profile_ref", 0},
		{"dane without mx", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.tls_policy: dane", CodeConflict, "routing.routes/relay.example.test/smtp.tls_policy", 0},
		{"fingerprint without pins", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.tls_policy: fingerprint", CodeConflict, "routing.routes/relay.example.test/smtp.spki_sha256", 0},
		{"route name outside the label charset", "  \"relay.example.test\":", "  \"Relay-EU\":", CodeInvalidValue, "routing.routes/Relay-EU", 0},
		{"control character", "core.hostname: \"mx.example.test\"", "core.hostname: \"mx\\u0007.example.test\"", CodeInvalidValue, "core.instances/mx.Kunde.example/core.hostname", 16},
		{"file ref in plain field", "core.hostname: \"mx.example.test\"", "core.hostname: \"${file:/etc/hostname}\"", CodeFileRefNotAllowed, "core.instances/mx.Kunde.example/core.hostname", 16},
		{"other substitution", "core.hostname: \"mx.example.test\"", "core.hostname: \"${env:HOST}\"", CodeUnsupportedSubst, "core.instances/mx.Kunde.example/core.hostname", 16},
		{"unknown route", "smtpd.route_ref: mailbox", "smtpd.route_ref: mailbx", CodeUnknownReference, "core.instances/mx.Kunde.example/smtpd.inbound_domains/0/smtpd.route_ref", 0},
		{"duplicate domain", "smtpd.domain: \"relay.example.test\"", "smtpd.domain: \"Example.TEST\"", CodeConflict, "core.instances/mx.Kunde.example/smtpd.inbound_domains/1/smtpd.domain", 0},
		{"shared spool", "\"/var/spool/switchpost-test/queue\"", "\"/var/spool/switchpost-test/staging/q\"", CodeConflict, "core.instances/mx.Kunde.example/queue.store/queue.directory", 0},
		{"listener above instance", "smtpd.max_connections: 20", "smtpd.max_connections: 200", CodeConflict, "core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.max_connections", 0},
		{"interval order", "queue.initial_interval: \"1m\"", "queue.initial_interval: \"5h\"", CodeConflict, "core.instances/mx.Kunde.example/queue.retry/queue.initial_interval", 0},
		{"route loops to own listener", "\"[2001:db8::25]:2525\"", "\"[::1]:2525\"", CodeConflict, "core.instances/mx.Kunde.example/smtpd.inbound_domains/1/smtpd.route_ref", 0},
		{"route loops via localhost", "\"[2001:db8::25]:2525\"", "\"localhost:2525\"", CodeConflict, "core.instances/mx.Kunde.example/smtpd.inbound_domains/1/smtpd.route_ref", 0},
		{"postmaster not served", "core.postmaster: \"postmaster@example.test\"", "core.postmaster: \"postmaster@elsewhere.test\"", CodeConflict, "core.postmaster", 0},
		{"no postmaster", "core.postmaster: \"postmaster@example.test\"\n", "", CodeRequired, "core.instances/mx.Kunde.example/core.postmaster", 0},
		{"wrong container", "    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", "    smtpd.limits: 5", CodeWrongType, "core.instances/mx.Kunde.example/smtpd.limits", 23},
		{"admission grace at the data timeout", "    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", "    smtpd.admission:\n      smtpd.min_data_bytes_per_second: 100\n      smtpd.progress_grace: \"10m\"\n    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", CodeInvalidValue, "core.instances/mx.Kunde.example/smtpd.admission/smtpd.progress_grace", 0},
		{"admission window range", "    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", "    smtpd.admission:\n      smtpd.window: \"2h\"\n    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", CodeOutOfRange, "core.instances/mx.Kunde.example/smtpd.admission/smtpd.window", 0},
		{"submission without TLS", "smtpd.protocol: smtp", "smtpd.protocol: submission", CodeConflict, "core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.tls_mode", 0},
		{"submission with optional STARTTLS", "smtpd.max_connections: 20", "smtpd.max_connections: 20\n        smtpd.tls_mode: starttls\n        smtpd.tls_profile_ref: mail", CodeUnknownReference, "core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.tls_profile_ref", 0},
		{"TLS mode without profile", "smtpd.max_connections: 20", "smtpd.max_connections: 20\n        smtpd.tls_mode: implicit", CodeConflict, "core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.tls_profile_ref", 0},
		{"profile without TLS mode", "smtpd.max_connections: 20", "smtpd.max_connections: 20\n        smtpd.tls_profile_ref: mail", CodeConflict, "core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.tls_mode", 0},
		{"LMTP with TLS", "smtpd.protocol: smtp", "smtpd.protocol: lmtp\n        smtpd.tls_mode: starttls\n        smtpd.tls_profile_ref: mail", CodeValueNotImplemented, "core.instances/mx.Kunde.example/smtpd.listeners/test/smtpd.tls_mode", 0},
		{"client auth without CA", "logging.format: json", "logging.format: json\ntls.profiles:\n  mail:\n    tls.certificates:\n      - tls.chain: \"${file:/etc/ssl/c.pem}\"\n        tls.private_key: \"${file:/etc/ssl/k.pem}\"\n    tls.client_auth: verify_if_given", CodeConflict, "tls.profiles/mail/tls.client_ca_file", 0},
		{"CA without client auth", "logging.format: json", "logging.format: json\ntls.profiles:\n  mail:\n    tls.certificates:\n      - tls.chain: \"${file:/etc/ssl/c.pem}\"\n        tls.private_key: \"${file:/etc/ssl/k.pem}\"\n    tls.client_ca_file: \"/etc/ssl/ca.pem\"", CodeConflict, "tls.profiles/mail/tls.client_ca_file", 0},
		{"request with CA", "logging.format: json", "logging.format: json\ntls.profiles:\n  mail:\n    tls.certificates:\n      - tls.chain: \"${file:/etc/ssl/c.pem}\"\n        tls.private_key: \"${file:/etc/ssl/k.pem}\"\n    tls.client_auth: request\n    tls.client_ca_file: /etc/ssl/ca.pem", CodeConflict, "tls.profiles/mail/tls.client_ca_file", 0},
		{"CRL without CA", "logging.format: json", "logging.format: json\ntls.profiles:\n  mail:\n    tls.certificates:\n      - tls.chain: \"${file:/etc/ssl/c.pem}\"\n        tls.private_key: \"${file:/etc/ssl/k.pem}\"\n    tls.client_auth: request\n    tls.client_crl_file: /etc/ssl/crl.pem", CodeConflict, "tls.profiles/mail/tls.client_crl_file", 0},
		{"CRL for the TLS reporting service", "logging.format: json", "logging.format: json\ntls.profiles:\n  mail:\n    tls.certificates:\n      - tls.chain: \"${file:/etc/ssl/c.pem}\"\n        tls.private_key: \"${file:/etc/ssl/k.pem}\"\n    tls.client_auth: require_and_verify\n    tls.client_ca_file: /etc/ssl/ca.pem\n    tls.client_crl_file: /etc/ssl/crl.pem\ndns.profiles: {r: {dns.servers: [127.0.0.1], dns.transport: udp}}\ntlsrpt.service: {tlsrpt.listen: \"127.0.0.1:9443\", tlsrpt.tls_profile_ref: mail, tlsrpt.dns_profile_ref: r}", CodeValueNotImplemented, "tlsrpt.service/tlsrpt.tls_profile_ref", 0},
		{"short fingerprint", "    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", "    smtpd.relay_rules:\n      - smtpd.when: {smtpd.tls_client_fingerprint_in: [\"ab:cd\"]}\n        smtpd.action: permit\n    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", CodeInvalidValue, "core.instances/mx.Kunde.example/smtpd.relay_rules/0/smtpd.when/smtpd.tls_client_fingerprint_in/0", 0},
		{"fingerprint with misplaced colons", "    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", "    smtpd.rcpt_rules:\n      - smtpd.when: {smtpd.tls_client_fingerprint_in: [\"a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a:a\"]}\n        smtpd.action: permit\n    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", CodeInvalidValue, "core.instances/mx.Kunde.example/smtpd.rcpt_rules/0/smtpd.when/smtpd.tls_client_fingerprint_in/0", 0},
		{"TLS 1.1", "logging.format: json", "logging.format: json\ntls.profiles:\n  mail:\n    tls.certificates:\n      - tls.chain: \"${file:/etc/ssl/c.pem}\"\n        tls.private_key: \"${file:/etc/ssl/k.pem}\"\n    tls.min_version: \"1.1\"", CodeInvalidValue, "tls.profiles/mail/tls.min_version", 0},
		// M3.4 WP-2b: mx routes and resolver profiles.
		{"mx without a resolver", "\"[2001:db8::25]:2525\"", "mx", CodeRequired, "core.instances/mx.Kunde.example/dns.profile_ref", 0},
		{"mx with an unknown resolver", "    smtp.ehlo_name:", "    dns.profile_ref: nothing\n    smtp.ehlo_name:", CodeUnknownReference, "core.instances/mx.Kunde.example/dns.profile_ref", 0},
		{"mx over lmtp", "routing.transport: smtp\n    smtp.next_hop: \"[2001:db8::25]:2525\"", "routing.transport: lmtp\n    smtp.next_hop: mx", CodeConflict, "routing.routes/relay.example.test/routing.transport", 0},
		{"account access without map", "    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", "    smtpd.rcpt_rules:\n      - smtpd.use: account_access\n    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", CodeRequired, "core.instances/mx.Kunde.example/smtpd.rcpt_rules/0/smtpd.map_ref", 0},
		{"sender null and not null", "    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", "    smtpd.rcpt_rules:\n      - smtpd.when: {smtpd.sender_is_null: true, smtpd.sender_is_not_null: true}\n        smtpd.action: reject\n    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", CodeConflict, "core.instances/mx.Kunde.example/smtpd.rcpt_rules/0/smtpd.when/smtpd.sender_is_not_null", 0},
		{"mail sender null and not null", "    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", "    smtpd.mail_from_rules:\n      - smtpd.when: {smtpd.sender_is_null: true, smtpd.sender_is_not_null: true}\n        smtpd.action: reject\n    smtpd.limits:\n      smtpd.max_message_bytes: 1048576", CodeConflict, "core.instances/mx.Kunde.example/smtpd.mail_from_rules/0/smtpd.when/smtpd.sender_is_not_null", 0},
		{"temporary reply not RE2", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.temporary_replies: [\"^final 554 (?=x)\"]", CodeInvalidValue, "routing.routes/relay.example.test/smtp.temporary_replies/0", 0},
		{"origin to exchangers", "\"[2001:db8::25]:2525\"", "mx\n    smtp.provenance: {smtp.xforward: true, smtp.attributes: [ADDR]}", CodeConflict, "routing.routes/relay.example.test/smtp.provenance", 0},
		{"origin without attributes", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.provenance: {smtp.xforward: true}", CodeRequired, "routing.routes/relay.example.test/smtp.provenance/smtp.attributes", 0},
		{"XCLIENT without the address", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.provenance: {smtp.xclient: true, smtp.attributes: [NAME]}", CodeRequired, "routing.routes/relay.example.test/smtp.provenance/smtp.attributes", 0},
		{"IDENT over XCLIENT", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.provenance: {smtp.xclient: true, smtp.attributes: [ADDR, IDENT]}", CodeConflict, "routing.routes/relay.example.test/smtp.provenance/smtp.attributes/1", 0},
		{"origin attribute twice", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.provenance: {smtp.xforward: true, smtp.attributes: [ADDR, ADDR]}", CodeConflict, "routing.routes/relay.example.test/smtp.provenance/smtp.attributes/1", 0},
		{"LOGIN as an attribute", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.provenance: {smtp.xforward: true, smtp.attributes: [LOGIN]}", CodeInvalidValue, "routing.routes/relay.example.test/smtp.provenance/smtp.attributes/0", 0},
		{"chunking without a session", "routing.transport: smtp\n    smtp.next_hop: \"[2001:db8::25]:2525\"", "routing.transport: discard\n    smtp.chunking: true", CodeConflict, "routing.routes/relay.example.test/smtp.chunking", 0},
		{"reuse without a transaction", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.connection_reuse: {smtp.enabled: true, smtp.max_transactions: 0}", CodeOutOfRange, "routing.routes/relay.example.test/smtp.connection_reuse/smtp.max_transactions", 0},
		{"negative idle time", "\"[2001:db8::25]:2525\"", "\"[2001:db8::25]:2525\"\n    smtp.connection_reuse: {smtp.enabled: true, smtp.idle_timeout: \"-1s\"}", CodeInvalidValue, "routing.routes/relay.example.test/smtp.connection_reuse/smtp.idle_timeout", 0},
		{"mx with pins", "\"[2001:db8::25]:2525\"", "mx\n    smtp.tls_policy: fingerprint\n    smtp.spki_sha256: [" + strings.Repeat("a", 64) + "]", CodeConflict, "routing.routes/relay.example.test/smtp.tls_policy", 0},
		{"bind not an address", "smtp.next_hop: \"[2001:db8::25]:2525\"", "smtp.next_hop: \"[2001:db8::25]:2525\"\n    smtp.bind_ipv4: \"192.0.2.300\"", CodeInvalidValue, "routing.routes/relay.example.test/smtp.bind_ipv4", 0},
		{"bind wrong family", "smtp.next_hop: \"[2001:db8::25]:2525\"", "smtp.next_hop: \"[2001:db8::25]:2525\"\n    smtp.bind_ipv4: \"2001:db8::10\"", CodeInvalidValue, "routing.routes/relay.example.test/smtp.bind_ipv4", 0},
		{"bind mapped address", "    smtp.ehlo_name: \"mx.example.test\"", "    smtp.ehlo_name: \"mx.example.test\"\n    smtp.bind_ipv6: \"::ffff:192.0.2.10\"", CodeInvalidValue, "core.instances/mx.Kunde.example/smtp.bind_ipv6", 0},
		{"both families disabled", "smtp.next_hop: \"[2001:db8::25]:2525\"", "smtp.next_hop: \"[2001:db8::25]:2525\"\n    smtp.bind_ipv4: disabled\n    smtp.bind_ipv6: disabled", CodeConflict, "routing.routes/relay.example.test/smtp.bind_ipv4", 0},
		{"literal next hop of a disabled family", "smtp.next_hop: \"[2001:db8::25]:2525\"", "smtp.next_hop: \"[2001:db8::25]:2525\"\n    smtp.bind_ipv6: disabled", CodeConflict, "routing.routes/relay.example.test/smtp.next_hop", 0},
		{"bind on a unix next hop", "    smtp.final_delivery: true", "    smtp.final_delivery: true\n    smtp.bind_ipv4: \"192.0.2.10\"", CodeConflict, "routing.routes/mailbox/smtp.next_hop", 0},
		{"resolver by name", "logging.format: json", "logging.format: json\ndns.profiles:\n  r:\n    dns.servers: [\"resolver.example.test\"]\n    dns.server_name: \"resolver.example.test\"\n    dns.tls_profile_ref: x", CodeInvalidValue, "dns.profiles/r/dns.servers/0", 0},
		{"cleartext resolver off loopback", "logging.format: json", "logging.format: json\ndns.profiles:\n  r:\n    dns.servers: [\"192.0.2.53\"]\n    dns.transport: udp", CodeConflict, "dns.profiles/r/dns.servers/0", 0},
		{"tls resolver without a name", "logging.format: json", "logging.format: json\ndns.profiles:\n  r:\n    dns.servers: [\"192.0.2.53\"]", CodeRequired, "dns.profiles/r/dns.server_name", 0},
		{"fewer attempts than servers", "logging.format: json", "logging.format: json\ndns.profiles:\n  r:\n    dns.servers: [\"127.0.0.1\", \"::1\", \"127.0.0.2\"]\n    dns.transport: udp", CodeConflict, "dns.profiles/r/dns.attempts", 0},
		{"anchors without the local validator", "logging.format: json", "logging.format: json\ndns.profiles:\n  r:\n    dns.servers: [\"127.0.0.1\"]\n    dns.transport: udp\n    dns.trust_anchor_file: /etc/switchpost/root.ds", CodeConflict, "dns.profiles/r/dns.trust_anchor_file", 0},
		{"a distant server's word in cleartext", "logging.format: json", "logging.format: json\ndns.profiles:\n  r:\n    dns.servers: [\"192.0.2.53\"]\n    dns.transport: udp", CodeConflict, "dns.profiles/r/dns.servers/0", 0},
		{"yaml anchor", "logging.format: json", "logging.format: &a json", "anchor_not_supported", "", 3},
	}

	valid := readFixture(t, "valid.yaml")

	for _, tc := range cases {
		if !strings.Contains(valid, tc.old) {
			t.Fatalf("%s: fixture lacks %q", tc.name, tc.old)
		}

		g, diags := compileString(strings.Replace(valid, tc.old, tc.new, 1))
		if g != nil {
			t.Errorf("%s: accepted", tc.name)

			continue
		}

		found := false

		for _, d := range diags {
			if d.Code == tc.code && d.Path.String() == strings.TrimPrefix(tc.path, "/") || (d.Code == tc.code && tc.path == "") {
				found = true

				if tc.line != 0 && d.Source.Line != tc.line {
					t.Errorf("%s: line %d, want %d", tc.name, d.Source.Line, tc.line)
				}

				if d.Source.File != "test.yaml" {
					t.Errorf("%s: file %q", tc.name, d.Source.File)
				}
			}
		}

		if !found {
			t.Errorf("%s: want %s at %s, got %v", tc.name, tc.code, tc.path, diags)
		}
	}
}

func TestDuplicateListenerEndpointAcrossInstances(t *testing.T) {
	valid := readFixture(t, "valid.yaml")
	i := strings.Index(valid, "  \"mx.Kunde.example\":")
	second := strings.ReplaceAll(valid[i:], "mx.Kunde.example", "second")
	second = strings.ReplaceAll(second, "switchpost-test/", "switchpost-test/second/")
	second = strings.Replace(second, "[\"127.0.0.1\", \"::1\"]", "[\"::ffff:127.0.0.1\"]", 1)

	_, diags := compileString(valid + second)

	for _, d := range diags {
		if d.Code == CodeConflict && strings.HasSuffix(d.Path.String(), "smtpd.addresses/0") && len(d.Related) == 1 {
			return
		}
	}

	t.Fatalf("mapped IPv4 endpoint conflict not found: %v", diags)
}

func TestEmptyFileReportsRequired(t *testing.T) {
	for _, src := range []string{"", "# nothing\n", "---\n"} {
		_, diags := compileString(src)
		if len(diags) != 1 || diags[0].Code != CodeRequired || diags[0].Path.String() != "core.instances" {
			t.Errorf("%q: %v", src, diags)
		}
	}

	if _, diags := compileString("- a\n"); len(diags) != 1 || diags[0].Code != CodeRootNotMapping {
		t.Errorf("sequence root: %v", diags)
	}
}

func TestDiagnosticsAreCapped(t *testing.T) {
	var b strings.Builder
	for i := range 150 {
		fmt.Fprintf(&b, "foo%d.x: 1\n", i)
	}

	_, diags := compileString(b.String())
	if len(diags) != MaxDiagnostics+1 || diags[MaxDiagnostics].Code != CodeTooManyDiagnostics {
		t.Fatalf("%d diagnostics", len(diags))
	}
}

// TestMasterExample: every active field of the reference document is implemented and
// the whole is a valid configuration. Its commented parts name no field the loader
// does not know, but for the recorded deferrals.
func TestMasterExample(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "switchpost.full.yaml")

	if _, diags := Compile(Options{Getenv: noEnv, Path: path, Offline: true, uncapped: true}); diags.HasErrors() {
		for _, d := range diags {
			if d.Level == LevelError {
				t.Error(d)
			}
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	known := schemaKeys(rootSpec(), map[string]bool{"core.op": true, "core.path": true, "core.value": true, "core.required": true, "core.optional": true, "core.env": true})
	maps.Copy(known, loaderKeys)

	// Deferred by decision (docs/developers/conformance.md): RedisQueueStore.
	deferred := map[string]bool{
		"redis.mode": true, "redis.master_name": true, "redis.read_timeout": true, "redis.write_timeout": true,
		"redis.content_directory": true, "redis.aof_local": true, "redis.aof_replicas": true,
	}

	key := regexp.MustCompile(`^\s*#\s*(?:- )?([a-z0-9]+\.[a-z0-9_]+):(?: |$)`)

	for n, line := range strings.Split(string(raw), "\n") {
		m := key.FindStringSubmatch(line)
		if m == nil || known[m[1]] || deferred[m[1]] || !knownModules[m[1][:strings.IndexByte(m[1], '.')]] {
			continue
		}

		t.Errorf("line %d names %s, which the loader does not know", n+1, m[1])
	}

	for k := range deferred {
		if known[k] && k != "redis.mode" {
			t.Errorf("%s is implemented and no deferral any more", k)
		}
	}
}

// schemaKeys adds every key below sp to out.
func schemaKeys(sp *spec, out map[string]bool) map[string]bool {
	for _, f := range sp.fields {
		out[f.key] = true
		if f.set != "" {
			out[f.key+"_ref"] = true
		}

		inner := f
		for inner.elem != nil {
			inner = inner.elem
		}

		schemaKeys(inner, out)
	}

	return out
}

// TestConfigurationReference: the field reference is what the schema says.
func TestConfigurationReference(t *testing.T) {
	var b bytes.Buffer
	if err := WriteReference(&b); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(filepath.Join("..", "..", "docs", "configuration-reference.md"))
	if err != nil || !bytes.Equal(got, b.Bytes()) {
		t.Errorf("docs/configuration-reference.md is not up to date: make generate-config-reference (%v)", err)
	}
}

// TestManual: the page has every field of the reference, and its example is valid.
func TestManual(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"chain.pem", "key.pem"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mustCompile(t, strings.ReplaceAll(manualExample, "/etc/switchpost/tls", dir))

	var page, ref bytes.Buffer
	if err := cmp.Or(WriteManual(&page, "1.2-test"), WriteReference(&ref)); err != nil {
		t.Fatal(err)
	}

	if want := ".TH SWITCHPOST.YAML 5 \"\" \"SwitchPost 1.2\\-test\""; !strings.Contains(page.String(), want) {
		t.Errorf("the page lacks %q", want)
	}

	if got, want := strings.Count(page.String(), " Change: "), strings.Count(ref.String(), "\n| `"); got != want || got == 0 {
		t.Errorf("%d fields on the page, %d in the reference", got, want)
	}

	if strings.Contains(page.String(), "`") {
		t.Error("the page has Markdown")
	}
}

// TestFieldTexts: every field has a text, no text is left over, and fields of one name
// but different kinds do not share one.
func TestFieldTexts(t *testing.T) {
	kinds, used := map[string]kind{}, map[string]bool{}

	var walk func(sp *spec, path []string)

	walk = func(sp *spec, path []string) {
		for _, f := range sp.fields {
			text, entry := describe(path, f.key)
			if !strings.HasSuffix(text, ".") {
				t.Errorf("%s below %v has no text ending in a period: %q", f.key, path, text)
			}

			if k, ok := kinds[entry]; ok && k != f.kind {
				t.Errorf("fields.txt: %q serves fields of different kinds; describe one as mapping/key", entry)
			}

			kinds[entry], used[entry] = f.kind, true

			inner := f
			for inner.elem != nil {
				inner = inner.elem
			}

			if inner.kind == kStruct {
				walk(inner, append(slices.Clone(path), f.key))
			}
		}
	}
	walk(rootSpec(), nil)

	for entry := range fieldTexts() {
		if !used[entry] {
			t.Errorf("fields.txt: %q describes no field", entry)
		}
	}
}

// TestVimNames: the Vim syntax knows the names the schema has.
func TestVimNames(t *testing.T) {
	var b bytes.Buffer
	if err := WriteVim(&b); err != nil {
		t.Fatal(err)
	}

	got, err := os.ReadFile(filepath.Join("..", "..", "contrib", "vim", "autoload", "switchpost", "schema.vim"))
	if err != nil || !bytes.Equal(got, b.Bytes()) {
		t.Errorf("contrib/vim/autoload/switchpost/schema.vim is not up to date: make generate-config-reference (%v)", err)
	}
}

// testSecrets is a schema used only to exercise protected values.
type testSecrets struct {
	Key   Secret `cfg:"tls.private_key,required,reload=next_session,view=receive"`
	Other Secret `cfg:"tls.chain,reload=next_session,view=queue"`
	Name  string `cfg:"tls.name,reload=next_session"`
}

func decodeTest(t *testing.T, src string, out any) *decoder {
	t.Helper()

	root, errs := yamlsrc.Parse([]byte(src), yamlsrc.Limits{})
	if len(errs) > 0 {
		return &decoder{diags: Diagnostics{{Code: Code(errs[0].Code)}}}
	}

	v := reflect.ValueOf(out).Elem()
	sp := buildSpec(v.Type())
	d := &decoder{file: "s.yaml"}
	c := &canonicalizer{d: d, file: "s.yaml", loader: map[string]*yamlsrc.Node{}, keys: map[string]*yamlsrc.Node{}}
	tree := c.node(sp, root, nil, true)
	d.decodeStruct(sp, tree, v, nil, tree)

	return d
}

func TestSecretsNeverRendered(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, marker)

	if err := os.WriteFile(secret, []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}

	var cfg testSecrets

	d := decodeTest(t, "tls.private_key: \"${file:"+secret+"}\"\ntls.chain: \"${file:/etc/"+marker+"}\"\n", &cfg)
	checkFileRefs(d, false)

	if !cfg.Key.IsSet() || cfg.Key.FilePath() != secret {
		t.Fatalf("secret not decoded: %v", d.diags)
	}

	if len(d.diags) != 1 || d.diags[0].Code != CodeFileRefMissing || d.diags[0].Path.String() != "tls.chain" {
		t.Fatalf("diagnostics %v", d.diags)
	}

	rendered := []string{fmt.Sprint(cfg), fmt.Sprintf("%v %+v %#v %s %q", cfg, cfg, cfg, cfg.Key, cfg.Key)}

	if j, err := json.Marshal(cfg); err == nil {
		rendered = append(rendered, string(j))
	}

	for _, l := range d.leaves {
		rendered = append(rendered, fmt.Sprintf("%v %+v", l, l))
	}

	g := &Generation{leaves: d.leaves}

	var b bytes.Buffer

	_ = g.WriteText(&b, ShowOptions{Provenance: true})
	_ = WriteJSON(&b, g, d.diags, ShowOptions{Provenance: true}, true)
	rendered = append(rendered, b.String(), fmt.Sprint(d.diags))

	for _, s := range rendered {
		if strings.Contains(s, marker) {
			t.Fatalf("secret path rendered: %s", s)
		}
	}

	d2 := decodeTest(t, "tls.private_key: \"${file:"+secret+"}\"\n", &cfg)
	checkFileRefs(d2, false)

	if len(d2.diags) != 0 {
		t.Fatalf("existing file: %v", d2.diags)
	}
}

func TestSecretFileChecks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	big := filepath.Join(dir, "big")

	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(big, make([]byte, MaxSecretFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		path    string
		offline bool
		code    Code
		level   Level
	}{
		{link, false, "", 0},
		{dir, false, CodeFileRefNotRegular, LevelError},
		{big, false, CodeFileRefTooLarge, LevelError},
		{filepath.Join(dir, "missing"), false, CodeFileRefMissing, LevelError},
		{filepath.Join(dir, "missing"), true, CodeFileRefNotVerified, LevelWarning},
	}

	for _, tc := range cases {
		var cfg testSecrets

		d := decodeTest(t, "tls.private_key: \"${file:"+tc.path+"}\"\n", &cfg)
		checkFileRefs(d, tc.offline)

		switch {
		case tc.code == "" && len(d.diags) != 0:
			t.Errorf("%s: %v", tc.path, d.diags)
		case tc.code != "" && (len(d.diags) != 1 || d.diags[0].Code != tc.code || d.diags[0].Level != tc.level):
			t.Errorf("%s offline=%v: %v", tc.path, tc.offline, d.diags)
		}
	}
}

func TestProtectedValueForms(t *testing.T) {
	cases := []struct {
		src  string
		code Code
	}{
		{"tls.private_key: " + marker + "\n", CodeProtectedInline},
		{"tls.private_key: \"${file:relative/" + marker + "}\"\n", CodeInvalidValue},
		{"tls.private_key: \"${file:/a/../" + marker + "}\"\n", CodeInvalidValue},
		{"tls.private_key: \"${env:" + marker + "}\"\n", CodeInvalidValue},
		{"tls.private_key: \" ${file:/" + marker + "}\"\n", CodeProtectedInline},
		{"tls.private_key: [" + marker + "]\n", CodeWrongType},
		{"tls.pasword: " + marker + "\ntls.private_key: \"${file:/x}\"\n", CodeUnknownField},
		{"tls.name: [" + marker + "\n", "yaml_syntax"},
	}

	for _, tc := range cases {
		var cfg testSecrets

		d := decodeTest(t, tc.src, &cfg)
		if len(d.diags) == 0 || d.diags[0].Code != tc.code {
			t.Errorf("%q: %v", tc.src, d.diags)
		}

		if s := fmt.Sprintf("%v %+v", d.diags, d.diags); strings.Contains(s, marker) {
			t.Errorf("%q: diagnostic exposes value: %s", tc.src, s)
		}
	}

	// The whole compile path, including parser errors, never echoes values.
	for _, src := range []string{
		"core.postmaster: " + marker + "\n",
		"core.instances:\n  a:\n    core.hostname: [" + marker + "\n",
		"logging.format: " + marker + "\n",
		marker + ".x: 1\n",
		"logging." + marker + ": 1\n",
	} {
		_, diags := compileString(src)

		var b bytes.Buffer

		_ = diags.WriteText(&b)
		_ = WriteJSON(&b, nil, diags, ShowOptions{}, false)

		if strings.Contains(b.String(), marker) {
			if !strings.Contains(src, marker+".x") && !strings.Contains(src, "logging."+marker) {
				t.Errorf("%q: output exposes value: %s", src, b.String())
			}
		}
	}
}

// checkDeliverPath: the deliver view splits free names like the file does
// and has of a listener only where it is, so that no route leads there.
func checkDeliverPath(t *testing.T, p Path) {
	t.Helper()

	if p[0] == "core.instances" && p[1] != "mx.Kunde.example" {
		t.Fatalf("free name split: %v", p)
	}

	if len(p) > 4 && p[2] == "smtpd.listeners" && p[4] != "smtpd.port" && p[4] != "smtpd.addresses" {
		t.Fatalf("deliver view shows listener settings: %v", p)
	}
}

func TestJSONOutput(t *testing.T) {
	g, diags := compileString(readFixture(t, "valid.yaml"))

	var b bytes.Buffer
	if err := WriteJSON(&b, g, diags, ShowOptions{Role: "deliver", Provenance: true}, true); err != nil {
		t.Fatal(err)
	}

	var out JSONOutput
	if err := json.Unmarshal(b.Bytes(), &out); err != nil {
		t.Fatal(err)
	}

	if !out.Valid || out.Format != JSONFormat || out.SchemaVersion != SchemaVersion || out.Status != CandidateNotice || len(out.Values) == 0 {
		t.Fatalf("output %+v", out)
	}

	for _, v := range out.Values {
		checkDeliverPath(t, v.Path)
	}

	_, bad := compileString("logging.format: xml\n")

	b.Reset()

	if err := WriteJSON(&b, nil, bad, ShowOptions{}, false); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(b.String(), `"valid": false`) || !strings.Contains(b.String(), `"path": [`) {
		t.Fatalf("invalid output %s", b.String())
	}
}

func TestPathRendering(t *testing.T) {
	cases := map[string]Path{
		"/":                        nil,
		"core.instances/a.b[2]/x":  {"core.instances", "a.b[2]", "x"},
		`a/"x/y"/""/"q\""/"t\tab"`: {"a", "x/y", "", `q"`, "t\tab"},
		"m/2001:db8::25/0":         {"m", "2001:db8::25", "0"},
	}

	for want, p := range cases {
		if got := p.String(); got != want {
			t.Errorf("%q: got %q", want, got)
		}
	}
}

func TestSchemaIsComplete(t *testing.T) {
	sp, used := rootSpec(), map[string]bool{}

	var walk func(*spec)

	walk = func(s *spec) {
		for _, f := range s.fields {
			used[f.module] = true

			if f.reload == "" || len(f.views) == 0 {
				t.Errorf("%s: reload %q views %v", f.key, f.reload, f.views)
			}

			walk(f)
		}

		if s.elem != nil {
			walk(s.elem)
		}
	}
	walk(sp)

	for m := range knownModules {
		if !used[m] {
			t.Errorf("module %s has no field", m)
		}
	}
}

func TestInvalidSchemaPanics(t *testing.T) {
	type noTag struct{ A string }

	type noReload struct {
		A string `cfg:"core.a"`
	}

	type badModule struct {
		A string `cfg:"nope.a,reload=restart"`
	}

	type badOption struct {
		A string `cfg:"core.a,reload=restart,colour"`
	}

	for _, typ := range []reflect.Type{
		reflect.TypeFor[noTag](), reflect.TypeFor[noReload](), reflect.TypeFor[badModule](), reflect.TypeFor[badOption](),
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", typ)
				}
			}()

			buildSpec(typ)
		}()
	}
}

func FuzzCompile(f *testing.F) {
	for _, name := range []string{"valid.yaml", "valid-nested.yaml"} {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}

		f.Add(b)
	}

	f.Add([]byte("core.instances: {a: {core.hostname: x}}\nlogging: {format: json}\nlogging.level: info\n"))
	f.Add([]byte("routing.routes: {r: {routing.transport: smtp, smtp.next_hop: \"h:1\"}}\n"))
	f.Add([]byte("logging.format: text\ncore.patch:\n  - {core.op: replace, core.path: [logging.format], core.value: json}\n" +
		"  - core: {op: add, path: [routing.routes, r], value: {routing: {transport: smtp}, smtp.next_hop: \"h:1\"}}\n" +
		"  - {core.op: remove, core.path: [routing.routes, r, smtp.next_hop]}\n  - {core.op: remove, core.path: [core.instances, a, smtpd.inbound_domains, 0]}\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		g1, d1 := compileBytes("f.yaml", data, Options{Getenv: noEnv, Limits: yamlsrc.Limits{MaxBytes: 1 << 16, MaxNodes: 5000}})
		g2, d2 := compileBytes("f.yaml", data, Options{Getenv: noEnv, Limits: yamlsrc.Limits{MaxBytes: 1 << 16, MaxNodes: 5000}})

		if (g1 == nil) != d1.HasErrors() || (g1 == nil) != (g2 == nil) || !reflect.DeepEqual(d1, d2) {
			t.Fatalf("inconsistent result: %v / %v", d1, d2)
		}

		if len(d1) > MaxDiagnostics+1 {
			t.Fatalf("%d diagnostics", len(d1))
		}

		if g1 != nil {
			var a, b bytes.Buffer

			_ = g1.WriteText(&a, ShowOptions{Provenance: true})
			_ = g2.WriteText(&b, ShowOptions{Provenance: true})

			if a.String() != b.String() {
				t.Fatal("output not deterministic")
			}

			for _, r := range roles {
				_ = g1.View(r)
			}
		}
	})
}

// TestLocalValidator (M12.3): with its own validation a role may ask any
// resolver over any transport.
func TestLocalValidator(t *testing.T) {
	src := validWith(t, "logging.format: json", "logging.format: json\ndns.profiles:\n  r:\n    dns.servers: [\"192.0.2.53\"]\n    dns.transport: udp\n    dns.dnssec: local_validator\n    dns.trust_anchor_file: /etc/switchpost/root.ds")
	if g, diags := compileString(src); g == nil {
		t.Errorf("refused: %v", diags)
	}
}

func TestPostgreSQLEndpoint(t *testing.T) {
	for _, tc := range []struct {
		in   string
		dir  string
		port uint16
		ok   bool
	}{
		{"/run/postgresql/.s.PGSQL.5432", "/run/postgresql", 5432, true},
		{"/sock/.s.PGSQL.6543", "/sock", 6543, true},
		{"/run/postgresql/.s.PGSQL.0", "", 0, false},
		{"/run/postgresql/.s.PGSQL.05432", "", 0, false},
		{"/run/postgresql/.s.PGSQL.70000", "", 0, false},
		{"/run/../postgresql/.s.PGSQL.5432", "", 0, false},
		{"/run/postgresql/", "", 0, false},
		{"db.example.test:5432", "db.example.test", 5432, true},
		{"[2001:db8::1]:5432", "2001:db8::1", 5432, true},
		{"db.example.test", "", 0, false},
		{"db_example:5432x", "", 0, false},
		{":5432", "", 0, false},
	} {
		dir, port, err := PostgreSQLEndpoint(tc.in)
		if (err == nil) != tc.ok || dir != tc.dir || port != tc.port {
			t.Errorf("%q: %q %d %v", tc.in, dir, port, err)
		}
	}
}

// TestListenerTLS compiles submission and STARTTLS listeners with a
// profile whose files exist, and refuses a profile without certificates.
func TestListenerTLS(t *testing.T) {
	dir := t.TempDir()
	src := submissionConfig(t, dir)

	g, diags := compileString(src)
	if g == nil {
		t.Fatalf("refused: %v", diags)
	}

	in := g.model.Instances["mx.Kunde.example"]
	if l := in.Listeners["submission"]; l.Protocol != "submission" || l.TLSMode != "implicit" || l.TLSProfile != "mail" {
		t.Fatalf("listener: %+v", l)
	}

	if p := g.model.TLS["mail"]; p.MinVersion != "1.2" || p.ClientAuth != "none" || len(p.Certificates) != 1 {
		t.Fatalf("profile defaults: %+v", p)
	}

	if out := showText(t, g, ShowOptions{Role: "receive"}); strings.Contains(out, dir) {
		t.Fatalf("show reveals a protected path:\n%s", out)
	}

	_, diags = compileString(strings.Replace(src, "smtpd.tls_profile_ref: mail\n        smtpd.auth_mechanisms", "smtpd.tls_profile_ref: empty\n        smtpd.auth_mechanisms", 1))
	if !hasDiag(diags, CodeConflict, "core.instances/mx.Kunde.example/smtpd.listeners/submission/smtpd.tls_profile_ref") {
		t.Fatalf("profile without certificates accepted: %v", diags)
	}
}

// submissionConfig is the valid fixture with an implicit-TLS submission
// listener, a STARTTLS listener and a Nauthilus profile with both paths;
// its files exist in dir.
func submissionConfig(t *testing.T, dir string) string {
	t.Helper()

	for _, f := range []string{"c.pem", "k.pem", "user", "pass", "cid", "csecret"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	prof := "tls.profiles:\n  mail:\n    tls.certificates:\n      - tls.chain: \"${file:" + dir + "/c.pem}\"\n        tls.private_key: \"${file:" + dir + "/k.pem}\"\n  empty:\n    tls.min_version: \"1.3\"\n" +
		"  auth-client:\n    tls.ca_file: \"/etc/switchpost/auth-ca.pem\"\n" +
		"nauthilus.profiles:\n  mail-auth:\n    nauthilus.password:\n      nauthilus.endpoint: \"auth.example.test:9443\"\n      nauthilus.tls_profile_ref: auth-client\n" +
		"      nauthilus.service_auth:\n        nauthilus.method: basic\n        nauthilus.username: \"${file:" + dir + "/user}\"\n        nauthilus.password: \"${file:" + dir + "/pass}\"\n" +
		"    nauthilus.oauth:\n      nauthilus.introspection_url: \"https://id.example.test/introspect\"\n      nauthilus.account_claim: sub\n" +
		"      nauthilus.service_auth:\n        nauthilus.client_id: \"${file:" + dir + "/cid}\"\n        nauthilus.client_secret: \"${file:" + dir + "/csecret}\"\n"
	valid := readFixture(t, "valid.yaml")
	listeners := `        smtpd.max_connections: 20
      submission:
        smtpd.protocol: submission
        smtpd.addresses: ["127.0.0.1"]
        smtpd.port: 4650
        smtpd.tls_mode: implicit
        smtpd.tls_profile_ref: mail
        smtpd.auth_mechanisms: ["OAUTHBEARER", "XOAUTH2", "PLAIN", "LOGIN"]
      starttls:
        smtpd.protocol: smtp
        smtpd.addresses: ["127.0.0.1"]
        smtpd.port: 2526
        smtpd.tls_mode: starttls
        smtpd.tls_profile_ref: mail
    smtpd.authentication:
      smtpd.auth_profile_ref: mail-auth`

	return strings.Replace(prof+valid, "        smtpd.max_connections: 20", listeners, 1)
}

// TestSubmissionAuth checks the authentication load rules.
func TestSubmissionAuth(t *testing.T) {
	src := submissionConfig(t, t.TempDir())
	in := "core.instances/mx.Kunde.example/"
	sub := in + "smtpd.listeners/submission/smtpd.auth_mechanisms"

	g, diags := compileString(src)
	if g == nil {
		t.Fatalf("refused: %v", diags)
	}

	a := g.model.Instances["mx.Kunde.example"].Authentication
	if a.Provider != "nauthilus" || a.Timeout.Std() != 5*time.Second || a.MaxAttempts != 3 {
		t.Fatalf("authentication defaults: %+v", a)
	}

	if p := g.model.Nauthilus["mail-auth"].Password; p.AccountIDSource != "account_field" || p.Protocol != "grpc" {
		t.Fatalf("password path defaults: %+v", p)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"submission without mechanisms":  {`        smtpd.auth_mechanisms: ["OAUTHBEARER", "XOAUTH2", "PLAIN", "LOGIN"]` + "\n", "", CodeRequired, sub},
		"mechanisms on smtp":             {"        smtpd.tls_mode: starttls\n", "        smtpd.tls_mode: starttls\n        smtpd.auth_mechanisms: [PLAIN]\n", CodeConflict, in + "smtpd.listeners/starttls/smtpd.auth_mechanisms"},
		"proxy accounts without PLAIN":   {`["OAUTHBEARER", "XOAUTH2", "PLAIN", "LOGIN"]`, `["LOGIN"]` + "\n        smtpd.auth_proxy_accounts: [svc-relay]", CodeConflict, in + "smtpd.listeners/submission/smtpd.auth_proxy_accounts"},
		"proxy accounts without domains": {`["OAUTHBEARER", "XOAUTH2", "PLAIN", "LOGIN"]`, `["PLAIN"]` + "\n        smtpd.auth_proxy_accounts: [svc-relay]", CodeRequired, in + "smtpd.listeners/submission/smtpd.auth_proxy_domains"},
		"proxy domains without accounts": {`["OAUTHBEARER", "XOAUTH2", "PLAIN", "LOGIN"]`, `["PLAIN"]` + "\n        smtpd.auth_proxy_domains: [example.test]", CodeConflict, in + "smtpd.listeners/submission/smtpd.auth_proxy_domains"},
		"client_workarounds on smtp":     {"        smtpd.tls_mode: starttls\n", "        smtpd.tls_mode: starttls\n        smtpd.client_workarounds: [\"whitespace-before-path\"]\n", CodeConflict, in + "smtpd.listeners/starttls/smtpd.client_workarounds"},
		"remove_bcc on smtp":             {"        smtpd.tls_mode: starttls\n", "        smtpd.tls_mode: starttls\n        smtpd.remove_bcc: true\n", CodeConflict, in + "smtpd.listeners/starttls/smtpd.remove_bcc"},
		"EXTERNAL":                       {`["OAUTHBEARER", "XOAUTH2", "PLAIN", "LOGIN"]`, `["EXTERNAL"]`, CodeValueNotImplemented, sub + "/0"},
		"duplicate mechanism":            {`["OAUTHBEARER", "XOAUTH2", "PLAIN", "LOGIN"]`, `["PLAIN", "PLAIN"]`, CodeConflict, sub + "/1"},
		"no profile":                     {"      smtpd.auth_profile_ref: mail-auth", "      smtpd.timeout: 5s", CodeRequired, in + "smtpd.authentication/smtpd.auth_profile_ref"},
		"unknown profile":                {"smtpd.auth_profile_ref: mail-auth", "smtpd.auth_profile_ref: other", CodeUnknownReference, in + "smtpd.authentication/smtpd.auth_profile_ref"},
		"no oauth path":                  {"      nauthilus.introspection_url: \"https://id.example.test/introspect\"\n", "", CodeRequired, "nauthilus.profiles/mail-auth/nauthilus.oauth/nauthilus.introspection_url"},
		"plaintext introspection":        {"https://id.example.test", "http://id.example.test", CodeInvalidValue, "nauthilus.profiles/mail-auth/nauthilus.oauth/nauthilus.introspection_url"},
		"no account claim":               {"      nauthilus.account_claim: sub\n", "", CodeRequired, "nauthilus.profiles/mail-auth/nauthilus.oauth/nauthilus.account_claim"},
		"password path without TLS":      {"      nauthilus.tls_profile_ref: auth-client\n", "", CodeRequired, "nauthilus.profiles/mail-auth/nauthilus.password/nauthilus.tls_profile_ref"},
		"unix endpoint":                  {"auth.example.test:9443", "unix:/run/nauthilus.sock", CodeInvalidValue, "nauthilus.profiles/mail-auth/nauthilus.password/nauthilus.endpoint"},
		"bearer without token":           {"nauthilus.method: basic", "nauthilus.method: bearer", CodeRequired, "nauthilus.profiles/mail-auth/nauthilus.password/nauthilus.service_auth/nauthilus.token"},
		"rules without defaults": {"      smtpd.auth_profile_ref: mail-auth", "      smtpd.auth_profile_ref: mail-auth\n    smtpd.auth_capabilities_rules:\n      - smtpd.when:\n          smtpd.client_ip_in: [\"10.42.0.0/16\"]\n        smtpd.allow_mechanisms: [PLAIN]",
			CodeRequired, in + "smtpd.auth_capabilities_default_mechanisms"},
		"rule with unknown listener": {"      smtpd.auth_profile_ref: mail-auth", "      smtpd.auth_profile_ref: mail-auth\n    smtpd.auth_capabilities_default_mechanisms: [OAUTHBEARER]\n    smtpd.auth_capabilities_rules:\n      - smtpd.when:\n          smtpd.listener_in_ref: [nope]\n        smtpd.allow_mechanisms: [PLAIN]",
			CodeUnknownReference, in + "smtpd.auth_capabilities_rules/0/smtpd.when/smtpd.listener_in_ref/0"},
		"host bits in prefix": {"      smtpd.auth_profile_ref: mail-auth", "      smtpd.auth_profile_ref: mail-auth\n    smtpd.auth_capabilities_default_mechanisms: [OAUTHBEARER]\n    smtpd.auth_capabilities_rules:\n      - smtpd.when:\n          smtpd.client_ip_in: [\"10.42.1.7/16\"]\n        smtpd.allow_mechanisms: [PLAIN]",
			CodeInvalidValue, in + "smtpd.auth_capabilities_rules/0/smtpd.when/smtpd.client_ip_in/0"},
	} {
		if !strings.Contains(src, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		_, diags := compileString(strings.Replace(src, tc.old, tc.new, 1))
		if !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestRelayAndSenderRules checks the policy load rules (M3.1 WP-4).
func TestRelayAndSenderRules(t *testing.T) {
	in := "core.instances/mx.Kunde.example/"
	policy := `    routing.defaults:
      routing.relayhost_ref: "relay.example.test"
    smtpd.relay_rules:
      - smtpd.when:
          smtpd.listener_in_ref: [test]
          smtpd.destination_in: [final]
        smtpd.action: permit
      - smtpd.when:
          smtpd.authenticated: true
        smtpd.action: permit
    smtpd.mail_from_rules:
      - smtpd.id: no-bounces
        smtpd.mode: observe
        smtpd.when:
          smtpd.ingress_in: [smtp]
          smtpd.sender_is_null: true
        smtpd.action: reject
      - smtpd.use: sender_login
        smtpd.map_ref: logins
    lookup.maps:
      logins:
        lookup.entries:
          "Sales@Example.test": ["u-anna", "u-ben"]
          "anna@example.test": ["u-anna"]
    smtp.ehlo_name: "mx.example.test"`
	src := strings.Replace(readFixture(t, "valid.yaml"), `    smtp.ehlo_name: "mx.example.test"`, policy, 1)

	g, diags := compileString(src)
	if g == nil {
		t.Fatalf("refused: %v", diags)
	}

	m := g.model.Instances["mx.Kunde.example"]
	if len(m.RelayRules) != 2 || m.RelayRules[0].Mode != "enforce" || m.MailFromDefault != "permit" || m.MailFromRules[0].Mode != "observe" ||
		m.Maps["logins"].Type != "static" || m.RoutingDefaults.RelayHost != "relay.example.test" {
		t.Fatalf("model: %+v", m)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"observe on a relay rule": {"        smtpd.action: permit\n      - smtpd.when:\n          smtpd.authenticated", "        smtpd.action: permit\n        smtpd.mode: observe\n      - smtpd.when:\n          smtpd.authenticated",
			CodeInvalidValue, in + "smtpd.relay_rules/0/smtpd.mode"},
		"external permit without relay host": {"    routing.defaults:\n      routing.relayhost_ref: \"relay.example.test\"\n", "", CodeValueNotImplemented, in + "smtpd.relay_rules/1"},
		"unknown relay host":                 {`routing.relayhost_ref: "relay.example.test"`, `routing.relayhost_ref: "nope"`, CodeUnknownReference, in + "routing.defaults/routing.relayhost_ref"},
		"unknown listener":                   {"smtpd.listener_in_ref: [test]", "smtpd.listener_in_ref: [nope]", CodeUnknownReference, in + "smtpd.relay_rules/0/smtpd.when/smtpd.listener_in_ref/0"},
		"certificate names nobody":           {"          smtpd.authenticated: true\n        smtpd.action: permit", "          smtpd.tls_client_cert_verified: true\n        smtpd.action: permit", CodeConflict, in + "smtpd.relay_rules/1/smtpd.when"},
		"rule without action":                {"        smtpd.action: reject\n", "", CodeRequired, in + "smtpd.mail_from_rules/0/smtpd.action"},
		"check with action":                  {"        smtpd.map_ref: logins\n", "        smtpd.map_ref: logins\n        smtpd.action: permit\n", CodeConflict, in + "smtpd.mail_from_rules/1/smtpd.action"},
		"unknown map":                        {"smtpd.map_ref: logins", "smtpd.map_ref: other", CodeUnknownReference, in + "smtpd.mail_from_rules/1/smtpd.map_ref"},
		"colliding keys":                     {`"anna@example.test": ["u-anna"]`, `"sales@example.test": ["u-anna"]`, CodeConflict, in + "lookup.maps/logins/lookup.entries/sales@example.test"},
		"not an address":                     {`"anna@example.test": ["u-anna"]`, `"anna": ["u-anna"]`, CodeInvalidValue, in + "lookup.maps/logins/lookup.entries/anna"},
		"no accounts":                        {`"anna@example.test": ["u-anna"]`, `"anna@example.test": []`, CodeRequired, in + "lookup.maps/logins/lookup.entries/anna@example.test"},
		"lmdb map with entries":              {"      logins:\n        lookup.entries:", "      logins:\n        lookup.type: lmdb\n        lookup.path: /maps/l\n        lookup.entries:", CodeConflict, in + "lookup.maps/logins/lookup.type"},
		"path of a regexp map":               {"      logins:\n        lookup.entries:", "      other:\n        lookup.type: regexp\n        lookup.path: /maps/l\n        lookup.patterns: [{lookup.pattern: a, lookup.values: [b]}]\n      logins:\n        lookup.entries:", CodeConflict, in + "lookup.maps/other/lookup.path"},
		"path of a static map":               {"      logins:\n        lookup.entries:", "      logins:\n        lookup.path: /maps/l\n        lookup.entries:", CodeConflict, in + "lookup.maps/logins/lookup.path"},
		"cdb map with entries":               {"      logins:\n        lookup.entries:", "      logins:\n        lookup.type: cdb\n        lookup.path: /maps/l.cdb\n        lookup.entries:", CodeConflict, in + "lookup.maps/logins/lookup.type"},
		"unconditioned external permit": {"      - smtpd.when:\n          smtpd.authenticated: true\n        smtpd.action: permit", "      - smtpd.action: permit",
			CodeConflict, in + "smtpd.relay_rules/1/smtpd.when"},
		"listener-only external permit": {"          smtpd.authenticated: true\n        smtpd.action: permit", "          smtpd.listener_in_ref: [test]\n        smtpd.action: permit",
			CodeConflict, in + "smtpd.relay_rules/1/smtpd.when"},
		"relay host is a listener": {"  \"relay.example.test\":\n    routing.transport: smtp\n    smtp.next_hop: \"[2001:db8::25]:2525\"", "  \"relay.example.test\":\n    routing.transport: smtp\n    smtp.next_hop: \"[::1]:2525\"",
			CodeConflict, in + "routing.defaults/routing.relayhost_ref"},
	} {
		if !strings.Contains(src, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		_, diags := compileString(strings.Replace(src, tc.old, tc.new, 1))
		if !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}

	policyVariants(t, src, diags)
	lookupVariants(t, src)
	rcptVariants(t, src)
	aliasCanonicalVariants(t, src)
	regexpVariants(t, src)
	dnsCheckVariants(t, src)
	certVariants(t, src)
	bccVariants(t, src)
	headerVariants(t, src)
	stageVariants(t, src)
	policyServiceVariants(t, src)
}

// rcptVariants checks the recipient directory, RCPT rules and access
// maps against the policy fixture (M3.2 WP-4).
// accountVariants: an account_access map takes account IDs as static
// keys, not only addresses and domains (M5).
func accountVariants(t *testing.T, rcpt string) {
	t.Helper()

	in := "core.instances/mx.Kunde.example/"
	acct := strings.Replace(rcpt, "      - smtpd.use: access_map\n        smtpd.map_ref: access\n", "      - smtpd.use: account_access\n        smtpd.map_ref: status\n      - smtpd.use: access_map\n        smtpd.map_ref: access\n", 1)
	acct = strings.Replace(acct, "      access:\n", "      status:\n        lookup.entries:\n          \"tenant:1\": [\"REJECT\"]\n          \"sales_ops\": [\"OK\"]\n      access:\n", 1)

	if g, diags := compileString(acct); g == nil {
		t.Fatalf("account map refused: %v", diags)
	}

	for name, tc := range map[string]struct{ old, new, path string }{
		"space around an account": {`"sales_ops": ["OK"]`, `" sales_ops": ["OK"]`, `lookup.maps/status/lookup.entries/" sales_ops"`},
		"not an access action":    {`"sales_ops": ["OK"]`, `"sales_ops": ["u-1"]`, "lookup.maps/status/lookup.entries/sales_ops/0"},
		"two actions":             {`"sales_ops": ["OK"]`, `"sales_ops": ["OK", "OK"]`, "lookup.maps/status/lookup.entries/sales_ops"},
	} {
		if _, diags := compileString(strings.Replace(acct, tc.old, tc.new, 1)); !hasDiag(diags, CodeInvalidValue, in+tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

func rcptVariants(t *testing.T, src string) {
	t.Helper()

	in := "core.instances/mx.Kunde.example/"
	rcpt := strings.Replace(src, "        smtpd.route_ref: mailbox\n", "        smtpd.route_ref: mailbox\n        smtpd.recipients_map_ref: mailboxes\n", 1)
	rcpt = strings.Replace(rcpt, "    lookup.maps:\n", `    smtpd.rcpt_default: permit
    smtpd.rcpt_rules:
      - smtpd.use: access_map
        smtpd.map_ref: access
      - smtpd.id: watch
        smtpd.mode: observe
        smtpd.when:
          smtpd.recipient_domain_in: ["example.test"]
        smtpd.action: reject
    lookup.maps:
      mailboxes:
        lookup.entries:
          "anna@example.test": ["u-anna"]
      access:
        lookup.entries:
          "ben@example.test": ["REJECT spam trap"]
          "example.net": ["dunno"]
`, 1)

	g, diags := compileString(rcpt)
	if g == nil {
		t.Fatalf("rcpt rules refused: %v", diags)
	}

	accountVariants(t, rcpt)

	if m := g.model.Instances["mx.Kunde.example"]; m.InboundDomains[0].RecipientsMap != "mailboxes" || len(m.RcptRules) != 2 || m.RcptRules[1].Mode != "observe" {
		t.Fatalf("model: %+v", m.RcptRules)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"unknown recipients map":   {"smtpd.recipients_map_ref: mailboxes", "smtpd.recipients_map_ref: nope", CodeUnknownReference, in + "smtpd.inbound_domains/0/smtpd.recipients_map_ref"},
		"recipient not an address": {`"anna@example.test": ["u-anna"]`, `"anna": ["u-anna"]`, CodeInvalidValue, in + "lookup.maps/mailboxes/lookup.entries/anna"},
		"bad access action":        {`["REJECT spam trap"]`, `["MAYBE"]`, CodeInvalidValue, in + "lookup.maps/access/lookup.entries/ben@example.test/0"},
		"two access actions":       {`["REJECT spam trap"]`, `["REJECT", "OK"]`, CodeInvalidValue, in + "lookup.maps/access/lookup.entries/ben@example.test"},
		"colliding access keys": {`          "example.net": ["dunno"]`, `          "example.net": ["dunno"]
          "ben@Example.test": ["OK"]`, CodeConflict, in + "lookup.maps/access/lookup.entries/ben@example.test"},
		"colliding recipient keys": {`          "anna@example.test": ["u-anna"]
      access:`, `          "anna@example.test": ["u-anna"]
          "Anna@example.test": ["u-anna"]
      access:`, CodeConflict, in + "lookup.maps/mailboxes/lookup.entries/anna@example.test"},
		"access without map":     {"        smtpd.map_ref: access\n", "", CodeRequired, in + "smtpd.rcpt_rules/0/smtpd.map_ref"},
		"access with action":     {"        smtpd.map_ref: access\n", "        smtpd.map_ref: access\n        smtpd.action: permit\n", CodeConflict, in + "smtpd.rcpt_rules/0/smtpd.action"},
		"rule without action":    {"        smtpd.action: reject\n    lookup.maps:", "    lookup.maps:", CodeRequired, in + "smtpd.rcpt_rules/1/smtpd.action"},
		"policy service entry":   {"      - smtpd.use: access_map\n", "      - smtpd.policy_service_ref: rate\n        smtpd.use: access_map\n", CodeConflict, in + "smtpd.rcpt_rules/0/smtpd.use"},
		"unknown policy service": {"      - smtpd.use: access_map\n", "      - smtpd.policy_service_ref: rate\n      - smtpd.use: access_map\n", CodeUnknownReference, in + "smtpd.rcpt_rules/0/smtpd.policy_service_ref"},
		"access map at MAIL": {"      - smtpd.use: sender_login\n        smtpd.map_ref: logins\n", "      - smtpd.use: access_map\n        smtpd.map_ref: nope\n",
			CodeUnknownReference, in + "smtpd.mail_from_rules/1/smtpd.map_ref"},
	} {
		if !strings.Contains(rcpt, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(rcpt, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// aliasCanonicalVariants checks the alias and canonical maps.
func aliasCanonicalVariants(t *testing.T, src string) {
	t.Helper()

	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(src, "    lookup.maps:\n", `    lookup.alias_map_ref: aliases
    lookup.alias_forward_domains: ["partner.example"]
    canonical.classes: [envelope_sender, envelope_recipient]
    canonical.recipient_map_ref: rcpt-names
    canonical.map_ref: names
    lookup.maps:
      aliases:
        lookup.entries:
          "team@example.test": ["anna@example.test", "fwd@partner.example"]
      rcpt-names:
        lookup.entries:
          "@legacy.example": ["@example.test"]
      names:
        lookup.entries:
          "Old.Name@example.test": ["new@example.test"]
`, 1)

	g, diags := compileString(fx)
	if g == nil {
		t.Fatalf("alias and canonical refused: %v", diags)
	}

	if m := g.model.Instances["mx.Kunde.example"]; m.AliasMap != "aliases" || m.CanonicalRcptMap != "rcpt-names" || len(m.CanonicalClasses) != 2 || m.AliasLimits.MaxDepth != 12 {
		t.Fatalf("model: %+v", m)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"unknown alias map":     {"lookup.alias_map_ref: aliases", "lookup.alias_map_ref: nope", CodeUnknownReference, in + "lookup.alias_map_ref"},
		"alias without targets": {`["anna@example.test", "fwd@partner.example"]`, `[]`, CodeRequired, in + "lookup.maps/aliases/lookup.entries/team@example.test"},
		"alias target invalid":  {`["anna@example.test", "fwd@partner.example"]`, `["anna"]`, CodeInvalidValue, in + "lookup.maps/aliases/lookup.entries/team@example.test/0"},
		"depth beyond the wire": {"lookup.alias_map_ref: aliases\n", "lookup.alias_map_ref: aliases\n    lookup.alias_limits:\n      lookup.max_depth: 17\n", CodeOutOfRange, in + "lookup.alias_limits/lookup.max_depth"},
		"canonical list value":  {`["new@example.test"]`, `["a@example.test", "b@example.test"]`, CodeInvalidValue, in + "lookup.maps/names/lookup.entries/Old.Name@example.test"},
		"canonical bad key":     {`"@legacy.example"`, `"legacy"`, CodeInvalidValue, in + "lookup.maps/rcpt-names/lookup.entries/legacy"},
		"canonical colliding keys": {`          "Old.Name@example.test": ["new@example.test"]`, `          "Old.Name@example.test": ["new@example.test"]
          "Old.Name@EXAMPLE.test": ["new@example.test"]`, CodeConflict, in + "lookup.maps/names/lookup.entries/Old.Name@example.test"},
		"class without map":               {"    canonical.map_ref: names\n", "", CodeRequired, in + "canonical.classes/0"},
		"unknown canonical":               {"canonical.map_ref: names", "canonical.map_ref: nope", CodeUnknownReference, in + "canonical.map_ref"},
		"header class without submission": {"[envelope_sender, envelope_recipient]", "[header_sender]", CodeConflict, in + "canonical.classes/0"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// archiveVariants checks the archive profile of bcc rules (M4.3 WP-2).
func archiveVariants(t *testing.T, fx, in string) {
	t.Helper()

	fx = strings.Replace(fx, "routing.routes:\n", "routing.routes:\n  archive:\n    routing.transport: smtp\n    smtp.next_hop: \"[2001:db8::26]:2525\"\n", 1)
	desk := "        bcc.map_ref: copies\n        bcc.allowed_domains: [\"company.example\"]\n        bcc.route_ref: \"relay.example.test\"\n"
	archived := "        bcc.map_ref: copies\n        bcc.archive: true\n        bcc.allowed_domains: [\"company.example\"]\n        bcc.route_ref: archive\n"

	if !strings.Contains(fx, desk) {
		t.Fatal("fixture lacks the desk rule")
	}

	valid := strings.Replace(fx, desk, archived, 1)

	g, diags := compileString(valid)
	if g == nil {
		t.Fatalf("archive rule refused: %v", diags)
	}

	if !g.model.Instances["mx.Kunde.example"].BccRules[1].Archive {
		t.Fatal("archive flag lost")
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"archive by canonical recipient":   {"        bcc.key: original\n        bcc.map_ref: copies\n        bcc.archive: true", "        bcc.key: canonical\n        bcc.map_ref: copies\n        bcc.archive: true", CodeConflict, in + "bcc.rules/1/bcc.key"},
		"archive on the relay host":        {"        bcc.archive: true\n        bcc.allowed_domains: [\"company.example\"]\n        bcc.route_ref: archive", "        bcc.archive: true\n        bcc.allowed_domains: [\"company.example\"]\n        bcc.route_ref: \"relay.example.test\"", CodeConflict, in + "bcc.rules/1/bcc.route_ref"},
		"archive route shared":             {"        bcc.target: \"records@company.example\"\n        bcc.allowed_domains: [\"company.example\"]\n        bcc.route_ref: \"relay.example.test\"", "        bcc.target: \"records@company.example\"\n        bcc.allowed_domains: [\"company.example\"]\n        bcc.route_ref: archive", CodeConflict, in + "bcc.rules/1/bcc.route_ref"},
		"archive route of a domain":        {"smtpd.route_ref: mailbox", "smtpd.route_ref: archive", CodeConflict, in + "bcc.rules/1/bcc.route_ref"},
		"archive sender by original":       {"        bcc.source: recipient\n        bcc.key: original\n        bcc.map_ref: copies\n        bcc.archive: true", "        bcc.source: sender\n        bcc.key: original\n        bcc.map_ref: copies\n        bcc.archive: true", CodeConflict, in + "bcc.rules/1/bcc.key"},
		"archive as instance relay host":   {`routing.relayhost_ref: "relay.example.test"`, `routing.relayhost_ref: archive`, CodeConflict, in + "bcc.rules/1/bcc.route_ref"},
		"archive route with headers":       {"  archive:\n    routing.transport: smtp\n", "  archive:\n    routing.transport: smtp\n    smtp.delivery_headers:\n      smtp.return_path: true\n", CodeConflict, in + "bcc.rules/1/bcc.route_ref"},
		"archive route removing fields":    {"  archive:\n    routing.transport: smtp\n", "  archive:\n    routing.transport: smtp\n    smtp.delivery_headers:\n      smtp.remove: [X-Internal]\n", CodeConflict, in + "bcc.rules/1/bcc.route_ref"},
		"archive in route selection":       {"    lookup.maps:\n", "    smtp.route_selection:\n      - smtp.when:\n          smtp.envelope_sender: \"a@example.test\"\n        smtp.route_ref: archive\n    lookup.maps:\n", CodeConflict, in + "bcc.rules/1/bcc.route_ref"},
		"archive in a transport allowlist": {"    lookup.maps:\n", "    lookup.connections:\n      pfx:\n        lookup.type: socketmap\n        lookup.endpoint: \"unix:/run/pfxhttp/socketmap.sock\"\n    smtp.route_selection:\n      - smtp.use: transport_map\n        smtp.map_ref: remote\n        smtp.route_allowlist_ref: [archive]\n    lookup.maps:\n      remote:\n        lookup.connection_ref: pfx\n        lookup.name: transport\n", CodeConflict, in + "smtp.route_selection/0/smtp.route_allowlist_ref/0"},
		"archive in a Lua allowlist":       {"    lookup.maps:\n", "    lua.root: \"/etc/switchpost/lua\"\n    lua.bindings:\n      pick:\n        lua.api_version: 1\n        lua.language: lua51\n        lua.file: \"route.lua\"\n        lua.stage: outbound.route\n        lua.mode: enforce\n        lua.on_error: defer\n        lua.actions: [select]\n        lua.route_allowlist_ref: [archive]\n        lua.reason_keys: [ok]\n    smtp.route_selection:\n      - smtp.lua_ref: pick\n    lookup.maps:\n", CodeConflict, in + "lua.bindings/pick/lua.route_allowlist_ref/0"},
		"archive as unmarked route":        {"routing.routes:\n", "routing.routes:\n  fwd:\n    routing.transport: srsmail\n    smtp.next_hop: \"unix:/run/srsmail/api.sock\"\n    forwarding.srsmail: {forwarding.token: \"${file:/run/secrets/t}\", forwarding.instance: mx-1, forwarding.route: egress, forwarding.signing_domain: forward.example.test, forwarding.unmarked_route_ref: archive}\n", CodeConflict, in + "bcc.rules/1/bcc.route_ref"},
		"archive through srsmail":          {"  archive:\n    routing.transport: smtp\n    smtp.next_hop: \"[2001:db8::26]:2525\"\n", "  archive:\n    routing.transport: srsmail\n    smtp.next_hop: \"unix:/run/srsmail/api.sock\"\n    forwarding.srsmail: {forwarding.token: \"${file:/run/secrets/t}\", forwarding.instance: mx-1, forwarding.route: egress, forwarding.signing_domain: forward.example.test}\n", CodeConflict, in + "bcc.rules/1/bcc.route_ref"},
		"archive through srsmail returns":  {"  archive:\n    routing.transport: smtp\n    smtp.next_hop: \"[2001:db8::26]:2525\"\n", "  archive:\n    routing.transport: srsmail\n    smtp.next_hop: \"unix:/run/srsmail/api.sock\"\n    forwarding.srsmail: {forwarding.mode: return, forwarding.token: \"${file:/run/secrets/t}\", forwarding.instance: mx-1, forwarding.route: return}\n", CodeConflict, in + "bcc.rules/1/bcc.route_ref"},
		"archive as global relay host":     {"routing.routes:\n", "routing.defaults:\n  routing.relayhost_ref: archive\nrouting.routes:\n", CodeConflict, in + "bcc.rules/1/bcc.route_ref"},
		"archive domain served":            {"        bcc.archive: true\n        bcc.allowed_domains: [\"company.example\"]", "        bcc.archive: true\n        bcc.allowed_domains: [\"company.example\", \"Relay.Example.Test\"]", CodeConflict, in + "bcc.rules/1/bcc.allowed_domains"},
	} {
		if !strings.Contains(valid, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(valid, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// bccVariants checks the automatic copy rules.
func bccVariants(t *testing.T, src string) {
	t.Helper()

	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(src, "    lookup.maps:\n", `    bcc.rules:
      - bcc.id: records
        bcc.source: always
        bcc.target: "records@company.example"
        bcc.allowed_domains: ["company.example"]
        bcc.route_ref: "relay.example.test"
      - bcc.id: desk
        bcc.source: recipient
        bcc.key: original
        bcc.map_ref: copies
        bcc.allowed_domains: ["company.example"]
        bcc.route_ref: "relay.example.test"
    lookup.maps:
      copies:
        lookup.entries:
          "@example.test": ["desk@company.example"]
`, 1)

	g, diags := compileString(fx)
	if g == nil {
		t.Fatalf("bcc rules refused: %v", diags)
	}

	archiveVariants(t, fx, in)

	if m := g.model.Instances["mx.Kunde.example"]; len(m.BccRules) != 2 || m.BccRules[0].Key != "canonical" || m.BccRules[1].Route != "relay.example.test" {
		t.Fatalf("model: %+v", m.BccRules)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"target outside the allowlist": {`bcc.target: "records@company.example"`, `bcc.target: "records@elsewhere.example"`, CodeConflict, in + "bcc.rules/0/bcc.target"},
		"always without target":        {"        bcc.target: \"records@company.example\"\n", "", CodeRequired, in + "bcc.rules/0/bcc.target"},
		"recipient with target":        {"        bcc.map_ref: copies\n", "        bcc.target: \"x@company.example\"\n", CodeRequired, in + "bcc.rules/1/bcc.map_ref"},
		"map value outside":            {`["desk@company.example"]`, `["desk@elsewhere.example"]`, CodeConflict, in + "lookup.maps/copies/lookup.entries/@example.test/0"},
		"map list value":               {`["desk@company.example"]`, `["a@company.example", "b@company.example"]`, CodeInvalidValue, in + "lookup.maps/copies/lookup.entries/@example.test"},
		"unknown route":                {"        bcc.route_ref: \"relay.example.test\"\n      - bcc.id: desk", "        bcc.route_ref: nowhere\n      - bcc.id: desk", CodeUnknownReference, in + "bcc.rules/0/bcc.route_ref"},
		"one target on two routes": {"        bcc.route_ref: \"relay.example.test\"\n    lookup.maps:\n      copies:\n        lookup.entries:\n          \"@example.test\": [\"desk@company.example\"]",
			"        bcc.route_ref: mailbox\n    lookup.maps:\n      copies:\n        lookup.entries:\n          \"@example.test\": [\"records@company.example\"]", CodeConflict, in + "lookup.maps/copies/lookup.entries/@example.test/0"},
		"duplicate id": {"      - bcc.id: desk", "      - bcc.id: records", CodeConflict, in + "bcc.rules/1/bcc.id"},
		"no allowlist": {"        bcc.allowed_domains: [\"company.example\"]\n        bcc.route_ref: \"relay.example.test\"\n      - bcc.id: desk", "        bcc.route_ref: \"relay.example.test\"\n      - bcc.id: desk", CodeRequired, in + "bcc.rules/0/bcc.allowed_domains"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		variant := strings.Replace(fx, tc.old, tc.new, 1)
		if _, diags := compileString(variant); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// stageVariants checks the connect, helo, before-DATA and end-of-message
// lists: each stage accepts only the conditions it can know.
func stageVariants(t *testing.T, src string) {
	t.Helper()

	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(src, "    lookup.maps:\n", `    smtpd.connect_rules:
      - smtpd.when:
          smtpd.peer_ip_in: ["192.0.2.0/24"]
        smtpd.action: reject
    smtpd.helo_rules:
      - smtpd.mode: observe
        smtpd.when:
          smtpd.helo_name_kind: single_label
        smtpd.action: reject
    smtpd.before_data_rules:
      - smtpd.when:
          smtpd.sender_is_null: true
          smtpd.accepted_rcpt_count_gt: 1
        smtpd.action: reject
    smtpd.end_of_message_default: permit
    lookup.maps:
`, 1)

	g, diags := compileString(fx)
	if g == nil {
		t.Fatalf("stage rules refused: %v", diags)
	}

	// Connect and EHLO rules change per session, the later lists per
	// transaction.
	out := showText(t, g, ShowOptions{Provenance: true})
	for _, want := range []string{
		"smtpd.connect_rules/0/smtpd.action = \"reject\"  # reload next_session",
		"smtpd.helo_rules/0/smtpd.mode = \"observe\"  # reload next_session",
		"smtpd.before_data_rules/0/smtpd.action = \"reject\"  # reload next_transaction",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("reload class missing: %s", want)
		}
	}

	if m := g.model.Instances["mx.Kunde.example"]; len(m.ConnectRules) != 1 || m.HeloRules[0].Mode != "observe" || m.BeforeDataRules[0].When.AcceptedRcptGT != 1 || m.ConnectRules[0].When.AcceptedRcptGT != -1 {
		t.Fatalf("model: %+v %+v", m.ConnectRules, m.BeforeDataRules)
	}

	stageMatrix(t, src)

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"sender at helo":      {"smtpd.helo_name_kind: single_label", "smtpd.sender_is_null: true", CodeConflict, in + "smtpd.helo_rules/0/smtpd.when/smtpd.sender_is_null"},
		"helo kind in data":   {"smtpd.accepted_rcpt_count_gt: 1", "smtpd.helo_name_kind: single_label", CodeConflict, in + "smtpd.before_data_rules/0/smtpd.when/smtpd.helo_name_kind"},
		"no action":           {"          smtpd.peer_ip_in: [\"192.0.2.0/24\"]\n        smtpd.action: reject\n", "          smtpd.peer_ip_in: [\"192.0.2.0/24\"]\n", CodeRequired, in + "smtpd.connect_rules/0/smtpd.action"},
		"unknown service":     {"      - smtpd.when:\n          smtpd.sender_is_null", "      - smtpd.policy_service_ref: quota\n      - smtpd.when:\n          smtpd.sender_is_null", CodeUnknownReference, in + "smtpd.before_data_rules/0/smtpd.policy_service_ref"},
		"action and service":  {"        smtpd.action: reject\n    smtpd.helo_rules", "        smtpd.action: reject\n        smtpd.policy_service_ref: quota\n    smtpd.helo_rules", CodeConflict, in + "smtpd.connect_rules/0/smtpd.action"},
		"overrides on static": {"        smtpd.action: reject\n    smtpd.helo_rules", "        smtpd.action: reject\n        smtpd.overrides:\n          smtpd.ok: continue\n    smtpd.helo_rules", CodeConflict, in + "smtpd.connect_rules/0/smtpd.overrides"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// policyServiceVariants checks policy.services and the entries naming them.
func policyServiceVariants(t *testing.T, src string) {
	t.Helper()

	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(src, "    lookup.maps:\n", `    policy.services:
      rate:
        policy.endpoint: "unix:/run/switchpost/rate.sock"
        policy.context: submission
    smtpd.before_data_rules:
      - smtpd.policy_service_ref: rate
        smtpd.overrides:
          smtpd.ok: continue
          smtpd.defer_if_permit: defer
    lookup.maps:
`, 1)

	g, diags := compileString(fx)
	if g == nil || diags.HasErrors() {
		t.Fatalf("policy service refused: %v", diags)
	}

	m := g.model.Instances["mx.Kunde.example"]
	if s := m.PolicyServices["rate"]; s.Timeout.Std() != 2*time.Second || s.MaxReplyBytes != 4096 || m.BeforeDataRules[0].Overrides.OK != "continue" {
		t.Fatalf("model: %+v %+v", s, m.BeforeDataRules[0])
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"remote endpoint":      {`"unix:/run/switchpost/rate.sock"`, `"192.0.2.1:9000"`, CodeInvalidValue, in + "policy.services/rate/policy.endpoint"},
		"public on private":    {`"unix:/run/switchpost/rate.sock"`, "\"192.0.2.1:9000\"\n        policy.network: private", CodeInvalidValue, in + "policy.services/rate/policy.endpoint"},
		"bad network":          {`"unix:/run/switchpost/rate.sock"`, "\"unix:/run/switchpost/rate.sock\"\n        policy.network: public", CodeInvalidValue, in + "policy.services/rate/policy.network"},
		"relative socket":      {`"unix:/run/switchpost/rate.sock"`, `"unix:rate.sock"`, CodeInvalidValue, in + "policy.services/rate/policy.endpoint"},
		"timeout above budget": {"        policy.context: submission\n", "        policy.context: submission\n        policy.timeout: 31s\n", CodeOutOfRange, in + "policy.services/rate/policy.timeout"},
		"bad override":         {"smtpd.defer_if_permit: defer", "smtpd.defer_if_permit: permit", CodeInvalidValue, in + "smtpd.before_data_rules/0/smtpd.overrides/smtpd.defer_if_permit"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// stageMatrix checks every stage against every condition: allowed ones
// compile, the others fail at their path; it also
// covers an unknown listener and a duplicate rule ID.
func stageMatrix(t *testing.T, src string) {
	t.Helper()

	in := "core.instances/mx.Kunde.example/"
	conds := map[string]string{
		"smtpd.listener_in_ref":        "[test]",
		"smtpd.peer_ip_in":             "[\"192.0.2.0/24\"]",
		"smtpd.client_ip_in":           "[\"192.0.2.0/24\"]",
		"smtpd.helo_name_kind":         "single_label",
		"smtpd.helo_name_in":           "[\"mx.example.test\"]",
		"smtpd.authenticated":          "true",
		"smtpd.sender_is_null":         "true",
		"smtpd.accepted_rcpt_count_gt": "1",
	}
	allowed := map[string][]string{
		"smtpd.connect_rules":        {"smtpd.listener_in_ref", "smtpd.peer_ip_in", "smtpd.client_ip_in"},
		"smtpd.helo_rules":           {"smtpd.listener_in_ref", "smtpd.peer_ip_in", "smtpd.client_ip_in", "smtpd.helo_name_kind", "smtpd.helo_name_in"},
		"smtpd.before_data_rules":    {"smtpd.listener_in_ref", "smtpd.peer_ip_in", "smtpd.client_ip_in", "smtpd.authenticated", "smtpd.sender_is_null", "smtpd.accepted_rcpt_count_gt"},
		"smtpd.end_of_message_rules": {"smtpd.listener_in_ref", "smtpd.peer_ip_in", "smtpd.client_ip_in", "smtpd.authenticated", "smtpd.sender_is_null", "smtpd.accepted_rcpt_count_gt"},
	}

	doc := func(list, body string) string {
		return strings.Replace(src, "    lookup.maps:\n", "    "+list+":\n"+body+"    lookup.maps:\n", 1)
	}

	for list, ok := range allowed {
		for key, val := range conds {
			fx := doc(list, "      - smtpd.when:\n          "+key+": "+val+"\n        smtpd.action: reject\n")
			_, diags := compileString(fx)
			want := slices.Contains(ok, key)

			if got := !hasDiag(diags, CodeConflict, in+list+"/0/smtpd.when/"+key); got != want || (want && diags.HasErrors()) {
				t.Errorf("%s with %s: allowed %v, diagnostics %v", list, key, want, diags)
			}
		}

		if _, diags := compileString(doc(list, "      - smtpd.when:\n          smtpd.listener_in_ref: [nowhere]\n        smtpd.action: reject\n")); !diags.HasErrors() {
			t.Errorf("%s: unknown listener accepted", list)
		}

		dup := "      - smtpd.id: x\n        smtpd.action: permit\n      - smtpd.id: x\n        smtpd.action: reject\n"
		if _, diags := compileString(doc(list, dup)); !hasDiag(diags, CodeConflict, in+list+"/1/smtpd.id") {
			t.Errorf("%s: duplicate rule ID accepted: %v", list, diags)
		}
	}
}

// headerVariants checks the end_of_headers rule header_sender_login.
func headerVariants(t *testing.T, src string) {
	t.Helper()

	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(src, "    lookup.maps:\n", `    smtpd.end_of_headers_rules:
      - smtpd.id: visible
        smtpd.use: header_sender_login
        smtpd.map_ref: logins
        smtpd.fields: [from, sender]
    lookup.maps:
`, 1)

	g, diags := compileString(fx)
	if g == nil {
		t.Fatalf("header rule refused: %v", diags)
	}

	if m := g.model.Instances["mx.Kunde.example"]; len(m.EndOfHeadersRules) != 1 || m.EndOfHeadersRules[0].Mode != "enforce" || m.EndOfHeadersDefault != "permit" {
		t.Fatalf("model: %+v", m.EndOfHeadersRules)
	}

	rule := in + "smtpd.end_of_headers_rules/0/"
	first := "    smtpd.end_of_headers_rules:\n"
	static := func(cond string) string {
		return first + "      - smtpd.when: {" + cond + "}\n        smtpd.action: reject\n"
	}

	if g, diags := compileString(strings.Replace(fx, first, "    smtpd.end_of_headers_default: reject\n"+static("smtpd.header_count: {smtpd.name: From, smtpd.not_equal: 1}"), 1)); g == nil {
		t.Fatalf("static header rule: %v", diags)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"no map":               {"header_sender_login\n        smtpd.map_ref: logins\n", "header_sender_login\n", CodeRequired, in + "smtpd.end_of_headers_rules/0/smtpd.map_ref"},
		"unknown map":          {"header_sender_login\n        smtpd.map_ref: logins", "header_sender_login\n        smtpd.map_ref: nowhere", CodeUnknownReference, in + "smtpd.end_of_headers_rules/0/smtpd.map_ref"},
		"field twice":          {"[from, sender]", "[from, from]", CodeConflict, in + "smtpd.end_of_headers_rules/0/smtpd.fields/1"},
		"access without key":   {"smtpd.use: header_sender_login", "smtpd.use: access_map", CodeConflict, rule + "smtpd.key"},
		"condition on a login": {"smtpd.use: header_sender_login", "smtpd.when: {smtpd.sender_is_null: true}\n        smtpd.use: header_sender_login", CodeConflict, rule + "smtpd.when"},
		"action and use":       {"smtpd.use: header_sender_login", "smtpd.action: reject\n        smtpd.use: header_sender_login", CodeConflict, rule + "smtpd.use"},
		"bad pattern":          {first, static("smtpd.header_matches: {smtpd.name: Subject, smtpd.pattern: '('}"), CodeInvalidValue, rule + "smtpd.when/smtpd.header_matches/smtpd.pattern"},
		"bad exception":        {first, static("smtpd.header_matches: {smtpd.name: Subject, smtpd.pattern: a, smtpd.unless_pattern: '('}"), CodeInvalidValue, rule + "smtpd.when/smtpd.header_matches/smtpd.unless_pattern"},
		"pattern alone":        {first, static("smtpd.header_matches: {smtpd.pattern: a}"), CodeRequired, rule + "smtpd.when/smtpd.header_matches"},
		"field name":           {first, static("smtpd.header_count: {smtpd.name: 'From:', smtpd.equal: 1}"), CodeInvalidValue, rule + "smtpd.when/smtpd.header_count/smtpd.name"},
		"two bounds":           {first, static("smtpd.header_count: {smtpd.name: From, smtpd.equal: 1, smtpd.not_equal: 2}"), CodeRequired, rule + "smtpd.when/smtpd.header_count"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// lookupVariants checks connection maps against the policy fixture.
func lookupVariants(t *testing.T, src string) {
	t.Helper()

	in := "core.instances/mx.Kunde.example/"

	const static = "      logins:\n        lookup.entries:\n          \"Sales@Example.test\": [\"u-anna\", \"u-ben\"]\n          \"anna@example.test\": [\"u-anna\"]\n"

	conn := func(endpoint, mapBody string) string {
		return strings.Replace(src, static, "      logins:\n"+mapBody+"    lookup.connections:\n      maps:\n        lookup.type: socketmap\n        lookup.endpoint: \""+endpoint+"\"\n", 1)
	}
	dynamic := "        lookup.connection_ref: maps\n        lookup.name: sender_logins\n"

	g, diags := compileString(conn("unix:/run/switchpost/maps.sock", dynamic))
	if g == nil {
		t.Fatalf("connection map refused: %v", diags)
	}

	if c := g.model.Instances["mx.Kunde.example"].Connections["maps"]; c.MaxReplyBytes != 100000 || c.MaxLengthDigits != 10 || time.Duration(c.LookupTimeout) != 6*time.Second {
		t.Fatalf("connection defaults: %+v", c)
	}

	for name, tc := range map[string]struct {
		src  string
		code Code
		path string
	}{
		"remote tcp":         {conn("192.0.2.1:7000", dynamic), CodeInvalidValue, in + "lookup.connections/maps/lookup.endpoint"},
		"relative socket":    {conn("unix:maps.sock", dynamic), CodeInvalidValue, in + "lookup.connections/maps/lookup.endpoint"},
		"unknown connection": {conn("127.0.0.1:7000", "        lookup.connection_ref: other\n        lookup.name: x\n"), CodeUnknownReference, in + "lookup.maps/logins/lookup.connection_ref"},
		"no external name":   {conn("127.0.0.1:7000", "        lookup.connection_ref: maps\n"), CodeRequired, in + "lookup.maps/logins/lookup.name"},
		"space in the name":  {conn("127.0.0.1:7000", "        lookup.connection_ref: maps\n        lookup.name: \"a b\"\n"), CodeInvalidValue, in + "lookup.maps/logins/lookup.name"},
		"entries and connection": {conn("127.0.0.1:7000", dynamic+"        lookup.entries:\n          \"a@example.test\": [\"u-a\"]\n"),
			CodeConflict, in + "lookup.maps/logins/lookup.entries"},
		"name without connection": {strings.Replace(src, "      logins:\n", "      logins:\n        lookup.name: x\n", 1), CodeConflict, in + "lookup.maps/logins/lookup.name"},
		"grpc without mtls":       {strings.Replace(conn("127.0.0.1:7000", dynamic), "lookup.type: socketmap", "lookup.type: grpc", 1), CodeRequired, in + "lookup.connections/maps/lookup.mtls/lookup.ca_file"},
		"service on socketmap":    {conn("127.0.0.1:7000", dynamic+"        lookup.service: sender\n"), CodeConflict, in + "lookup.maps/logins/lookup.service"},
		"tls on socketmap": {strings.Replace(conn("127.0.0.1:7000", dynamic), "lookup.type: socketmap", "lookup.type: socketmap\n        lookup.mtls:\n          lookup.ca_file: \"/etc/ca.pem\"", 1),
			CodeConflict, in + "lookup.connections/maps/lookup.mtls"},
	} {
		if _, diags := compileString(tc.src); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// policyVariants checks warnings and accepted variants of the policy
// fixture of TestRelayAndSenderRules.
func policyVariants(t *testing.T, src string, diags Diagnostics) {
	t.Helper()

	in := "core.instances/mx.Kunde.example/"

	// The unscoped sender_login rule sees the AUTH-less test listener.
	if !hasDiag(diags, CodePolicyGap, in+"smtpd.mail_from_rules/1") || diags.HasErrors() {
		t.Fatalf("sender_login warning: %v", diags)
	}

	// A hub permit by client network loads; a listener no permit reaches
	// is warned about.
	hub := strings.Replace(src, "          smtpd.authenticated: true\n        smtpd.action: permit", "          smtpd.client_ip_in: [\"192.0.2.0/24\"]\n        smtpd.action: permit", 1)
	hub = strings.Replace(hub, "smtpd.listener_in_ref: [test]\n          smtpd.destination_in: [final]", "smtpd.listener_in_ref: [test]\n          smtpd.destination_in: [final]\n          smtpd.client_ip_in: [\"127.0.0.0/8\"]", 1)

	if g, diags := compileString(hub); g == nil {
		t.Fatalf("hub permit refused: %v", diags)
	}

	// Only the login permit is left: it cannot reach the AUTH-less test
	// listener.
	loginOnly := strings.Replace(src, "        smtpd.action: permit", "        smtpd.action: defer", 1)
	if g, diags := compileString(loginOnly); g == nil || !hasDiag(diags, CodePolicyGap, in+"smtpd.listeners/test") {
		t.Fatalf("login-only permit: %v", diags)
	}

	unreached := strings.ReplaceAll(src, "        smtpd.action: permit", "        smtpd.action: defer")
	if g, diags := compileString(unreached); g == nil || !hasDiag(diags, CodePolicyGap, in+"smtpd.listeners/test") {
		t.Fatalf("unreached listener: %v", diags)
	}

	// A single account needs no list.
	if g, diags := compileString(strings.Replace(src, `"anna@example.test": ["u-anna"]`, `"anna@example.test": u-anna`, 1)); g == nil ||
		len(g.model.Instances["mx.Kunde.example"].Maps["logins"].Entries["anna@example.test"]) != 1 {
		t.Fatalf("scalar entry: %v", diags)
	}

	// A global relay host is inherited.
	global := strings.Replace(src, "    routing.defaults:\n      routing.relayhost_ref: \"relay.example.test\"\n", "", 1)
	global = strings.Replace(global, "core.instances:", "routing.defaults:\n  routing.relayhost_ref: \"relay.example.test\"\n\ncore.instances:", 1)

	if g, diags := compileString(global); g == nil || g.model.Instances["mx.Kunde.example"].RoutingDefaults.RelayHost != "relay.example.test" {
		t.Fatalf("inherited relay host: %v", diags)
	}
}

// TestRestartChanges: a changed reload=restart value is reported, a
// next_transaction value is not, and the comparison stays within the
// role's view and the instance.
func TestRestartChanges(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "valid.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	src := string(raw)

	base, diags := compileString(src)
	if base == nil {
		t.Fatal(diags)
	}

	changed := func(old, new string) []string {
		t.Helper()

		if !strings.Contains(src, old) {
			t.Fatalf("fixture lacks %q", old)
		}

		g, diags := compileString(strings.Replace(src, old, new, 1))
		if g == nil {
			t.Fatal(diags)
		}

		return RestartChanges(base, g, "receive", "mx.Kunde.example")
	}

	if got := RestartChanges(base, base, "receive", "mx.Kunde.example"); len(got) != 0 {
		t.Fatalf("identical: %v", got)
	}

	if got := changed("core.hostname: \"mx.example.test\"", "core.hostname: \"mx2.example.test\""); !slices.Equal(got, []string{"core.instances/mx.Kunde.example/core.hostname"}) {
		t.Fatalf("hostname: %v", got)
	}

	if got := changed("smtpd.port: 2525", "smtpd.port: 2527"); len(got) != 0 {
		t.Fatalf("port: %v", got)
	}

	if got := changed("smtpd.max_message_bytes: 1048576", "smtpd.max_message_bytes: 2097152"); len(got) != 0 {
		t.Fatalf("next_session value reported: %v", got)
	}

	// A cleanup-only restart value does not block receive.
	if got := changed("    cleanup.staging:\n", "    cleanup.max_parallel: 4\n    cleanup.staging:\n"); len(got) != 0 {
		t.Fatalf("cleanup value blocks receive: %v", got)
	}

	if got := changed("logging.format: json", "logging.format: text"); !slices.Equal(got, []string{"logging.format"}) {
		t.Fatalf("global: %v", got)
	}

	// Another instance's values are not this instance's restart.
	g, _ := compileString(strings.Replace(src, "smtpd.port: 2525", "smtpd.port: 2527", 1))
	if got := RestartChanges(base, g, "receive", "other"); len(got) != 0 {
		t.Fatalf("other instance: %v", got)
	}
}

// TestRestartSecretRef: a changed file reference on a restart leaf is a
// restart change, although the leaf value is redacted.
func TestRestartSecretRef(t *testing.T) {
	dir := t.TempDir()
	src := submissionConfig(t, dir)

	if err := os.WriteFile(filepath.Join(dir, "user2"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	base, diags := compileString(src)
	if base == nil {
		t.Fatal(diags)
	}

	g, diags := compileString(strings.Replace(src, dir+"/user}", dir+"/user2}", 1))
	if g == nil {
		t.Fatal(diags)
	}

	got := RestartChanges(base, g, "receive", "mx.Kunde.example")
	if len(got) != 1 || !strings.HasSuffix(got[0], "nauthilus.username") {
		t.Fatalf("changed reference: %v", got)
	}

	if got := RestartChanges(base, base, "receive", "mx.Kunde.example"); len(got) != 0 {
		t.Fatalf("identical: %v", got)
	}
}

// TestNauthilusPolicies checks nauthilus.policies and the entries naming
// them (M3.3 WP-3).
func TestNauthilusClientCredentials(t *testing.T) {
	dir := t.TempDir()
	fx := submissionConfig(t, dir)
	sp := "nauthilus.profiles/mail-auth/nauthilus.password/nauthilus.service_auth"

	basic := "        nauthilus.method: basic\n        nauthilus.username: \"${file:" + dir + "/user}\"\n        nauthilus.password: \"${file:" + dir + "/pass}\"\n"
	grant := "        nauthilus.method: client_credentials\n        nauthilus.token_url: \"https://id.example.test/oidc/token\"\n" +
		"        nauthilus.client_id: \"${file:" + dir + "/user}\"\n        nauthilus.client_secret: \"${file:" + dir + "/pass}\"\n" +
		"        nauthilus.client_auth: client_secret_post\n        nauthilus.scopes: [\"nauthilus:authenticate\", \"nauthilus:lookup_identity\"]\n"

	if strings.Count(fx, basic) != 1 {
		t.Fatal("fixture lacks the basic credential")
	}

	fx = strings.Replace(fx, basic, grant, 1)
	fx = strings.Replace(fx, "      nauthilus.endpoint: \"auth.example.test:9443\"\n", "      nauthilus.endpoint: \"192.0.2.1:9443\"\n      nauthilus.server_name: login.example.test\n", 1)

	g, diags := compileString(fx)
	if g == nil || diags.HasErrors() {
		t.Fatalf("client credentials refused: %v", diags)
	}

	if p := g.model.Nauthilus["mail-auth"].Password; p.ServerName != "login.example.test" || p.ServiceAuth.ClientAuth != "client_secret_post" || len(p.ServiceAuth.Scopes) != 2 {
		t.Fatalf("model: %+v", p)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"no token URL":         {"        nauthilus.token_url: \"https://id.example.test/oidc/token\"\n", "", CodeRequired, sp + "/nauthilus.token_url"},
		"plaintext token URL":  {"https://id.example.test/oidc/token", "http://id.example.test/oidc/token", CodeInvalidValue, sp + "/nauthilus.token_url"},
		"no client secret":     {"        nauthilus.client_secret: \"${file:" + dir + "/pass}\"\n", "", CodeRequired, sp + "/nauthilus.client_id"},
		"two scopes in one":    {"\"nauthilus:authenticate\", ", "\"a b\", ", CodeInvalidValue, sp + "/nauthilus.scopes/0"},
		"a password as well":   {"nauthilus.client_auth: client_secret_post", "nauthilus.password: \"${file:" + dir + "/pass}\"", CodeConflict, sp},
		"fields without grant": {"nauthilus.method: client_credentials", "nauthilus.method: basic", CodeConflict, sp},
		"server name as URL":   {"nauthilus.server_name: login.example.test", "nauthilus.server_name: \"https://login.example.test\"", CodeInvalidValue, "nauthilus.profiles/mail-auth/nauthilus.password/nauthilus.server_name"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

func TestNauthilusPolicies(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    nauthilus.policies:
      send_as:
        nauthilus.endpoint: "auth.example.test:9443"
        nauthilus.tls_profile_ref: auth-client
        nauthilus.namespace: mail
        nauthilus.action: rcpt
        nauthilus.attributes: [sender, client_ip]
        nauthilus.service_auth:
          nauthilus.method: basic
          nauthilus.username: "${file:`+dir+`/user}"
          nauthilus.password: "${file:`+dir+`/pass}"
    smtpd.before_data_rules:
      - smtpd.nauthilus_ref: send_as
        smtpd.mode: observe
        smtpd.overrides:
          smtpd.not_applicable: defer
    smtpd.inbound_domains:
`, 1)

	g, diags := compileString(fx)
	if g == nil || diags.HasErrors() {
		t.Fatalf("nauthilus policy refused: %v", diags)
	}

	m := g.model.Instances["mx.Kunde.example"]
	if p := m.NauthilusPolicies["send_as"]; p.Protocol != "grpc" || p.Timeout.Std() != 2*time.Second || m.BeforeDataRules[0].Overrides.NotApplicable != "defer" {
		t.Fatalf("model: %+v %+v", p, m.BeforeDataRules[0])
	}

	if out := showText(t, g, ShowOptions{Role: "receive"}); strings.Contains(out, dir) || !strings.Contains(out, "nauthilus.policies") {
		t.Fatalf("show reveals a protected path or omits the policy:\n%s", out)
	}

	np := in + "nauthilus.policies/send_as/"

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"https without URL":    {"        nauthilus.endpoint: \"auth.example.test:9443\"\n", "        nauthilus.protocol: https\n        nauthilus.endpoint: \"auth.example.test:9443\"\n", CodeInvalidValue, np + "nauthilus.endpoint"},
		"http URL":             {"        nauthilus.endpoint: \"auth.example.test:9443\"\n", "        nauthilus.protocol: https\n        nauthilus.endpoint: \"http://auth.example.test/api/v1/policy/decisions\"\n", CodeInvalidValue, np + "nauthilus.endpoint"},
		"grpc URL":             {`"auth.example.test:9443"` + "\n        nauthilus.tls_profile_ref: auth-client\n        nauthilus.namespace", `"https://auth.example.test/x"` + "\n        nauthilus.tls_profile_ref: auth-client\n        nauthilus.namespace", CodeInvalidValue, np + "nauthilus.endpoint"},
		"no credential":        {"          nauthilus.method: basic\n", "", CodeRequired, np + "nauthilus.service_auth/nauthilus.method"},
		"client credentials":   {"          nauthilus.method: basic\n", "          nauthilus.method: client_credentials\n", CodeConflict, np + "nauthilus.service_auth/nauthilus.method"},
		"no target":            {"        nauthilus.action: rcpt\n", "", CodeRequired, np + "nauthilus.action"},
		"no TLS profile":       {"        nauthilus.tls_profile_ref: auth-client\n        nauthilus.namespace", "        nauthilus.namespace", CodeRequired, np + "nauthilus.tls_profile_ref"},
		"duplicate attribute":  {"[sender, client_ip]", "[sender, sender]", CodeConflict, np + "nauthilus.attributes/1"},
		"unknown attribute":    {"[sender, client_ip]", "[sender, password]", CodeInvalidValue, np + "nauthilus.attributes/1"},
		"timeout above budget": {"        nauthilus.action: rcpt\n", "        nauthilus.action: rcpt\n        nauthilus.timeout: 31s\n", CodeOutOfRange, np + "nauthilus.timeout"},
		"unknown target":       {"      - smtpd.nauthilus_ref: send_as", "      - smtpd.nauthilus_ref: other", CodeUnknownReference, in + "smtpd.before_data_rules/0/smtpd.nauthilus_ref"},
		"action and target":    {"      - smtpd.nauthilus_ref: send_as", "      - smtpd.nauthilus_ref: send_as\n        smtpd.action: permit", CodeConflict, in + "smtpd.before_data_rules/0/smtpd.action"},
		"policy service keys":  {"smtpd.not_applicable: defer", "smtpd.ok: continue", CodeConflict, in + "smtpd.before_data_rules/0/smtpd.overrides"},
		"bad effect value":     {"smtpd.not_applicable: defer", "smtpd.deny: permit", CodeInvalidValue, in + "smtpd.before_data_rules/0/smtpd.overrides/smtpd.deny"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestMilterFilters checks milter.filters and the entries naming them
// (M3.3 WP-4).
func TestMilterFilters(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    milter.filters:
      rspamd:
        milter.endpoint: "unix:/run/switchpost/rspamd.sock"
        milter.macros:
          milter.connect:
            "{sp_session_id}":
              milter.from: session.id
          milter.mail:
            auth_authen:
              milter.from: auth.account
            auth_type:
              milter.from: auth.mechanism
            i:
              milter.from: message.id
        milter.permissions:
          milter.add_headers: true
    smtpd.end_of_message_rules:
      - smtpd.milter_ref: rspamd
        smtpd.on_error: continue
    smtpd.rcpt_rules:
      - smtpd.milter_ref: rspamd
    smtpd.inbound_domains:
`, 1)

	g, diags := compileString(fx)
	if g == nil || diags.HasErrors() {
		t.Fatalf("milter refused: %v", diags)
	}

	m := g.model.Instances["mx.Kunde.example"]
	if f := m.MilterFilters["rspamd"]; f.Protocol != 6 || f.Timeouts.EndOfMessage.Std() != 30*time.Second || m.EndOfMessageRules[0].OnError != "continue" {
		t.Fatalf("model: %+v %+v", f, m.EndOfMessageRules[0])
	}

	mp := in + "milter.filters/rspamd/"

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"public TCP":        {`"unix:/run/switchpost/rspamd.sock"`, `"192.0.2.1:11332"`, CodeInvalidValue, mp + "milter.endpoint"},
		"host name":         {`"unix:/run/switchpost/rspamd.sock"`, `"rspamd:11332"`, CodeInvalidValue, mp + "milter.endpoint"},
		"protocol 2":        {"        milter.macros:\n", "        milter.protocol: 2\n        milter.macros:\n", CodeOutOfRange, mp + "milter.protocol"},
		"standard macro":    {`"{sp_session_id}"`, `"{daemon_name}"`, CodeConflict, mp + "milter.macros/milter.connect/{daemon_name}"},
		"short notation":    {`"{sp_session_id}"`, `"{j}"`, CodeConflict, mp + "milter.macros/milter.connect/{j}"},
		"auth from a value": {"            auth_authen:\n              milter.from: auth.account", "            auth_authen:\n              milter.value: x", CodeConflict, mp + "milter.macros/milter.mail/auth_authen"},
		"type from account": {"              milter.from: auth.mechanism", "              milter.from: auth.account", CodeConflict, mp + "milter.macros/milter.mail/auth_type"},
		"i from session":    {"              milter.from: message.id", "              milter.from: session.id", CodeConflict, mp + "milter.macros/milter.mail/i"},
		"from and value":    {"              milter.from: session.id\n", "              milter.from: session.id\n              milter.value: x\n", CodeConflict, mp + "milter.macros/milter.connect/{sp_session_id}"},
		"secret field":      {"milter.from: session.id", "milter.from: auth.password", CodeInvalidValue, mp + "milter.macros/milter.connect/{sp_session_id}/milter.from"},
		"unknown filter":    {"      - smtpd.milter_ref: rspamd\n        smtpd.on_error", "      - smtpd.milter_ref: other\n        smtpd.on_error", CodeUnknownReference, in + "smtpd.end_of_message_rules/0/smtpd.milter_ref"},
		"overrides":         {"      - smtpd.milter_ref: rspamd\n    smtpd.inbound", "      - smtpd.milter_ref: rspamd\n        smtpd.overrides:\n          smtpd.ok: continue\n    smtpd.inbound", CodeConflict, in + "smtpd.rcpt_rules/0/smtpd.overrides"},
		"on_error static":   {"      - smtpd.milter_ref: rspamd\n        smtpd.on_error", "      - smtpd.action: permit\n        smtpd.on_error", CodeConflict, in + "smtpd.end_of_message_rules/0/smtpd.on_error"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}

	// M3.4 WP-9c: envelope changes by a filter.
	env := strings.Replace(fx, "          milter.add_headers: true\n", "          milter.change_sender: true\n          milter.change_recipients: true\n", 1)
	if _, diags := compileString(env); diags.HasErrors() {
		t.Errorf("envelope rights refused: %v", diags)
	}
}

// TestHookRegistrations checks hooks.registrations and the entries naming
// them (draft-degennaro-mta-hooks-03 §§4.1, 7.1; M3.3 WP-5).
func TestHookRegistrations(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    hooks.registrations:
      scan:
        hooks.registration_url: "https://hooks.example.test/registrations"
        hooks.tls_profile_ref: auth-client
        hooks.bearer: "${file:`+dir+`/pass}"
        hooks.subscriptions:
          - hooks.stages: [rcpt, data]
            hooks.filter:
              hooks.envelope_to: "*@example.test"
              hooks.authenticated: required
            hooks.properties: [/envelope, /message/headers, /ext/org.example.scan]
            hooks.grants:
              - hooks.path: /action
                hooks.values: [accept, reject]
              - hooks.path: /ext/org.example.scan
                hooks.max: 4096
          - hooks.stages: [data]
            hooks.on_failure: continue
            hooks.grants:
              - hooks.path: /message/headers
    smtpd.end_of_message_rules:
      - smtpd.mta_hook_ref: scan
    smtpd.rcpt_rules:
      - smtpd.mta_hook_ref: scan
    smtpd.inbound_domains:
`, 1)

	g, diags := compileString(fx)
	if g == nil || diags.HasErrors() {
		t.Fatalf("hooks refused: %v", diags)
	}

	h := g.model.Instances["mx.Kunde.example"].HookRegistrations["scan"]
	if h.Timeout.Std() != 3*time.Second || h.Subscriptions[0].OnFailure != "tempfail" || h.Subscriptions[0].Grants[0].Max != -1 || HookLabel("scan", h) != "scan" {
		t.Fatalf("model: %+v", h)
	}

	hp := in + "hooks.registrations/scan/"
	sp := hp + "hooks.subscriptions/0/"

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"plain http":        {`"https://hooks.example.test/registrations"`, `"http://hooks.example.test/registrations"`, CodeInvalidValue, hp + "hooks.registration_url"},
		"loopback no flag":  {`"https://hooks.example.test/registrations"`, `"http://127.0.0.1:8080/registrations"`, CodeInvalidValue, hp + "hooks.registration_url"},
		"both URLs":         {"        hooks.tls_profile_ref", "        hooks.discovery_url: \"https://hooks.example.test/.well-known/mta-hooks\"\n        hooks.tls_profile_ref", CodeConflict, hp + "hooks.registration_url"},
		"no TLS profile":    {"        hooks.tls_profile_ref: auth-client\n", "", CodeRequired, hp + "hooks.tls_profile_ref"},
		"no credential":     {"        hooks.bearer: \"${file:" + dir + "/pass}\"\n", "", CodeRequired, hp + "hooks.bearer"},
		"label mta":         {"        hooks.tls_profile_ref", "        hooks.label: mta\n        hooks.tls_profile_ref", CodeInvalidValue, hp + "hooks.label"},
		"mixed stages":      {"[rcpt, data]", "[rcpt, route]", CodeConflict, sp + "hooks.stages"},
		"dsn stage":         {"[rcpt, data]", "[rcpt, dsn]", CodeConflict, sp + "hooks.stages"},
		"no property":       {"[/envelope, /message/headers", "[/mailbox, /message/headers", CodeValueNotImplemented, sp + "hooks.properties/0"},
		"auto directly":     {"        hooks.tls_profile_ref", "        hooks.serialization: auto\n        hooks.tls_profile_ref", CodeConflict, hp + "hooks.serialization"},
		"http3 plaintext":   {"        hooks.tls_profile_ref", "        hooks.http3: true\n        hooks.loopback_plaintext: true\n        hooks.tls_profile_ref", CodeConflict, hp + "hooks.http3"},
		"working set":       {"        hooks.tls_profile_ref", "        hooks.max_message_bytes: 104857600\n        hooks.tls_profile_ref", CodeConflict, hp + "hooks.working_set_bytes"},
		"mixed filter":      {"hooks.filter:\n", "hooks.filter:\n              hooks.operator: not\n              hooks.conditions: [{hooks.envelope_from: \"a@b.test\"}]\n", CodeConflict, sp + "hooks.filter/hooks.operator"},
		"empty operator":    {"hooks.filter:\n              hooks.envelope_to: \"*@example.test\"\n", "hooks.filter:\n              hooks.operator: or\n", CodeConflict, sp + "hooks.filter/hooks.operator"},
		"empty condition":   {"hooks.filter:\n              hooks.envelope_to: \"*@example.test\"\n", "hooks.filter:\n              hooks.operator: or\n              hooks.conditions: [{hooks.envelope_to: \"a@b.test\"}, {}]\n", CodeRequired, sp + "hooks.filter/hooks.conditions/1"},
		"nested login":      {"hooks.filter:\n              hooks.envelope_to: \"*@example.test\"\n", "hooks.filter:\n              hooks.operator: not\n              hooks.conditions: [{hooks.operator: or, hooks.conditions: [{hooks.auth_login: a, hooks.authenticated: absent}]}]\n", CodeConflict, sp + "hooks.filter/hooks.conditions/0/hooks.conditions/0/hooks.auth_login"},
		"derived grant":     {"/message/headers\n    smtpd.end", "/message/subject\n    smtpd.end", CodeValueNotImplemented, hp + "hooks.subscriptions/1/hooks.grants/0/hooks.path"},
		"bad pointer":       {"[/envelope, /message/headers", "[envelope, /message/headers", CodeInvalidValue, sp + "hooks.properties/0"},
		"envelope grant":    {"              - hooks.path: /action\n", "              - hooks.path: /envelope/to\n", CodeValueNotImplemented, sp + "hooks.grants/0/hooks.path"},
		"unknown action":    {"[accept, reject]", "[accept, hold]", CodeInvalidValue, sp + "hooks.grants/0/hooks.values/1"},
		"partial wildcard":  {"/ext/org.example.scan\n                hooks.max", "/ext/org.*\n                hooks.max", CodeInvalidValue, sp + "hooks.grants/1/hooks.path"},
		"header at rcpt":    {"          - hooks.stages: [data]\n", "          - hooks.stages: [rcpt]\n", CodeConflict, hp + "hooks.subscriptions/1/hooks.grants/0/hooks.path"},
		"response uncapped": {"              - hooks.path: /action\n", "              - hooks.path: /response\n", CodeRequired, sp + "hooks.grants/0/hooks.path"},
		"envelope at ehlo":  {"[rcpt, data]\n            hooks.filter", "[ehlo]\n            hooks.filter", CodeConflict, sp + "hooks.filter"},
		"unknown ref":       {"      - smtpd.mta_hook_ref: scan\n    smtpd.rcpt", "      - smtpd.mta_hook_ref: other\n    smtpd.rcpt", CodeUnknownReference, in + "smtpd.end_of_message_rules/0/smtpd.mta_hook_ref"},
		"on_error":          {"      - smtpd.mta_hook_ref: scan\n    smtpd.inbound", "      - smtpd.mta_hook_ref: scan\n        smtpd.on_error: continue\n    smtpd.inbound", CodeConflict, in + "smtpd.rcpt_rules/0/smtpd.on_error"},
		"no subscription":   {"[rcpt, data]", "[data]", CodeConflict, in + "smtpd.rcpt_rules/0/smtpd.mta_hook_ref"},
		"stage not called":  {"    smtpd.rcpt_rules:\n      - smtpd.mta_hook_ref: scan\n", "", CodeConflict, sp + "hooks.stages/0"},
		"relax elsewhere":   {"              - hooks.path: /ext/org.example.scan\n", "              - hooks.path: /ext/org.example.scan\n                hooks.relax: true\n", CodeConflict, sp + "hooks.grants/1/hooks.relax"},
		"capabilities":      {"              - hooks.path: /action\n", "              - hooks.path: /capabilities\n", CodeConflict, sp + "hooks.grants/0/hooks.path"},
		"tls at connect":    {"[rcpt, data]\n            hooks.filter:\n              hooks.envelope_to: \"*@example.test\"\n", "[connect]\n            hooks.filter:\n              hooks.tls: required\n", CodeConflict, sp + "hooks.filter/hooks.tls"},
		"origin with path":  {"        hooks.tls_profile_ref", "        hooks.origins: [\"https://other.example.test/x\"]\n        hooks.tls_profile_ref", CodeInvalidValue, hp + "hooks.origins/0"},
		"response star":     {"              - hooks.path: /action\n", "              - hooks.path: /response/*\n", CodeRequired, sp + "hooks.grants/0/hooks.path"},
		"before data":       {"    smtpd.end_of_message_rules:\n      - smtpd.mta_hook_ref: scan\n", "    smtpd.before_data_rules:\n      - smtpd.mta_hook_ref: scan\n", CodeConflict, in + "smtpd.before_data_rules/0/smtpd.mta_hook_ref"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestGRPCHandoff (M8.1): a grpc route and a relay listener load complete;
// a missing or foreign part of either is refused, and no route keeps an SMTP
// next hop beside its relay host.
func TestGRPCHandoff(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/grpc.relay/"
	rt := "routing.routes/west/"

	for _, f := range []string{"key", "old", "cs"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	fx := strings.Replace(submissionConfig(t, dir), "routing.routes:\n", `routing.routes:
  west:
    routing.transport: grpc
    grpc.endpoint: "west.example.test:9443"
    grpc.destination_instance: egress
    grpc.auth:
      grpc.method: shared_secret
      grpc.service_id: sub-west
      grpc.secret: "${file:`+dir+`/key}"
`, 1)
	fx = strings.Replace(fx, "    smtpd.inbound_domains:\n", `    grpc.relay:
      grpc.listen: "127.0.0.1:9443"
      grpc.tls_profile_ref: mail
      grpc.allowed_methods: [shared_secret]
      grpc.services:
        east:
          grpc.allowed_methods: [shared_secret]
          grpc.permissions: [submit, health]
          grpc.secret: "${file:`+dir+`/key}"
          grpc.previous_secret: "${file:`+dir+`/old}"
          grpc.previous_secret_valid_until: "2027-01-15T12:00:00Z"
          grpc.source_instances: [submission]
    routing.per_service:
      routing.max_messages: 100
    smtpd.inbound_domains:
`, 1)

	g, diags := compileString(fx)
	if g == nil {
		t.Fatalf("fixture: %v", diags)
	}

	if r := g.model.Routes["west"]; r.GRPCTimeout.Std() != 30*time.Second || r.GRPCIdle.Std() != 15*time.Minute || r.GRPCMaxCalls != 300 || EgressIdentity("west", r, Instance{}) != "route=west grpc=west.example.test:9443 instance=egress" {
		t.Fatalf("route %+v", r)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"no destination":     {"    grpc.destination_instance: egress\n", "", CodeRequired, rt + "grpc.destination_instance"},
		"no method":          {"      grpc.method: shared_secret\n", "", CodeRequired, rt + "grpc.auth/grpc.method"},
		"secret with mtls":   {"grpc.method: shared_secret", "grpc.method: mtls", CodeConflict, rt + "grpc.auth/grpc.secret"},
		"smtp next hop":      {"    grpc.destination_instance: egress\n", "    grpc.destination_instance: egress\n    smtp.next_hop: \"a.test:25\"\n", CodeConflict, rt + "smtp.next_hop"},
		"smtp tls":           {"    grpc.destination_instance: egress\n", "    grpc.destination_instance: egress\n    smtp.tls_policy: verify\n", CodeConflict, "routing.routes/west"},
		"grpc on smtp":       {"    routing.transport: grpc\n", "    routing.transport: smtp\n    smtp.next_hop: \"a.test:25\"\n", CodeConflict, "routing.routes/west"},
		"unlisted method":    {"grpc.allowed_methods: [shared_secret]\n      grpc.services", "grpc.allowed_methods: [oauth2]\n      grpc.services", CodeConflict, in + "grpc.services/east/grpc.allowed_methods/0"},
		"no source":          {"          grpc.source_instances: [submission]\n", "", CodeRequired, in + "grpc.services/east/grpc.source_instances"},
		"rotation no end":    {"          grpc.previous_secret_valid_until: \"2027-01-15T12:00:00Z\"\n", "", CodeConflict, in + "grpc.services/east/grpc.previous_secret"},
		"rotation local":     {"2027-01-15T12:00:00Z", "2027-01-15T12:00:00+01:00", CodeInvalidValue, in + "grpc.services/east/grpc.previous_secret_valid_until"},
		"listener name":      {"    smtpd.listeners:\n", "    smtpd.listeners:\n      grpc:\n        smtpd.protocol: smtp\n        smtpd.addresses: [\"127.0.0.1\"]\n        smtpd.port: 2599\n", CodeConflict, "core.instances/mx.Kunde.example/smtpd.listeners/grpc"},
		"no server cert":     {"      grpc.tls_profile_ref: mail\n", "", CodeRequired, in + "grpc.tls_profile_ref"},
		"mtls without names": {"          grpc.allowed_methods: [shared_secret]\n", "          grpc.allowed_methods: [shared_secret, mtls]\n", CodeConflict, in + "grpc.services/east/grpc.dns_sans"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestQueueAdvice (M7.1): the queue's advisory bindings load with their
// classes and profiles; an unknown name, a missing grant and a profile
// that would retry sooner than queue.retry are refused.
func TestQueueAdvice(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/"
	bind := func(name, stage, extra string) string {
		return "      " + name + ":\n        lua.api_version: 1\n        lua.language: lua51\n        lua.file: \"queue.lua\"\n        lua.stage: " + stage +
			"\n        lua.mode: enforce\n        lua.on_error: continue\n        lua.actions: [suggest]\n        lua.reason_keys: [known]\n" + extra
	}
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    queue.classes:
      bulk:
        queue.max_active_deliveries: 5
    queue.retry_profiles:
      slow:
        queue.initial_interval: "15m"
        queue.max_interval: "8h"
    queue.max_pace_duration: "20m"
    lua.root: "/etc/switchpost/lua"
    lua.bindings:
`+bind("classify", "queue.classify", "        lua.class_allowlist_ref: [bulk]\n")+
		bind("retry", "queue.retry", "        lua.retry_profile_allowlist_ref: [slow]\n        lua.categories: [overload]\n")+
		bind("pace", "queue.pace", "        lua.read: [limits]\n        lua.required: [limits]\n")+`    lua.calls:
      - lua.stage: queue.classify
        lua.binding_ref: classify
      - lua.stage: queue.retry
        lua.binding_ref: retry
      - lua.stage: queue.pace
        lua.binding_ref: pace
    smtpd.inbound_domains:
`, 1)

	g, diags := compileString(fx)
	if g == nil {
		t.Fatalf("fixture: %v", diags)
	}

	if ic := g.model.Instances["mx.Kunde.example"]; ic.Classes["bulk"].MaxActive != 5 || ic.RetryProfiles["slow"].JitterPercent != 10 || ic.MaxPace.Std() != 20*time.Minute {
		t.Fatalf("model: %+v %+v %v", ic.Classes, ic.RetryProfiles, ic.MaxPace.Std())
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"unknown class":     {"_allowlist_ref: [bulk]", "_allowlist_ref: [other]", CodeUnknownReference, "lua.bindings/classify/lua.class_allowlist_ref/0"},
		"no class":          {"        lua.class_allowlist_ref: [bulk]\n", "", CodeRequired, "lua.bindings/classify/lua.class_allowlist_ref"},
		"unknown profile":   {"_allowlist_ref: [slow]", "_allowlist_ref: [other]", CodeUnknownReference, "lua.bindings/retry/lua.retry_profile_allowlist_ref/0"},
		"no category":       {"        lua.categories: [overload]\n", "", CodeRequired, "lua.bindings/retry/lua.categories"},
		"sooner":            {`initial_interval: "15m"`, `initial_interval: "1s"`, CodeConflict, "queue.retry_profiles/slow/queue.initial_interval"},
		"lower maximum":     {`max_interval: "8h"`, `max_interval: "2h"`, CodeConflict, "queue.retry_profiles/slow/queue.max_interval"},
		"above its maximum": {`initial_interval: "15m"`, `initial_interval: "9h"`, CodeConflict, "queue.retry_profiles/slow/queue.initial_interval"},
		"foreign grant":     {"        lua.read: [limits]\n", "        lua.read: [limits]\n        lua.categories: [overload]\n", CodeConflict, "lua.bindings/pace/lua.categories"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, in+tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

func TestLuaBindings(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    lookup.maps:
      blocked:
        lookup.entries:
          "spam.example.test": ["1"]
    lua.root: "/etc/switchpost/lua"
    lua.budget:
      lua.timeout: "25ms"
    lua.bindings:
      gate_rcpt:
        lua.api_version: 1
        lua.language: lua51
        lua.file: "inbound/rcpt.lua"
        lua.stage: inbound.rcpt
        lua.mode: enforce
        lua.on_error: defer
        lua.read: [recipient, auth]
        lua.required: [recipient]
        lua.actions: [reject, defer]
        lua.reply_keys: [rcpt.denied, rcpt.deferred]
        lua.reason_keys: [blocked]
        lua.map_allowlist_ref: [blocked]
        lua.param_schema:
          limit:
            lua.type: integer
            lua.min: 1
            lua.max: 10
        lua.params:
          limit: "3"
        lua.budget:
          lua.timeout: "10ms"
      tag:
        lua.api_version: 1
        lua.language: lua51
        lua.file: "inbound/tag.lua"
        lua.stage: inbound.end_of_message
        lua.mode: observe
        lua.on_error: continue
        lua.actions: [edit]
        lua.operations: [add_header]
        lua.header_names: [X-Policy]
        lua.reason_keys: [tagged]
    smtpd.end_of_message_rules:
      - smtpd.lua_ref: tag
    smtpd.rcpt_rules:
      - smtpd.lua_ref: gate_rcpt
    smtpd.inbound_domains:
`, 1)

	g, diags := compileString(fx)
	if g == nil || diags.HasErrors() {
		t.Fatalf("lua refused: %v", diags)
	}

	m := g.model.Instances["mx.Kunde.example"]
	if b := m.LuaBindings["gate_rcpt"]; b.Budget.Timeout.Std() != 10*time.Millisecond || b.Budget.MaxLookups != -1 || m.LuaWorker.Processes != 2 || m.LuaBudget.MaxDepth != 8 {
		t.Fatalf("model: %+v %+v", b.Budget, m.LuaWorker)
	}

	bp := in + "lua.bindings/gate_rcpt/"

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"unknown stage":     {"lua.stage: inbound.rcpt", "lua.stage: inbound.nope", CodeInvalidValue, bp + "lua.stage"},
		"escaping file":     {`"inbound/rcpt.lua"`, `"../rcpt.lua"`, CodeInvalidValue, bp + "lua.file"},
		"absolute file":     {`"inbound/rcpt.lua"`, `"/etc/rcpt.lua"`, CodeInvalidValue, bp + "lua.file"},
		"bad digest":        {`        lua.stage: inbound.rcpt`, "        lua.sha256: abc\n        lua.stage: inbound.rcpt", CodeInvalidValue, bp + "lua.sha256"},
		"on_error":          {"lua.on_error: defer", "lua.on_error: continue", CodeConflict, bp + "lua.on_error"},
		"observe policy":    {"lua.mode: observe\n        lua.on_error: continue", "lua.mode: observe\n        lua.on_error: defer", CodeConflict, in + "lua.bindings/tag/lua.on_error"},
		"read field":        {"[recipient, auth]", "[recipient, headers]", CodeInvalidValue, bp + "lua.read/1"},
		"required not read": {"lua.required: [recipient]", "lua.required: [sender]", CodeInvalidValue, bp + "lua.required/0"},
		"foreign action":    {"lua.actions: [reject, defer]", "lua.actions: [reject, edit]", CodeInvalidValue, bp + "lua.actions/1"},
		"no defer key":      {"[rcpt.denied, rcpt.deferred]", "[rcpt.denied]", CodeRequired, bp + "lua.reply_keys"},
		"foreign key":       {"[rcpt.denied, rcpt.deferred]", "[rcpt.denied, rcpt.deferred, data.denied]", CodeInvalidValue, bp + "lua.reply_keys/2"},
		"no reasons":        {"lua.reason_keys: [blocked]", "lua.reason_keys: []", CodeRequired, bp + "lua.reason_keys"},
		"unknown map":       {"lua.map_allowlist_ref: [blocked]", "lua.map_allowlist_ref: [other]", CodeUnknownReference, bp + "lua.map_allowlist_ref/0"},
		"param range":       {`limit: "3"`, `limit: "30"`, CodeInvalidValue, bp + "lua.params/limit"},
		"param undeclared":  {`limit: "3"`, "limit: \"3\"\n          other: \"x\"", CodeUnknownField, bp + "lua.params/other"},
		"budget raised":     {`lua.timeout: "10ms"`, `lua.timeout: "40ms"`, CodeConflict, bp + "lua.budget/lua.timeout"},
		"no header names":   {"        lua.header_names: [X-Policy]\n", "", CodeRequired, in + "lua.bindings/tag/lua.header_names"},
		"envelope op":       {"lua.stage: inbound.end_of_message\n        lua.mode: observe\n        lua.on_error: continue\n        lua.actions: [edit]\n        lua.operations: [add_header]", "lua.stage: cleanup.before_queue\n        lua.mode: observe\n        lua.on_error: continue\n        lua.actions: [edit]\n        lua.operations: [add_header, add_recipient]", CodeValueNotImplemented, in + "lua.bindings/tag/lua.operations/1"},
		"ops without edit":  {"lua.actions: [reject, defer]", "lua.actions: [reject, defer]\n        lua.operations: [add_header]", CodeConflict, bp + "lua.operations"},
		"no root":           {"    lua.root: \"/etc/switchpost/lua\"\n", "", CodeRequired, in + "lua.root"},
		"unknown ref":       {"      - smtpd.lua_ref: gate_rcpt", "      - smtpd.lua_ref: nope", CodeUnknownReference, in + "smtpd.rcpt_rules/0/smtpd.lua_ref"},
		"wrong list":        {"      - smtpd.lua_ref: tag\n", "      - smtpd.lua_ref: gate_rcpt\n", CodeConflict, in + "smtpd.end_of_message_rules/0/smtpd.lua_ref"},
		"lua with action":   {"      - smtpd.lua_ref: gate_rcpt", "      - smtpd.lua_ref: gate_rcpt\n        smtpd.action: permit", CodeConflict, in + "smtpd.rcpt_rules/0/smtpd.action"},
		"lua on_error":      {"      - smtpd.lua_ref: gate_rcpt", "      - smtpd.lua_ref: gate_rcpt\n        smtpd.on_error: continue", CodeConflict, in + "smtpd.rcpt_rules/0/smtpd.on_error"},
		"observe enforced":  {"      - smtpd.lua_ref: gate_rcpt", "      - smtpd.lua_ref: gate_rcpt\n        smtpd.mode: observe", CodeConflict, in + "smtpd.rcpt_rules/0/smtpd.mode"},
		"two call sites":    {"      - smtpd.lua_ref: gate_rcpt", "      - smtpd.lua_ref: gate_rcpt\n      - smtpd.lua_ref: gate_rcpt", CodeConflict, in + "smtpd.rcpt_rules/1/smtpd.lua_ref"},
		"protected header":  {"lua.header_names: [X-Policy]", "lua.header_names: [X-Policy, DKIM-Signature]", CodeConflict, in + "lua.bindings/tag/lua.header_names/1"},
		"no restarts":       {"    lua.budget:\n      lua.timeout: \"25ms\"\n", "    lua.worker:\n      lua.max_restarts: 0\n", CodeOutOfRange, in + "lua.worker/lua.max_restarts"},
		"call at list":      {"    smtpd.end_of_message_rules:", "    lua.calls:\n      - lua.stage: inbound.rcpt\n        lua.binding_ref: gate_rcpt\n    smtpd.end_of_message_rules:", CodeConflict, in + "lua.calls/0/lua.stage"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}

	// A body_chunk binding whose input cannot hold the
	// smallest piece at six octets per octet is refused.
	chunk := strings.Replace(fx, `lua.timeout: "10ms"`, "lua.timeout: \"10ms\"\n          lua.max_input_bytes: 4096", 1)
	chunk = strings.Replace(chunk, "lua.stage: inbound.rcpt", "lua.stage: inbound.body_chunk", 1)

	if _, diags := compileString(chunk); !hasDiag(diags, CodeConflict, bp+"lua.budget/lua.max_input_bytes") {
		t.Errorf("body_chunk input: %v", diags)
	}

	if _, diags := compileString(strings.Replace(chunk, "lua.max_input_bytes: 4096", "lua.max_input_bytes: 8192", 1)); hasDiag(diags, CodeConflict, bp+"lua.budget/lua.max_input_bytes") {
		t.Errorf("body_chunk input 8192: %v", diags)
	}

	// M3.4 WP-9b: envelope operations at inbound.end_of_message.
	env := strings.Replace(fx, "lua.operations: [add_header]", "lua.operations: [add_header, set_sender, add_recipient]", 1)
	if _, diags := compileString(env); diags.HasErrors() {
		t.Errorf("envelope operations at end_of_message refused: %v", diags)
	}

	// A removed recipient keeps a recorded end (M13.2).
	removal := strings.Replace(fx, "lua.operations: [add_header]", "lua.operations: [add_header, remove_recipient]", 1)
	if _, diags := compileString(removal); diags.HasErrors() {
		t.Errorf("remove_recipient: %v", diags)
	}
}

// TestEnvelopeOrder: a policy service, Nauthilus or
// Milter entry after an entry that may change the envelope would decide
// on the envelope as received; Lua and MTA hook entries may follow.
func TestEnvelopeOrder(t *testing.T) {
	in := Instance{LuaBindings: map[string]LuaBinding{
		"head": {Operations: []string{"add_header"}}, "env": {Operations: []string{"add_header", "add_recipient"}},
		"watch": {Mode: "observe", Operations: []string{"add_recipient"}},
	}, MilterFilters: map[string]MilterFilter{
		"sign": {Permissions: MilterPermissions{AddHeaders: true}}, "rcpts": {Permissions: MilterPermissions{ChangeRecipients: true}},
	}, HookRegistrations: map[string]HookRegistration{
		"scan": {Subscriptions: []HookSub{{Grants: []HookGrant{{Path: "/message/headers"}}}}},
		"env":  {Subscriptions: []HookSub{{Grants: []HookGrant{{Path: "/envelope/to/*"}}}}},
	}}

	for name, tc := range map[string]struct {
		rules []StageRule
		bad   string
	}{
		"policy first":   {[]StageRule{{PolicyServiceRef: "p"}, {LuaRef: "env"}}, ""},
		"header lua":     {[]StageRule{{LuaRef: "head"}, {NauthilusRef: "n"}}, ""},
		"lua then hook":  {[]StageRule{{LuaRef: "env"}, {HookRef: "scan"}, {LuaRef: "head"}}, ""},
		"lua then pol":   {[]StageRule{{LuaRef: "env"}, {LuaRef: "head"}, {PolicyServiceRef: "p"}}, "smtpd.end_of_message_rules/2/smtpd.policy_service_ref"},
		"milter changer": {[]StageRule{{MilterRef: "rcpts"}, {MilterRef: "sign"}}, "smtpd.end_of_message_rules/1/smtpd.milter_ref"},
		"hook changer":   {[]StageRule{{HookRef: "env"}, {NauthilusRef: "n"}}, "smtpd.end_of_message_rules/1/smtpd.nauthilus_ref"},
		"content milter": {[]StageRule{{MilterRef: "sign"}, {MilterRef: "rcpts"}}, ""},
		// Observed changers and disjoint listeners.
		"observed lua":    {[]StageRule{{LuaRef: "watch"}, {PolicyServiceRef: "p"}}, ""},
		"observed milter": {[]StageRule{{Mode: "observe", MilterRef: "rcpts"}, {NauthilusRef: "n"}}, ""},
		"observed hook":   {[]StageRule{{Mode: "observe", HookRef: "env"}, {MilterRef: "sign"}}, ""},
		"observed later":  {[]StageRule{{LuaRef: "env"}, {Mode: "observe", PolicyServiceRef: "p"}}, ""},
		"disjoint":        {[]StageRule{{LuaRef: "env", When: StageCondition{Listeners: []string{"sub"}}}, {PolicyServiceRef: "p", When: StageCondition{Listeners: []string{"mx"}}}}, ""},
		"overlap":         {[]StageRule{{LuaRef: "env", When: StageCondition{Listeners: []string{"sub", "mx"}}}, {LuaRef: "head"}, {PolicyServiceRef: "p", When: StageCondition{Listeners: []string{"mx"}}}}, "smtpd.end_of_message_rules/2/smtpd.policy_service_ref"},
		"unscoped later":  {[]StageRule{{LuaRef: "watch"}, {LuaRef: "env", When: StageCondition{Listeners: []string{"sub"}}}, {NauthilusRef: "n"}}, "smtpd.end_of_message_rules/2/smtpd.nauthilus_ref"},
	} {
		in.EndOfMessageRules = tc.rules

		var got []Path

		validateEnvelopeOrder(in, Path{}, func(_ Code, p Path, _ string, _ ...Source) { got = append(got, p) })

		if (len(got) > 0) != (tc.bad != "") || (tc.bad != "" && got[0].String() != tc.bad) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// TestLuaListBindings checks Lua entries in the MAIL FROM, relay and
// end-of-headers lists (M3.3 WP-6b).
func TestLuaListBindings(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/"
	gate := func(name, stage, read, keys string) string {
		return "      " + name + ":\n        lua.api_version: 1\n        lua.language: lua51\n        lua.file: \"list.lua\"\n        lua.stage: " + stage +
			"\n        lua.mode: enforce\n        lua.on_error: defer\n        lua.read: [" + read + "]\n        lua.actions: [reject, defer]\n        lua.reply_keys: [" + keys +
			"]\n        lua.reason_keys: [blocked]\n"
	}
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", "    lua.root: \"/etc/switchpost/lua\"\n    lua.bindings:\n"+
		gate("mail", "inbound.mail_from", "sender, mail_options, ingress", "mail.sender_denied, mail.sender_deferred")+
		gate("relay", "inbound.relay", "recipient, destination", "rcpt.relay_denied, rcpt.relay_deferred")+
		gate("headers", "inbound.end_of_headers", "headers, header_count, header_bytes", "header.denied, header.deferred")+
		`    smtpd.mail_from_rules:
      - smtpd.lua_ref: mail
    smtpd.relay_rules:
      - smtpd.lua_ref: relay
      - smtpd.action: permit
        smtpd.when:
          smtpd.destination_in: [final]
    smtpd.end_of_headers_rules:
      - smtpd.lua_ref: headers
    smtpd.inbound_domains:
`, 1)

	if g, diags := compileString(fx); g == nil || diags.HasErrors() {
		t.Fatalf("lua lists refused: %v", diags)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"relay both":        {"      - smtpd.lua_ref: relay\n", "      - smtpd.lua_ref: relay\n        smtpd.action: reject\n", CodeConflict, in + "smtpd.relay_rules/0/smtpd.action"},
		"relay neither":     {"      - smtpd.lua_ref: relay\n", "      - smtpd.mode: enforce\n", CodeConflict, in + "smtpd.relay_rules/0/smtpd.action"},
		"relay permit open": {"lua.actions: [reject, defer]\n        lua.reply_keys: [rcpt.relay_denied", "lua.actions: [permit, reject, defer]\n        lua.reply_keys: [rcpt.relay_denied", CodeConflict, in + "smtpd.relay_rules/0/smtpd.when"},
		"mail with action":  {"      - smtpd.lua_ref: mail\n", "      - smtpd.lua_ref: mail\n        smtpd.action: permit\n", CodeConflict, in + "smtpd.mail_from_rules/0/smtpd.lua_ref"},
		"mail wrong stage":  {"      - smtpd.lua_ref: mail\n", "      - smtpd.lua_ref: relay\n", CodeConflict, in + "smtpd.mail_from_rules/0/smtpd.lua_ref"},
		"header fields":     {"      - smtpd.lua_ref: headers\n", "      - smtpd.lua_ref: headers\n        smtpd.fields: [from]\n", CodeConflict, in + "smtpd.end_of_headers_rules/0/smtpd.fields"},
		"wrong reply key":   {"[mail.sender_denied, mail.sender_deferred]", "[rcpt.denied, mail.sender_deferred]", CodeInvalidValue, in + "lua.bindings/mail/lua.reply_keys/0"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestRouteSelectionLua (M4.4 WP-3b): an smtp.lua_ref entry names an
// outbound.route binding whose select names granted routes; the routes
// are checked like other choices, also for loops.
func TestRouteSelectionLua(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    lua.root: "/etc/switchpost/lua"
    lua.bindings:
      pick:
        lua.api_version: 1
        lua.language: lua51
        lua.file: "route.lua"
        lua.stage: outbound.route
        lua.mode: enforce
        lua.on_error: defer
        lua.read: [recipient_domain, binding]
        lua.actions: [select]
        lua.route_allowlist_ref: [mailbox]
        lua.reason_keys: [ok]
    smtp.route_selection:
      - smtp.lua_ref: pick
    smtpd.inbound_domains:
`, 1)
	fx = strings.Replace(fx, "routing.routes:\n", "routing.routes:\n  self:\n    routing.transport: smtp\n    smtp.next_hop: \"127.0.0.1:4650\"\n", 1)

	if g, diags := compileString(fx); g == nil || diags.HasErrors() || g.model.Instances["mx.Kunde.example"].RouteSelection[0].LuaRef != "pick" {
		t.Fatalf("refused: %v", diags)
	}

	bp := in + "lua.bindings/pick/"

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"other stage":  {"lua.stage: outbound.route", "lua.stage: outbound.connect", CodeConflict, in + "smtp.route_selection/0/smtp.lua_ref"},
		"no allowlist": {"        lua.route_allowlist_ref: [mailbox]\n", "", CodeRequired, bp + "lua.route_allowlist_ref"},
		"unknown":      {"lua.route_allowlist_ref: [mailbox]", "lua.route_allowlist_ref: [nowhere]", CodeUnknownReference, bp + "lua.route_allowlist_ref/0"},
		"loop":         {"lua.route_allowlist_ref: [mailbox]", "lua.route_allowlist_ref: [self]", CodeConflict, bp + "lua.route_allowlist_ref/0"},
		"two sites":    {"      - smtp.lua_ref: pick\n", "      - smtp.lua_ref: pick\n      - smtp.lua_ref: pick\n", CodeConflict, in + "smtp.route_selection/1/smtp.lua_ref"},
		"lua.calls":    {"    smtp.route_selection:\n      - smtp.lua_ref: pick\n", "    lua.calls:\n      - lua.stage: outbound.route\n        lua.binding_ref: pick\n", CodeConflict, in + "lua.calls/0/lua.stage"},
		"two shapes":   {"      - smtp.lua_ref: pick\n", "      - smtp.lua_ref: pick\n        smtp.route_ref: mailbox\n", CodeConflict, in + "smtp.route_selection/0"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestCleanupBeforeQueueRules: the before_queue list takes a Lua binding
// at cleanup.before_queue or a static action, a committed notice goes
// through lua.calls, and the hook adapter is not implemented (M3.3 WP-6c).
func TestCleanupBeforeQueueRules(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    lua.root: "/etc/switchpost/lua"
    lua.bindings:
      final:
        lua.api_version: 1
        lua.language: lua51
        lua.file: "cleanup.lua"
        lua.stage: cleanup.before_queue
        lua.mode: enforce
        lua.on_error: defer
        lua.read: [sender, recipients, headers, origin, message_kind, ingress, message_bytes]
        lua.actions: [reject, defer, edit]
        lua.reply_keys: [message.denied, message.deferred]
        lua.reason_keys: [ok]
        lua.operations: [add_header]
        lua.header_names: ["X-Local-Review"]
      committed:
        lua.api_version: 1
        lua.language: lua51
        lua.file: "cleanup.lua"
        lua.stage: cleanup.committed
        lua.mode: observe
        lua.on_error: continue
        lua.read: [origin, message_kind, recipient_count, commit_time]
        lua.reason_keys: [ok]
    lua.calls:
      - lua.stage: cleanup.committed
        lua.binding_ref: committed
    lookup.maps:
      reviewed:
        lookup.entries:
          "review@example.test": ["1"]
      mime:
        lookup.type: regexp
        lookup.patterns:
          - lookup.pattern: "(?i)^Content-Type:\\s*(multipart/signed)"
            lookup.values: ["INFO signed: $1"]
          - lookup.pattern: "(?i)name=\"?[^\"]*\\.exe"
            lookup.values: ["REJECT executable"]
    cleanup.before_queue_default: permit
    cleanup.before_queue_rules:
      - cleanup.when:
          cleanup.message_kind_in: [dsn]
          cleanup.origin_in: [external]
        cleanup.action: defer
      - cleanup.lua_ref: final
      - cleanup.mime_header_map_ref: mime
      - cleanup.header_map_ref: mime
      - cleanup.body_map_ref: mime
    smtpd.inbound_domains:
`, 1)

	g, diags := compileString(fx)
	if g == nil || diags.HasErrors() {
		t.Fatalf("cleanup rules refused: %v", diags)
	}

	// Cleanup's projected view carries the static maps its bindings may
	// read (PR 4 review).
	if m := g.View("cleanup").Instances["mx.Kunde.example"].Maps; len(m) == 0 {
		t.Fatal("cleanup view without lookup.maps")
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"hook adapter":      {"      - cleanup.lua_ref: final\n", "      - cleanup.hook_ref: final_review\n", CodeValueNotImplemented, in + "cleanup.before_queue_rules/1/cleanup.hook_ref"},
		"both":              {"      - cleanup.lua_ref: final\n", "      - cleanup.lua_ref: final\n        cleanup.action: permit\n", CodeConflict, in + "cleanup.before_queue_rules/1"},
		"wrong stage":       {"      - cleanup.lua_ref: final\n", "      - cleanup.lua_ref: committed\n", CodeConflict, in + "cleanup.before_queue_rules/1/cleanup.lua_ref"},
		"unknown binding":   {"      - cleanup.lua_ref: final\n", "      - cleanup.lua_ref: nothing\n", CodeUnknownReference, in + "cleanup.before_queue_rules/1/cleanup.lua_ref"},
		"observed static":   {"        cleanup.action: defer\n", "        cleanup.action: defer\n        cleanup.mode: observe\n", CodeConflict, in + "cleanup.before_queue_rules/0/cleanup.mode"},
		"observed enforce":  {"      - cleanup.lua_ref: final\n", "      - cleanup.lua_ref: final\n        cleanup.mode: observe\n", CodeConflict, in + "cleanup.before_queue_rules/1/cleanup.mode"},
		"call at list":      {"      - lua.stage: cleanup.committed\n        lua.binding_ref: committed\n", "      - lua.stage: cleanup.before_queue\n        lua.binding_ref: final\n", CodeConflict, in + "lua.calls/0/lua.stage"},
		"bad kind":          {"[dsn]", "[report]", CodeInvalidValue, in + "cleanup.before_queue_rules/0/cleanup.when/cleanup.message_kind_in/0"},
		"sender field":      {`lua.header_names: ["X-Local-Review"]`, `lua.header_names: ["X-Local-Review", "From"]`, CodeConflict, in + "lua.bindings/final/lua.header_names/1"},
		"header static map": {"      - cleanup.header_map_ref: mime\n", "      - cleanup.header_map_ref: reviewed\n", CodeConflict, in + "cleanup.before_queue_rules/3/cleanup.header_map_ref"},
		"body unknown map":  {"      - cleanup.body_map_ref: mime\n", "      - cleanup.body_map_ref: nothing\n", CodeUnknownReference, in + "cleanup.before_queue_rules/4/cleanup.body_map_ref"},
		"header and body":   {"      - cleanup.body_map_ref: mime\n", "      - cleanup.body_map_ref: mime\n        cleanup.header_map_ref: mime\n", CodeConflict, in + "cleanup.before_queue_rules/4"},
		"mime and action":   {"      - cleanup.mime_header_map_ref: mime\n", "      - cleanup.mime_header_map_ref: mime\n        cleanup.action: permit\n", CodeConflict, in + "cleanup.before_queue_rules/2"},
		"mime unknown map":  {"      - cleanup.mime_header_map_ref: mime\n", "      - cleanup.mime_header_map_ref: nothing\n", CodeUnknownReference, in + "cleanup.before_queue_rules/2/cleanup.mime_header_map_ref"},
		"mime static map":   {"      - cleanup.mime_header_map_ref: mime\n", "      - cleanup.mime_header_map_ref: reviewed\n", CodeConflict, in + "cleanup.before_queue_rules/2/cleanup.mime_header_map_ref"},
		"mime bad action":   {`["REJECT executable"]`, `["IGNORE"]`, CodeInvalidValue, in + "lookup.maps/mime/lookup.patterns/1/lookup.values/0"},
		"mime two values":   {`["REJECT executable"]`, `["REJECT", "INFO"]`, CodeInvalidValue, in + "lookup.maps/mime/lookup.patterns/1/lookup.values"},
		"mime substituted":  {`["REJECT executable"]`, `["$1 x"]`, CodeInvalidValue, in + "lookup.maps/mime/lookup.patterns/1/lookup.values/0"},
		"staging too small": {"      smtpd.max_message_bytes: 1048576\n", "      smtpd.max_message_bytes: 21474836480\n", CodeConflict, in + "cleanup.staging/cleanup.max_bytes"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestOutboundHooks checks smtp.outbound_hooks and subscriptions for the
// outbound stages (draft-degennaro-mta-hooks-03 §§2.3, 6.5; M3.3 WP-7).
func TestOutboundHooks(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/"
	sp := in + "hooks.registrations/audit/hooks.subscriptions/0/"
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    hooks.registrations:
      audit:
        hooks.registration_url: "https://hooks.example.test/registrations"
        hooks.tls_profile_ref: auth-client
        hooks.bearer: "${file:`+dir+`/pass}"
        hooks.subscriptions:
          - hooks.stages: [route, delivery]
            hooks.filter:
              hooks.envelope_to: "*@example.test"
            hooks.properties: [/queue, /envelope]
            hooks.grants:
              - hooks.path: /envelope/to/*/status
                hooks.values: [deferred, failed, discarded]
              - hooks.path: /envelope/to/*/response
              - hooks.path: /envelope/to/*/nextAttemptAt
          - hooks.stages: [transmit]
            hooks.on_failure: continue
            hooks.grants:
              - hooks.path: /envelope/to/*/status
                hooks.values: [deferred]
    smtp.outbound_hooks: [audit]
    smtpd.inbound_domains:
`, 1)

	g, diags := compileString(fx)
	if g == nil || diags.HasErrors() {
		t.Fatalf("outbound hooks refused: %v", diags)
	}

	if got := g.model.Instances["mx.Kunde.example"].OutboundHooks; len(got) != 1 || got[0] != "audit" {
		t.Fatalf("smtp.outbound_hooks: %v", got)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"not listed":         {"    smtp.outbound_hooks: [audit]\n", "", CodeConflict, in + "hooks.registrations/audit/hooks.subscriptions"},
		"unknown":            {"[audit]\n", "[audit, nothing]\n", CodeUnknownReference, in + "smtp.outbound_hooks/1"},
		"twice":              {"[audit]\n", "[audit, audit]\n", CodeConflict, in + "smtp.outbound_hooks/1"},
		"mixed":              {"[route, delivery]", "[route, data]", CodeConflict, sp + "hooks.stages"},
		"session filter":     {"              hooks.envelope_to: \"*@example.test\"\n", "              hooks.authenticated: required\n", CodeConflict, sp + "hooks.filter"},
		"session property":   {"[/queue, /envelope]", "[/queue, /session]", CodeValueNotImplemented, sp + "hooks.properties/1"},
		"route field grant":  {"              - hooks.path: /envelope/to/*/response\n", "              - hooks.path: /envelope/to/*/route/nextHop\n", CodeRequired, sp + "hooks.grants/1/hooks.values"},
		"route object":       {"              - hooks.path: /envelope/to/*/response\n", "              - hooks.path: /envelope/to/*/route\n", CodeValueNotImplemented, sp + "hooks.grants/1/hooks.path"},
		"broad grant":        {"              - hooks.path: /envelope/to/*/response\n", "              - hooks.path: /envelope/to\n", CodeValueNotImplemented, sp + "hooks.grants/1/hooks.path"},
		"schedule transmit":  {"[route, delivery]", "[route, transmit]", CodeConflict, sp + "hooks.grants/2/hooks.path"},
		"status value":       {"[deferred, failed, discarded]", "[deferred, delivered]", CodeInvalidValue, sp + "hooks.grants/0/hooks.values/1"},
		"mixed registration": {"          - hooks.stages: [transmit]\n", "          - hooks.stages: [connect]\n", CodeConflict, in + "hooks.registrations/audit/hooks.subscriptions/1/hooks.stages"},
		"status default":     {"                hooks.values: [deferred]\n", "", CodeRequired, in + "hooks.registrations/audit/hooks.subscriptions/1/hooks.grants/0/hooks.values"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}

	// The delay notice schedule (M3.5 WP-7) at route and delivery, not at
	// transmit.
	dsn := strings.Replace(fx, "              - hooks.path: /envelope/to/*/nextAttemptAt\n", "              - hooks.path: /envelope/to/*/nextDsnAt\n", 1)
	if _, diags := compileString(dsn); len(diags) != 0 {
		t.Errorf("nextDsnAt: %v", diags)
	}

	if _, diags := compileString(strings.Replace(dsn, "[route, delivery]", "[route, transmit]", 1)); !hasDiag(diags, CodeConflict, sp+"hooks.grants/2/hooks.path") {
		t.Errorf("nextDsnAt at transmit: %v", diags)
	}
	// The dsn stage (M3.5 WP-7b): alone in its subscription, and only
	// discarding a report recipient.
	tp := in + "hooks.registrations/audit/hooks.subscriptions/1/"
	dsnSub := strings.Replace(fx, "          - hooks.stages: [transmit]\n            hooks.on_failure: continue\n            hooks.grants:\n              - hooks.path: /envelope/to/*/status\n                hooks.values: [deferred]\n",
		"          - hooks.stages: [dsn]\n            hooks.grants:\n              - hooks.path: /envelope/to/*/status\n                hooks.values: [discarded]\n", 1)

	if dsnSub == fx {
		t.Fatal("fixture lacks the transmit subscription")
	}

	if _, diags := compileString(dsnSub); len(diags) != 0 {
		t.Errorf("dsn stage: %v", diags)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"dsn with route":   {"[dsn]", "[route, dsn]", CodeConflict, tp + "hooks.grants/0/hooks.path"},
		"dsn response":     {"[dsn]\n            hooks.grants:\n              - hooks.path: /envelope/to/*/status\n                hooks.values: [discarded]", "[dsn]\n            hooks.grants:\n              - hooks.path: /envelope/to/*/response", CodeConflict, tp + "hooks.grants/0/hooks.path"},
		"dsn unknown":      {"/envelope/to/*/status\n                hooks.values: [discarded]", "/envelope/from\n                hooks.values: [discarded]", CodeConflict, tp + "hooks.grants/0/hooks.path"},
		"dsn failed":       {"[dsn]\n            hooks.grants:\n              - hooks.path: /envelope/to/*/status\n                hooks.values: [discarded]", "[dsn]\n            hooks.grants:\n              - hooks.path: /envelope/to/*/status\n                hooks.values: [failed]", CodeInvalidValue, tp + "hooks.grants/0/hooks.values"},
		"dsn status bare":  {"                hooks.values: [discarded]\n", "", CodeInvalidValue, tp + "hooks.grants/0/hooks.values"},
		"dsn with inbound": {"[dsn]", "[data, dsn]", CodeConflict, tp + "hooks.stages"},
	} {
		if !strings.Contains(dsnSub, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(dsnSub, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestMailHook: smtpd.mail_from_rules may name a registration for the
// mail stage; an envelope sender filter is known there, a recipient
// filter is not (draft-03 §§4.1.1, 6.4; M3.3).
func TestMailHook(t *testing.T) {
	dir := t.TempDir()
	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    hooks.registrations:
      scan:
        hooks.registration_url: "https://hooks.example.test/registrations"
        hooks.tls_profile_ref: auth-client
        hooks.bearer: "${file:`+dir+`/pass}"
        hooks.subscriptions:
          - hooks.stages: [mail]
            hooks.filter:
              hooks.envelope_from: "*@example.org"
            hooks.properties: [/envelope, /session]
            hooks.grants:
              - hooks.path: /action
                hooks.values: [accept, reject, disconnect]
    smtpd.mail_from_rules:
      - smtpd.id: scanner
        smtpd.mta_hook_ref: scan
    smtpd.inbound_domains:
`, 1)

	if g, diags := compileString(fx); g == nil || diags.HasErrors() {
		t.Fatalf("mail hook refused: %v", diags)
	}

	sp := in + "hooks.registrations/scan/hooks.subscriptions/0/"

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"not called":       {"        smtpd.mta_hook_ref: scan\n", "        smtpd.action: permit\n", CodeConflict, sp + "hooks.stages/0"},
		"with action":      {"        smtpd.mta_hook_ref: scan\n", "        smtpd.mta_hook_ref: scan\n        smtpd.action: permit\n", CodeConflict, in + "smtpd.mail_from_rules/0/smtpd.mta_hook_ref"},
		"unknown":          {"        smtpd.mta_hook_ref: scan\n", "        smtpd.mta_hook_ref: nothing\n", CodeUnknownReference, in + "smtpd.mail_from_rules/0/smtpd.mta_hook_ref"},
		"no mail stage":    {"[mail]", "[rcpt]", CodeConflict, in + "smtpd.mail_from_rules/0/smtpd.mta_hook_ref"},
		"recipient filter": {"hooks.envelope_from: \"*@example.org\"", "hooks.envelope_to: \"*@example.org\"", CodeConflict, sp + "hooks.filter"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestBindInherit (M3.4 WP-6): an absent route binding inherits the
// instance's, an explicit auto lifts it, and auto is the default.
func TestBindInherit(t *testing.T) {
	for _, tc := range []struct{ route, instance, want string }{
		{"", "", "auto"},
		{"", "disabled", "disabled"},
		{"auto", "192.0.2.10", "auto"},
		{"192.0.2.20", "192.0.2.10", "192.0.2.20"},
	} {
		if got := Inherit(tc.route, tc.instance); got != tc.want {
			t.Errorf("Inherit(%q, %q) = %q, want %q", tc.route, tc.instance, got, tc.want)
		}
	}

	c := &Config{
		Routes:    map[string]Route{"out": {Transport: "smtp", NextHop: "[2001:db8::25]:25", BindIPv6: "auto"}},
		Instances: map[string]Instance{"a": {BindIPv4: "disabled", BindIPv6: "disabled"}},
	}

	validateBind(c, func(code Code, p Path, msg string, _ ...Source) {
		t.Errorf("an explicit auto lifts the inherited disabled family: %s %v %s", code, p, msg)
	})
}

// TestEgressIdentity (M3.4 WP-6b): the identity names the effective EHLO
// name and both bindings; a Unix-socket hop has none.
func TestEgressIdentity(t *testing.T) {
	in := Instance{Hostname: "mx.example.test", BindIPv4: "192.0.2.10"}

	for _, tc := range []struct {
		r    Route
		want string
	}{
		{Route{NextHop: "192.0.2.25:25"}, "route=hub ehlo=mx.example.test v4=192.0.2.10 v6=auto"},
		{Route{NextHop: "192.0.2.25:25", EHLOName: "West.Example.test", BindIPv6: "disabled"}, "route=hub ehlo=west.example.test v4=192.0.2.10 v6=disabled"},
		{Route{NextHop: "unix:/run/lmtp.sock"}, ""},
	} {
		if got := EgressIdentity("hub", tc.r, in); got != tc.want {
			t.Errorf("EgressIdentity(%+v) = %q, want %q", tc.r, got, tc.want)
		}
	}
}

// TestQuotaConflictSources: a window used twice in a
// profile names both locations.
func TestQuotaConflictSources(t *testing.T) {
	valid := readFixture(t, "valid.yaml")
	src := strings.Replace(valid, "logging.format: json", "logging.format: json\nsmtpd.rate_limits:\n  a:\n    smtpd.key: client_ip\n    smtpd.windows:\n      - smtpd.window: 1h\n        smtpd.max_messages: 5\n      - smtpd.window: 60m\n        smtpd.max_final_recipients: 9", 1)

	_, diags := compileString(src)

	for _, d := range diags {
		if d.Code == CodeConflict && d.Path.String() == "smtpd.rate_limits/a/smtpd.windows/1/smtpd.window" && len(d.Related) == 1 && d.Related[0].Line > 0 && d.Related[0].Line < d.Source.Line {
			return
		}
	}

	t.Fatalf("conflict with both locations not found: %v", diags)
}

// TestRouteSelection checks smtp.route_selection and the route name grant
// (ARCHITECTURE "Recipient and sender routing sequence"; MTA Hooks -03
// §6.6; M3.4 WP-9a).
// routeSelectionFixture is the submission configuration with a static
// transport map, a condition and a hook entry, and a route "self" that
// loops to the instance's own listener.
func routeSelectionFixture(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	fx := strings.Replace(submissionConfig(t, dir), "    smtpd.inbound_domains:\n", `    lookup.maps:
      transports:
        lookup.type: static
        lookup.entries:
          "partner.example": "relay.example.test"
    hooks.registrations:
      router:
        hooks.registration_url: "https://hooks.example.test/registrations"
        hooks.tls_profile_ref: auth-client
        hooks.bearer: "${file:`+dir+`/pass}"
        hooks.subscriptions:
          - hooks.stages: [route]
            hooks.properties: [/queue, /envelope]
            hooks.grants:
              - hooks.path: /envelope/to/*/route/name
                hooks.values: ["relay.example.test", mailbox]
    smtp.outbound_hooks: [router]
    smtp.route_selection:
      - smtp.use: transport_map
        smtp.map_ref: transports
      - smtp.when:
          smtp.envelope_sender: "billing@example.test"
          smtp.recipient_domain: "partner.example"
        smtp.route_ref: mailbox
      - smtp.mta_hook_ref: router
    smtpd.inbound_domains:
`, 1)

	// A route that loops to the instance's own submission listener.
	fx = strings.Replace(fx, "routing.routes:\n", "routing.routes:\n  self:\n    routing.transport: smtp\n    smtp.next_hop: \"127.0.0.1:4650\"\n", 1)

	return fx
}

// TestRouteSelectionFinalRecipients (M5.3): smtp.final_recipients is
// accepted on a transport map and refused on a hook entry, and an
// unflagged entry never shadows a flagged one.
func TestRouteSelectionFinalRecipients(t *testing.T) {
	fx := routeSelectionFixture(t)

	final := strings.Replace(fx, "        smtp.map_ref: transports\n", "        smtp.map_ref: transports\n        smtp.final_recipients: true\n", 1)
	if g, d := compileString(final); g == nil || d.HasErrors() || !g.model.Instances["mx.Kunde.example"].RouteSelection[0].FinalRecipients {
		t.Fatalf("smtp.final_recipients on a transport map refused: %v", d)
	}

	// The map covers the billing condition for every other recipient, but
	// recipients on a final route pass the unflagged map by and reach the
	// flagged condition: no shadowing warning.
	cond := strings.Replace(fx, "        smtp.route_ref: mailbox\n", "        smtp.route_ref: mailbox\n        smtp.final_recipients: true\n", 1)
	if _, d := compileString(cond); d.HasErrors() || hasDiag(d, CodeRouteShadowed, "") {
		t.Fatalf("a flagged condition after an unflagged map: %v", d)
	}

	both := strings.Replace(cond, "        smtp.map_ref: transports\n", "        smtp.map_ref: transports\n        smtp.final_recipients: true\n", 1)
	if _, d := compileString(both); !hasDiag(d, CodeRouteShadowed, "smtp.route_selection/1") {
		t.Fatalf("a flagged condition after a flagged map: %v", d)
	}

	hook := strings.Replace(fx, "      - smtp.mta_hook_ref: router\n", "      - smtp.mta_hook_ref: router\n        smtp.final_recipients: true\n", 1)
	if _, d := compileString(hook); !hasDiag(d, CodeConflict, "core.instances/mx.Kunde.example/smtp.route_selection/2/smtp.final_recipients") {
		t.Fatalf("smtp.final_recipients on a hook entry: %v", d)
	}
}

func TestRouteSelection(t *testing.T) {
	in := "core.instances/mx.Kunde.example/"
	fx := routeSelectionFixture(t)

	g, diags := compileString(fx)
	if g == nil || diags.HasErrors() {
		t.Fatalf("route selection refused: %v", diags)
	}

	if got := g.model.Instances["mx.Kunde.example"].RouteSelection; len(got) != 3 || got[2].HookRef != "router" {
		t.Fatalf("smtp.route_selection: %+v", got)
	}

	// The map entry partner.example selects every recipient the billing
	// condition could match: a warning, not a refusal (ARCHITECTURE "Route
	// selection diagnostics", M3.6 WP-2).
	if !hasDiag(diags, CodeRouteShadowed, "smtp.route_selection/1") || hasDiag(diags, CodeRouteShadowed, "smtp.route_selection/2") {
		t.Fatalf("shadowing warning: %v", diags)
	}

	// Without the domain entry only an exact address could shadow part of
	// the condition: no warning.
	partial := strings.Replace(fx, `"partner.example": "relay.example.test"`, `"test@partner.example": "relay.example.test"`, 1)
	if _, d := compileString(partial); hasDiag(d, CodeRouteShadowed, "") {
		t.Fatalf("partial coverage warned: %v", d)
	}

	// A parent key, a catch-all and a wider earlier condition shadow too.
	for name, key := range map[string]string{"parent": `".example": "relay.example.test"`, "catch-all": `"*": "relay.example.test"`} {
		if _, d := compileString(strings.Replace(fx, `"partner.example": "relay.example.test"`, key, 1)); !hasDiag(d, CodeRouteShadowed, "smtp.route_selection/1") {
			t.Fatalf("%s key: %v", name, d)
		}
	}

	rs := in + "smtp.route_selection/"
	gp := in + "hooks.registrations/router/hooks.subscriptions/0/hooks.grants/0/"

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"two shapes":      {"        smtp.map_ref: transports\n", "        smtp.map_ref: transports\n        smtp.mta_hook_ref: router\n", CodeConflict, rs + "0"},
		"unknown map":     {"smtp.map_ref: transports", "smtp.map_ref: nothing", CodeUnknownReference, rs + "0/smtp.map_ref"},
		"map hit":         {"\"partner.example\": \"relay.example.test\"", "\"partner.example\": nowhere", CodeUnknownReference, in + "lookup.maps/transports/lookup.entries/partner.example"},
		"map key dot":     {"          \"partner.example\": \"relay.example.test\"\n", "          \"partner.example\": \"relay.example.test\"\n          \"partner.example.\": mailbox\n", CodeConflict, in + "lookup.maps/transports/lookup.entries/partner.example."},
		"parent key dot":  {"          \"partner.example\": \"relay.example.test\"\n", "          \"partner.example\": \"relay.example.test\"\n          \".Example.\": mailbox\n          \".example\": mailbox\n", CodeConflict, in + "lookup.maps/transports/lookup.entries/.example"},
		"map key case":    {"          \"partner.example\": \"relay.example.test\"\n", "          \"partner.example\": \"relay.example.test\"\n          \"Partner.Example\": mailbox\n", CodeConflict, in + "lookup.maps/transports/lookup.entries/partner.example"},
		"unknown route":   {"smtp.route_ref: mailbox", "smtp.route_ref: nowhere", CodeUnknownReference, rs + "1/smtp.route_ref"},
		"sender form":     {"\"billing@example.test\"", "\"billing\"", CodeInvalidValue, rs + "1/smtp.when/smtp.envelope_sender"},
		"no route":        {"        smtp.route_ref: mailbox\n", "", CodeRequired, rs + "1/smtp.route_ref"},
		"unknown lua":     {"      - smtp.mta_hook_ref: router\n", "      - smtp.mta_hook_ref: router\n      - smtp.lua_ref: pick\n", CodeUnknownReference, rs + "3/smtp.lua_ref"},
		"unknown hook":    {"smtp.mta_hook_ref: router", "smtp.mta_hook_ref: nothing", CodeUnknownReference, rs + "2/smtp.mta_hook_ref"},
		"hook unplaced":   {"      - smtp.mta_hook_ref: router\n", "", CodeConflict, in + "hooks.registrations/router"},
		"grant value":     {"[\"relay.example.test\", mailbox]", "[\"relay.example.test\", nowhere]", CodeUnknownReference, gp + "hooks.values/1"},
		"grant no values": {"                hooks.values: [\"relay.example.test\", mailbox]\n", "", CodeRequired, gp + "hooks.values"},
		"grant stage":     {"          - hooks.stages: [route]\n", "          - hooks.stages: [route, delivery]\n", CodeConflict, gp + "hooks.path"},
		// A route selection may choose loops back.
		"loop by map":       {"\"partner.example\": \"relay.example.test\"", "\"partner.example\": self", CodeConflict, in + "lookup.maps/transports/lookup.entries/partner.example"},
		"loop by condition": {"smtp.route_ref: mailbox", "smtp.route_ref: self", CodeConflict, rs + "1/smtp.route_ref"},
		"loop by grant":     {"[\"relay.example.test\", mailbox]", "[\"relay.example.test\", self]", CodeConflict, gp + "hooks.values/1"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}

	// Hook entries in the order smtp.outbound_hooks
	// calls them.
	reg := fx[strings.Index(fx, "      router:\n"):strings.Index(fx, "    smtp.outbound_hooks:")]
	two := strings.Replace(fx, reg, reg+strings.Replace(reg, "router:", "first:", 1), 1)
	two = strings.Replace(two, "    smtp.outbound_hooks: [router]\n", "    smtp.outbound_hooks: [first, router]\n", 1)
	two = strings.Replace(two, "      - smtp.mta_hook_ref: router\n", "      - smtp.mta_hook_ref: router\n      - smtp.mta_hook_ref: first\n", 1)

	if _, diags := compileString(two); !hasDiag(diags, CodeConflict, rs+"3/smtp.mta_hook_ref") {
		t.Errorf("hook order: %v", diags)
	}

	if _, diags := compileString(strings.Replace(two, "[first, router]", "[router, first]", 1)); diags.HasErrors() {
		t.Errorf("hook order kept: %v", diags)
	}

	lookupRouteVariants(t, fx)
}

// lookupRouteVariants: a transport map behind a lookup connection names
// the routes it may choose, and a map searched by the sender takes
// sender keys (M5).
func lookupRouteVariants(t *testing.T, fx string) {
	t.Helper()

	in := "core.instances/mx.Kunde.example/"
	rs := in + "smtp.route_selection/"
	dyn := strings.Replace(fx, "    lookup.maps:\n", `    lookup.connections:
      pfx:
        lookup.type: socketmap
        lookup.endpoint: "unix:/run/pfxhttp/socketmap.sock"
    lookup.maps:
      remote:
        lookup.connection_ref: pfx
        lookup.name: transport
      senders:
        lookup.entries:
          "<>": mailbox
          "@example.test": "relay.example.test"
          "billing@example.test": mailbox
          "\"sales team\"@example.test": mailbox
`, 1)
	dyn = strings.Replace(dyn, "    smtp.route_selection:\n", `    smtp.route_selection:
      - smtp.use: transport_map
        smtp.map_ref: senders
        smtp.lookup_key: sender
      - smtp.use: transport_map
        smtp.map_ref: remote
        smtp.lookup_key: sender
        smtp.route_allowlist_ref: ["relay.example.test"]
`, 1)

	g, diags := compileString(dyn)
	if g == nil || diags.HasErrors() {
		t.Fatalf("lookup route selection refused: %v", diags)
	}

	if got := g.model.Instances["mx.Kunde.example"].RouteSelection; len(got) != 5 || got[1].LookupKey != "sender" || len(got[1].Routes) != 1 {
		t.Fatalf("smtp.route_selection: %+v", got)
	}

	// A regexp transport map names known routes without substitutions,
	// and the loop check sees them.
	re := strings.Replace(dyn, "      senders:\n        lookup.entries:\n", "      relay:\n        lookup.type: regexp\n        lookup.patterns:\n          - lookup.pattern: \"^dsn-relay(\\\\+[^@]*)?@\"\n            lookup.values: [mailbox]\n      senders:\n        lookup.entries:\n", 1)
	re = strings.Replace(re, "    smtp.route_selection:\n", "    smtp.route_selection:\n      - smtp.use: transport_map\n        smtp.map_ref: relay\n", 1)

	if g, diags := compileString(re); g == nil || diags.HasErrors() {
		t.Fatalf("regexp transport map refused: %v", diags)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"regexp substitution": {"lookup.values: [mailbox]", "lookup.values: [\"$1\"]", CodeInvalidValue, in + "lookup.maps/relay/lookup.patterns/0/lookup.values/0"},
		"regexp two values":   {"lookup.values: [mailbox]", "lookup.values: [mailbox, mailbox]", CodeInvalidValue, in + "lookup.maps/relay/lookup.patterns/0/lookup.values"},
		"regexp unknown":      {"lookup.values: [mailbox]", "lookup.values: [nowhere]", CodeUnknownReference, in + "lookup.maps/relay/lookup.patterns/0/lookup.values/0"},
		"regexp loop":         {"lookup.values: [mailbox]", "lookup.values: [self]", CodeConflict, in + "lookup.maps/relay/lookup.patterns/0/lookup.values/0"},
		"regexp allowlist":    {"        smtp.map_ref: relay\n", "        smtp.map_ref: relay\n        smtp.route_allowlist_ref: [mailbox]\n", CodeConflict, rs + "0/smtp.route_allowlist_ref"},
	} {
		if _, diags := compileString(strings.Replace(re, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"no allowlist":      {"        smtp.route_allowlist_ref: [\"relay.example.test\"]\n", "", CodeRequired, rs + "1/smtp.route_allowlist_ref"},
		"unknown allowed":   {"[\"relay.example.test\"]", "[nowhere]", CodeUnknownReference, rs + "1/smtp.route_allowlist_ref/0"},
		"loop by allowlist": {"[\"relay.example.test\"]", "[self]", CodeConflict, rs + "1/smtp.route_allowlist_ref/0"},
		"static allowlist":  {"        smtp.lookup_key: sender\n      - smtp.use", "        smtp.lookup_key: sender\n        smtp.route_allowlist_ref: [mailbox]\n      - smtp.use", CodeConflict, rs + "0/smtp.route_allowlist_ref"},
		"sender key":        {`"<>": mailbox`, `"example.test": mailbox`, CodeInvalidValue, in + "lookup.maps/senders/lookup.entries/example.test"},
		"sender domain":     {`"<>": mailbox`, `"@bad domain": mailbox`, CodeInvalidValue, in + `lookup.maps/senders/lookup.entries/"@bad domain"`},
		"sender collision":  {`"<>": mailbox`, `"@Example.test.": mailbox`, CodeConflict, in + "lookup.maps/senders/lookup.entries/@example.test"},
		"quoted collision":  {`"<>": mailbox`, `"\"sales\\ team\"@example.test": mailbox`, CodeConflict, in + `lookup.maps/senders/lookup.entries/"\"sales\\ team\"@example.test"`},
		"doubled dot":       {`"<>": mailbox`, `"billing@bücher.test..": mailbox`, CodeInvalidValue, in + "lookup.maps/senders/lookup.entries/billing@bücher.test.."},
		"ideographic dot":   {`"<>": mailbox`, `"@bücher.test。.": mailbox`, CodeInvalidValue, in + "lookup.maps/senders/lookup.entries/@bücher.test。."},
		"ideographic root":  {`"<>": mailbox`, "\"@bücher.test。\": mailbox\n          \"@xn--bcher-kva.test\": mailbox", CodeConflict, in + "lookup.maps/senders/lookup.entries/@xn--bcher-kva.test"},
		"dotted collision":  {`"<>": mailbox`, `"billing@example.test.": mailbox`, CodeConflict, in + "lookup.maps/senders/lookup.entries/billing@example.test."},
		"access service":    {"        lookup.name: transport\n", "        lookup.name: transport\n        lookup.service: access\n", CodeConflict, in + "lookup.maps/remote/lookup.service"},
		"key without map":   {"        smtp.map_ref: senders\n", "", CodeRequired, rs + "0/smtp.map_ref"},
	} {
		if !strings.Contains(dyn, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(dyn, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestProxyProtocol: a PROXY listener needs trusted peers, peers need a
// version, and the defaults apply.
func TestProxyProtocol(t *testing.T) {
	src := submissionConfig(t, t.TempDir())
	in := "core.instances/mx.Kunde.example/smtpd.listeners/starttls/smtpd.proxy_protocol/"
	anchor := "        smtpd.tls_mode: starttls\n"

	if !strings.Contains(src, anchor) {
		t.Fatal("fixture lacks the starttls listener")
	}

	with := func(block string) string { return strings.Replace(src, anchor, anchor+block, 1) }

	g, diags := compileString(with("        smtpd.proxy_protocol:\n          smtpd.version: v2\n          smtpd.trusted_peers: [\"10.20.0.5/32\"]\n"))
	if g == nil {
		t.Fatalf("refused: %v", diags)
	}

	if p := g.model.Instances["mx.Kunde.example"].Listeners["starttls"].ProxyProtocol; p.Version != "v2" || p.HeaderTimeout.Std() != 3*time.Second {
		t.Fatalf("proxy protocol: %+v", p)
	}

	if g, _ := compileString(src); g == nil || g.model.Instances["mx.Kunde.example"].Listeners["starttls"].ProxyProtocol.Version != "none" {
		t.Fatal("direct listener is not the default")
	}

	// Peer and client conditions combine at every stage.
	rules := strings.Replace(src, "      smtpd.auth_profile_ref: mail-auth", "      smtpd.auth_profile_ref: mail-auth\n    smtpd.connect_rules:\n      - smtpd.when:\n          smtpd.peer_ip_in: [\"10.20.0.5/32\"]\n          smtpd.client_ip_in: [\"198.51.100.0/24\"]\n        smtpd.action: reject\n    smtpd.before_data_rules:\n      - smtpd.when:\n          smtpd.peer_ip_in: [\"10.20.0.5/32\"]\n        smtpd.action: defer", 1)
	if g, diags := compileString(rules); g == nil {
		t.Fatalf("peer and client conditions refused: %v", diags)
	}

	for name, tc := range map[string]struct {
		block string
		code  Code
		path  string
	}{
		"no peers":     {"        smtpd.proxy_protocol:\n          smtpd.version: v1\n", CodeRequired, in + "smtpd.trusted_peers"},
		"no version":   {"        smtpd.proxy_protocol:\n          smtpd.trusted_peers: [\"10.20.0.5/32\"]\n", CodeConflict, in + "smtpd.version"},
		"bad version":  {"        smtpd.proxy_protocol:\n          smtpd.version: v3\n          smtpd.trusted_peers: [\"10.20.0.5/32\"]\n", CodeInvalidValue, in + "smtpd.version"},
		"host bits":    {"        smtpd.proxy_protocol:\n          smtpd.version: v2\n          smtpd.trusted_peers: [\"10.20.0.5/16\"]\n", CodeInvalidValue, in + "smtpd.trusted_peers/0"},
		"long timeout": {"        smtpd.proxy_protocol:\n          smtpd.version: v2\n          smtpd.trusted_peers: [\"10.20.0.5/32\"]\n          smtpd.header_timeout: 1m\n", CodeOutOfRange, in + "smtpd.header_timeout"},
	} {
		_, diags := compileString(with(tc.block))
		if !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// TestXClientConfig: XCLIENT needs peers and attributes, never on LMTP
// or a PROXY listener, each attribute once, and never LOGIN.
func TestXClientConfig(t *testing.T) {
	src := submissionConfig(t, t.TempDir())
	in := "core.instances/mx.Kunde.example/smtpd.listeners/starttls/smtpd.xclient"
	anchor := "        smtpd.tls_mode: starttls\n"
	with := func(block string) string { return strings.Replace(src, anchor, anchor+block, 1) }

	ok := "        smtpd.xclient:\n          smtpd.trusted_peers: [\"10.20.0.5/32\"]\n          smtpd.attributes: [ADDR, NAME]\n"
	if g, diags := compileString(with(ok)); g == nil {
		t.Fatalf("refused: %v", diags)
	}

	for name, tc := range map[string]struct {
		block string
		code  Code
		path  string
	}{
		"no peers":       {"        smtpd.xclient:\n          smtpd.attributes: [ADDR]\n", CodeRequired, in + "/smtpd.trusted_peers"},
		"no attributes":  {"        smtpd.xclient:\n          smtpd.trusted_peers: [\"10.20.0.5/32\"]\n", CodeRequired, in + "/smtpd.attributes"},
		"LOGIN":          {"        smtpd.xclient:\n          smtpd.trusted_peers: [\"10.20.0.5/32\"]\n          smtpd.attributes: [LOGIN]\n", CodeInvalidValue, in + "/smtpd.attributes/0"},
		"twice":          {"        smtpd.xclient:\n          smtpd.trusted_peers: [\"10.20.0.5/32\"]\n          smtpd.attributes: [ADDR, ADDR]\n", CodeConflict, in + "/smtpd.attributes/1"},
		"XFORWARD peers": {"        smtpd.xforward:\n          smtpd.attributes: [ADDR]\n", CodeRequired, strings.Replace(in, "xclient", "xforward", 1) + "/smtpd.trusted_peers"},
		"XFORWARD LOGIN": {"        smtpd.xforward:\n          smtpd.trusted_peers: [\"10.20.0.5/32\"]\n          smtpd.attributes: [LOGIN]\n", CodeInvalidValue, strings.Replace(in, "xclient", "xforward", 1) + "/smtpd.attributes/0"},
		"with PROXY": {ok + "        smtpd.proxy_protocol:\n          smtpd.version: v2\n          smtpd.trusted_peers: [\"10.20.0.6/32\"]\n",
			CodeConflict, in},
	} {
		_, diags := compileString(with(tc.block))
		if !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// regexpVariants checks regexp maps (M5): ordered RE2 patterns for
// alias, canonical and access maps, refused where keys must be exact.
func regexpVariants(t *testing.T, src string) {
	t.Helper()

	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(src, "    lookup.maps:\n", `    lookup.alias_map_ref: aliases
    canonical.classes: [envelope_recipient]
    canonical.recipient_map_ref: names
    lookup.maps:
      aliases:
        lookup.type: regexp
        lookup.patterns:
          - lookup.pattern: '^(postmaster|abuse)@example\.test$'
            lookup.values: ["anna@example.test"]
          - lookup.pattern: '^box-([a-z]+)@example\.test$'
            lookup.values: ["$1@example.test"]
          - lookup.pattern: '^(?P<user>[a-z]+)\.old@example\.test$'
            lookup.values: ["${user}@example.test"]
      names:
        lookup.type: regexp
        lookup.patterns:
          - lookup.pattern: '@legacy\.example$'
            lookup.values: ["@example.test"]
`, 1)

	g, diags := compileString(fx)
	if g == nil {
		t.Fatalf("regexp maps refused: %v", diags)
	}

	if m := g.model.Instances["mx.Kunde.example"].Maps["aliases"]; !m.Regexp() || len(m.Patterns) != 3 || m.Patterns[1].Values[0] != "$1@example.test" || m.Patterns[2].Values[0] != "${user}@example.test" {
		t.Fatalf("model: %+v", m)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"invalid expression":       {`'^box-([a-z]+)@example\.test$'`, `'^box-([a-z]+@'`, CodeInvalidValue, in + "lookup.maps/aliases/lookup.patterns/1/lookup.pattern"},
		"literal target":           {`["anna@example.test"]`, `["anna"]`, CodeInvalidValue, in + "lookup.maps/aliases/lookup.patterns/0/lookup.values/0"},
		"empty value":              {`["anna@example.test"]`, `[""]`, CodeInvalidValue, in + "lookup.maps/aliases/lookup.patterns/0/lookup.values"},
		"empty value list":         {`["anna@example.test"]`, `[]`, CodeRequired, in + "lookup.maps/aliases/lookup.patterns/0/lookup.values"},
		"file reference value":     {`["anna@example.test"]`, `["${file:/etc/x}"]`, CodeFileRefNotAllowed, in + "lookup.maps/aliases/lookup.patterns/0/lookup.values/0"},
		"other substitution value": {`["anna@example.test"]`, `["${env:HOST}@example.test"]`, CodeUnsupportedSubst, in + "lookup.maps/aliases/lookup.patterns/0/lookup.values/0"},
		"no values":                {`            lookup.values: ["anna@example.test"]`, "", CodeRequired, in + "lookup.maps/aliases/lookup.patterns/0/lookup.values"},
		"canonical list":           {`["@example.test"]`, `["@example.test", "@other.test"]`, CodeInvalidValue, in + "lookup.maps/names/lookup.patterns/0/lookup.values"},
		"patterns without type":    {"      names:\n        lookup.type: regexp\n", "      names:\n", CodeConflict, in + "lookup.maps/names/lookup.patterns"},
		"entries in regexp map":    {"      names:\n        lookup.type: regexp\n", "      names:\n        lookup.type: regexp\n        lookup.entries: {\"@x.example\": [\"@example.test\"]}\n", CodeConflict, in + "lookup.maps/names/lookup.entries"},
		"regexp over a connection": {"      names:\n        lookup.type: regexp\n", "      names:\n        lookup.type: regexp\n        lookup.connection_ref: dir\n", CodeConflict, in + "lookup.maps/names/lookup.type"},
		"regexp sender logins": {"      logins:\n        lookup.entries:\n          \"Sales@Example.test\": [\"u-anna\", \"u-ben\"]\n          \"anna@example.test\": [\"u-anna\"]\n",
			"      logins:\n        lookup.type: regexp\n        lookup.patterns: [{lookup.pattern: '@example\\.test$', lookup.values: [\" u-anna\"]}]\n", CodeInvalidValue, in + "lookup.maps/logins/lookup.patterns/0/lookup.values/0"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// dnsCheckVariants checks the DNS checks of MAIL and RCPT rules (M5):
// they need smtpd.dns_profile_ref and no map, and their reasons take a
// reject_policy.
func dnsCheckVariants(t *testing.T, src string) {
	t.Helper()

	in := "core.instances/mx.Kunde.example/"
	rule := "      - smtpd.use: sender_login\n        smtpd.map_ref: logins\n"
	fx := strings.Replace(src, rule, rule+"      - smtpd.use: unknown_sender_domain\n", 1)
	fx = strings.Replace(fx, "    lookup.maps:\n", `    smtpd.dns_profile_ref: local
    smtpd.reject_policy:
      - smtpd.reply_key: mail.unknown_domain
        smtpd.disposition: permanent
      - smtpd.reply_key: connect.unknown_client
        smtpd.disposition: temporary
    smtpd.rcpt_rules:
      - smtpd.use: unknown_helo_hostname
      - smtpd.use: unknown_reverse_client_hostname
      - smtpd.use: unknown_recipient_domain
    lookup.maps:
`, 1)
	fx = strings.Replace(fx, "logging.format: json", "logging.format: json\ndns.profiles: {local: {dns.servers: [127.0.0.11], dns.transport: udp}}", 1)

	g, diags := compileString(fx)
	if g == nil {
		t.Fatalf("dns checks refused: %v", diags)
	}

	if m := g.model.Instances["mx.Kunde.example"]; m.DNSCheckProfile != "local" || m.MailFromRules[2].Use != "unknown_sender_domain" || len(m.RcptRules) != 3 {
		t.Fatalf("model: %+v", m)
	}

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"without resolver":   {"    smtpd.dns_profile_ref: local\n", "", CodeRequired, in + "smtpd.dns_profile_ref"},
		"unknown resolver":   {"smtpd.dns_profile_ref: local", "smtpd.dns_profile_ref: other", CodeUnknownReference, in + "smtpd.dns_profile_ref"},
		"with a map":         {"      - smtpd.use: unknown_sender_domain\n", "      - smtpd.use: unknown_sender_domain\n        smtpd.map_ref: logins\n", CodeConflict, in + "smtpd.mail_from_rules/2/smtpd.map_ref"},
		"with an action":     {"      - smtpd.use: unknown_helo_hostname\n", "      - smtpd.use: unknown_helo_hostname\n        smtpd.action: reject\n", CodeConflict, in + "smtpd.rcpt_rules/0/smtpd.action"},
		"helo check at mail": {"      - smtpd.use: unknown_sender_domain\n", "      - smtpd.use: unknown_helo_hostname\n", CodeInvalidValue, in + "smtpd.mail_from_rules/2/smtpd.use"},
	} {
		if !strings.Contains(fx, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		if _, diags := compileString(strings.Replace(fx, tc.old, tc.new, 1)); !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}
}

// certVariants checks smtpd.tls_client_fingerprint_in (M5) in relay and
// RCPT rules: colon pairs in any case and bare hex compile; a colon out
// of place does not.
func certVariants(t *testing.T, src string) {
	t.Helper()

	fp := strings.Repeat("ab", 32)
	pairs := strings.TrimSuffix(strings.Repeat("AB:", 32), ":")
	in := "core.instances/mx.Kunde.example/"
	fx := strings.Replace(src, "    smtpd.relay_rules:\n", "    smtpd.relay_rules:\n      - smtpd.when: {smtpd.tls_client_fingerprint_in: [\""+pairs+"\"]}\n        smtpd.action: permit\n", 1)
	fx = strings.Replace(fx, "    lookup.maps:\n", "    smtpd.rcpt_rules:\n      - smtpd.when: {smtpd.tls_client_fingerprint_in: [\""+fp+"\"]}\n        smtpd.action: permit\n    lookup.maps:\n", 1)

	g, diags := compileString(fx)
	if g == nil {
		t.Fatalf("fingerprints refused: %v", diags)
	}

	m := g.model.Instances["mx.Kunde.example"]
	if m.RelayRules[0].When.ClientCerts[0] != pairs || m.RcptRules[0].When.ClientCerts[0] != fp {
		t.Fatalf("model: %+v %+v", m.RelayRules[0].When, m.RcptRules[0].When)
	}

	bad := pairs[:2] + pairs[3:5] + ":" + pairs[5:]
	if _, diags := compileString(strings.Replace(fx, pairs, bad, 1)); !hasDiag(diags, CodeInvalidValue, in+"smtpd.relay_rules/0/smtpd.when/smtpd.tls_client_fingerprint_in/0") {
		t.Errorf("misplaced colon: %v", diags)
	}
}

// TestViewNarrowed (M14): a role gets the scanner registrations it calls and the
// TLS profiles its own settings name, no others.
func TestViewNarrowed(t *testing.T) {
	c := Config{
		TLS: map[string]TLSProfile{"scan": {}, "out": {}, "ldap": {}, "none": {}},
		Instances: map[string]Instance{"mx": {
			HookRegistrations: map[string]HookRegistration{
				"in":     {TLSProfile: "scan", Subscriptions: []HookSub{{Stages: []string{"data"}}}},
				"out":    {TLSProfile: "out", Subscriptions: []HookSub{{Stages: []string{"route"}}}},
				"unused": {TLSProfile: "none", Subscriptions: []HookSub{{Stages: []string{"route"}}}},
			},
			OutboundHooks: []string{"out"},
		}},
	}
	g := &Generation{model: c}

	for role, want := range map[string][2]string{"receive": {"in", "scan"}, "deliver": {"out", "out"}} {
		v := g.View(role)
		if got := strings.Join(sortedKeys(v.Instances["mx"].HookRegistrations), ","); got != want[0] {
			t.Errorf("%s calls %s", role, got)
		}

		if got := strings.Join(sortedKeys(v.TLS), ","); got != want[1] {
			t.Errorf("%s sees the profiles %s", role, got)
		}
	}

	if len(g.model.TLS) != 4 || len(g.model.Instances["mx"].HookRegistrations) != 3 {
		t.Error("the view changed the model")
	}
}

// TestDirectRouteGrants (M14.3): a grant for a direct route property says what
// the scanner may choose, at the route stage of a registration in the selection.
func TestDirectRouteGrants(t *testing.T) {
	fx := routeSelectionFixture(t)
	name := "              - hooks.path: /envelope/to/*/route/name\n                hooks.values: [\"relay.example.test\", mailbox]\n"
	at := "core.instances/mx.Kunde.example/hooks.registrations/router/hooks.subscriptions/0/hooks.grants/0/"

	for grant, want := range map[string]Code{
		"nextHop\n                hooks.values: [\"*.example.org\", 192.0.2.1]": "",
		"port\n                hooks.max: 1024":                                 "",
		"mxLookup":                                                              "",
		"sourceIp\n                hooks.values: [192.0.2.1]":                   "",
		"tls\n                hooks.values: [none, verified]\n                hooks.relax: true": "",
		"nextHop": CodeRequired,
		"nextHop\n                hooks.values: [\"*\"]": CodeInvalidValue,
		"sourceIp": CodeRequired,
		"sourceIp\n                hooks.values: [host]": CodeInvalidValue,
		"tls\n                hooks.values: [maybe]":     CodeInvalidValue,
		"port\n                hooks.relax: true":        CodeConflict,
	} {
		_, d := compileString(strings.Replace(fx, name, "              - hooks.path: /envelope/to/*/route/"+grant+"\n", 1))

		switch {
		case want == "" && d.HasErrors():
			t.Errorf("%.40q refused: %v", grant, d)
		case want != "" && !hasDiagBelow(d, want, at):
			t.Errorf("%.40q: %v", grant, d)
		}
	}
}

func hasDiagBelow(d Diagnostics, code Code, path string) bool {
	return slices.ContainsFunc(d, func(x Diagnostic) bool { return x.Code == code && strings.HasPrefix(x.Path.String(), path) })
}

// TestQueueLoadSettings (M15.1): the thresholds and lease terms have to make
// sense together, and a store refuses the settings of the other.
func TestQueueLoadSettings(t *testing.T) {
	in := "core.instances/mx.Kunde.example/"
	fx := submissionConfig(t, t.TempDir())

	g, diags := compileString(fx)
	if g == nil || diags.HasErrors() {
		t.Fatal(diags)
	}

	c := g.model.Instances["mx.Kunde.example"]
	if c.Overload != (QueueOverload{80, 95, 70, Duration(time.Second)}) || c.Lease != (LeaseTerms{Duration(time.Minute), Duration(20 * time.Second), Duration(30 * time.Minute)}) {
		t.Errorf("defaults %+v %+v", c.Overload, c.Lease)
	}

	for text, want := range map[string]string{
		"queue.overload: {queue.throttle_percent: 0, queue.refuse_percent: 80}": "",
		"queue.overload: {queue.throttle_percent: 0, queue.refuse_percent: 0}":  "",
		"queue.reserve_bytes: 1048576":                                          "",
		"queue.lease: {queue.duration: 5m, queue.renew_interval: 1m}":           "",
		"queue.overload: {queue.throttle_percent: 95}":                          "queue.overload/queue.throttle_percent",
		"queue.overload: {queue.release_percent: 80}":                           "queue.overload/queue.release_percent",
		"queue.lease: {queue.renew_interval: 21s}":                              "queue.lease/queue.renew_interval",
		"queue.lease: {queue.duration: 5m, queue.max_duration: 4m}":             "queue.lease/queue.duration",
		"smtp.timeouts: {smtp.attempt: 30m}":                                    "smtp.timeouts/smtp.attempt",
	} {
		_, d := compileString(strings.Replace(fx, "    smtpd.inbound_domains:\n", "    "+text+"\n    smtpd.inbound_domains:\n", 1))
		if want == "" && d.HasErrors() || want != "" && !hasDiag(d, CodeConflict, in+want) {
			t.Errorf("%s: %v", text, d)
		}
	}

	_, d := compileString(strings.Replace(fx, "      queue.type: file\n", "      queue.type: file\n      queue.chunk_bytes: 65536\n", 1))
	if !hasDiag(d, CodeConflict, in+"queue.store/queue.chunk_bytes") {
		t.Errorf("a chunk size for the file store: %v", d)
	}
}

// TestSharedQueue (M15.2): only a PostgreSQL queue can be shared.
func TestSharedQueue(t *testing.T) {
	fx := strings.Replace(submissionConfig(t, t.TempDir()), "      queue.type: file\n", "      queue.type: file\n      queue.shared: true\n", 1)
	if _, d := compileString(fx); !hasDiag(d, CodeConflict, "core.instances/mx.Kunde.example/queue.store/queue.shared") {
		t.Errorf("a shared file store: %v", d)
	}
}

// TestPostgreSQLReserve (M15.3, M15.4): accepting mail always keeps a connection
// too, and every durability level is known.
func TestPostgreSQLReserve(t *testing.T) {
	base := submissionConfig(t, t.TempDir()) + `postgresql.profiles:
  main:
    postgresql.endpoint: /run/postgresql/.s.PGSQL.5432
    postgresql.database: q
    postgresql.username: q
    postgresql.durability: remote_apply
    postgresql.reserved_dispatch_connections: `

	if _, d := compileString(base + "7\n"); d.HasErrors() {
		t.Errorf("seven of eight reserved: %v", d)
	}

	if _, d := compileString(base + "8\n"); !hasDiag(d, CodeConflict, "postgresql.profiles/main/postgresql.reserved_dispatch_connections") {
		t.Errorf("all reserved: %v", d)
	}
}

// TestRevision (M16.1): the same settings have the same revision however they are
// written, and any other setting has another one.
func TestRevision(t *testing.T) {
	fx := submissionConfig(t, t.TempDir())

	rev := func(text string) string {
		t.Helper()

		g, d := compileString(text)
		if g == nil || d.HasErrors() {
			t.Fatal(d)
		}

		return g.Revision()
	}

	one := rev(fx)
	if len(one) != 12 || rev("# a comment\n"+fx) != one {
		t.Errorf("revision %s", one)
	}

	if rev(strings.Replace(fx, "    smtpd.inbound_domains:\n", "    core.soft_bounce: true\n    smtpd.inbound_domains:\n", 1)) == one {
		t.Error("another setting, the same revision")
	}
}
