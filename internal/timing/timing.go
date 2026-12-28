// Package timing is the common measuring point of the roles
// (docs/telemetry.md "Measurement contract by area", M7.1): one operation
// with a start, an end and a result supplies a duration histogram and, in a
// sampled trace, a span. Names and labels are fixed words or configured
// names, never addresses, domains or text from a peer or a message.
//
// A process installs one Recorder at its start; without one every call is
// a no-op.
package timing

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/metrics"
)

// Kind is a measured operation.
type Kind int

// The operations with their labels, in the order Start and Observe take
// their values; the result comes last.
const (
	// SMTPCommand is an inbound command until its reply is written:
	// listener, command; result is the reply class.
	SMTPCommand Kind = iota
	// Setup is an inbound connection from its acceptance to the greeting,
	// PROXY header and implicit TLS included: listener.
	Setup
	// Transport is an outbound SMTP or LMTP command, from its flush or the
	// previous reply of a pipeline to its reply: protocol, command.
	Transport
	// DNS is one lookup with its retries: record type.
	DNS
	// Connect is one outbound TCP or Unix connection attempt: network.
	Connect
	// Handshake is one TLS handshake: direction (inbound, outbound).
	Handshake
	// Lookup is one map lookup: the configured map name.
	Lookup
	// Policy is one rule stage's external entry: stage, kind (policy_service,
	// nauthilus, milter, lua, hook).
	Policy
	// Lua is one script call in its worker: stage, mode. LuaWait is the wait
	// for a free worker: mode.
	Lua
	LuaWait
	// LuaRestart is the start of a worker in place of a lost one, its sources
	// prepared: mode.
	LuaRestart
	// Hook is one MTA hook invocation with its retries: registration,
	// stage. HookRequest is one HTTP request of it: registration.
	Hook
	HookRequest
	// API is one management request: operation.
	API
	// Store is one durable step of the queue store: operation.
	Store
	// Config is one change of the active configuration: operation.
	Config
	// MCPTool is one tool call of the MCP endpoint: tool.
	MCPTool
	// JMAPMethod is one method call of the JMAP submission server: method.
	// JMAPStore is one step at its mail store: operation. JMAPHandoff is one
	// submission to the instance.
	JMAPMethod
	JMAPStore
	JMAPHandoff

	kinds
)

type family struct {
	name, help string
	labels     []string
	buckets    []float64
	fixed      bool // the operator's boundaries for short operations do not apply
}

var (
	short = []float64{0.001, 0.01, 0.1, 1, 5, 30}
	long  = []float64{0.01, 0.1, 1, 5, 30, 300}
)

var families = [kinds]family{
	SMTPCommand: {"smtp_command_seconds", "Time from an inbound command to its written reply.", []string{"listener", "command", "class"}, short, false},
	Setup:       {"connection_setup_seconds", "Time from an accepted connection to its greeting, PROXY header and implicit TLS included.", []string{"listener", "class"}, short, false},
	Transport:   {"transport_command_seconds", "Time from an outbound command to its reply.", []string{"protocol", "command", "class"}, long, true},
	DNS:         {"dns_lookup_seconds", "Time of a DNS lookup with its retries.", []string{"type", "result"}, short, false},
	Connect:     {"tcp_connect_seconds", "Time of an outbound connection attempt.", []string{"network", "result"}, short, false},
	Handshake:   {"tls_handshake_seconds", "Time of a TLS handshake.", []string{"direction", "result"}, short, false},
	Lookup:      {"map_lookup_seconds", "Time of a map lookup.", []string{"map", "result"}, short, false},
	Policy:      {"policy_seconds", "Time of an entry of a rule stage that asks a service or script.", []string{"stage", "kind", "result"}, short, false},
	Lua:         {"lua_stage_seconds", "Time a Lua worker spent on a call.", []string{"stage", "mode", "result"}, short, false},
	LuaWait:     {"lua_worker_queue_seconds", "Time a call waited for a free Lua worker.", []string{"stage", "mode", "result"}, short, false},
	LuaRestart:  {"lua_worker_restart_seconds", "Time to start a Lua worker in place of a lost one and prepare its scripts.", []string{"mode", "result"}, short, false},
	Hook:        {"hook_invocation_seconds", "Time of an MTA hook invocation with its retries.", []string{"registration", "stage", "result"}, short, false},
	HookRequest: {"hook_request_seconds", "Time of one HTTP request to an MTA hook.", []string{"registration", "result"}, short, false},
	Store:       {"queue_store_seconds", "Time of a durable step of the queue store.", []string{"operation", "result"}, short, false},
	Config:      {"config_change_seconds", "Time to load, check and activate a configuration.", []string{"operation", "result"}, short, false},
	MCPTool:     {"mcp_tool_seconds", "Time of a tool call of the MCP endpoint.", []string{"tool", "result"}, short, false},
	JMAPMethod:  {"jmap_method_seconds", "Time of a method call of the JMAP submission server.", []string{"method", "result"}, short, false},
	JMAPStore:   {"jmap_mail_store_seconds", "Time of a request of the JMAP submission server to the mail store.", []string{"operation", "result"}, short, false},
	JMAPHandoff: {"jmap_handoff_seconds", "Time of a handoff of the JMAP submission server to the submission instance.", []string{"result"}, short, false},
	API:         {"api_request_seconds", "Time of a management API request.", []string{"operation", "class"}, short, false},
}

// Recorder is one process's sink.
type Recorder struct {
	hist   [kinds]*metrics.Histogram
	tracer *Tracer
}

// New registers the families of the operations a role measures; others are
// not recorded as metrics. A nil registry registers none. tracer may be
// nil.
func New(reg *metrics.Registry, tracer *Tracer, list ...Kind) *Recorder {
	r := &Recorder{tracer: tracer}
	if reg == nil {
		return r
	}

	for _, k := range list {
		f := families[k]

		buckets := f.buckets
		if !f.fixed {
			buckets = metrics.Profile(buckets, reg.Short)
		}

		r.hist[k] = reg.Histogram("switchpost_"+f.name, f.help, buckets, f.labels...)
	}

	return r
}

var current atomic.Pointer[Recorder]

// Install makes r the process's recorder and returns a call that puts the
// previous one back.
func Install(r *Recorder) func() {
	old := current.Swap(r)

	return func() { current.Store(old) }
}

// Op is a running operation.
type Op struct {
	kind   Kind
	labels []string
	start  time.Time
	took   *time.Duration
	span   *Span
	totals *Totals
}

// Start begins an operation with its label values but the result. In a
// sampled trace the returned context carries the operation's span.
func Start(ctx context.Context, k Kind, labels ...string) (context.Context, Op) {
	op := Op{kind: k, labels: labels, start: time.Now(), totals: totalsOf(ctx)}

	if r := current.Load(); r != nil && r.tracer != nil {
		ctx, op.span = r.tracer.child(ctx, spanName(k, labels), op.start)
	}

	return ctx, op
}

// Took sets the measured duration apart from the span's own.
func (o Op) Took(d time.Duration) Op {
	o.took = &d

	return o
}

// End records the operation with its result.
func (o Op) End(result string) {
	took := time.Since(o.start)
	if o.took != nil {
		took = *o.took
	}

	o.totals.add(o.kind, took)
	Observe(o.kind, took, append(slices.Clip(o.labels), result)...)

	if o.span != nil {
		o.span.finish(o.kind, o.labels, result, time.Now())
	}
}

// Observe records an operation measured elsewhere, with all its label
// values, as a duration only.
func Observe(k Kind, took time.Duration, labels ...string) {
	r := current.Load()
	if r == nil || r.hist[k] == nil {
		return
	}

	values := make([]string, len(labels))
	for i, l := range labels {
		values[i] = metrics.Value(strings.ToLower(l))
	}

	r.hist[k].Observe(max(took.Seconds(), 0), values...)
}

// Record is Observe for an operation of the span ctx carries, which gets a
// child span that ends now.
func Record(ctx context.Context, k Kind, took time.Duration, labels ...string) {
	totalsOf(ctx).add(k, took)
	Observe(k, took, labels...)

	if r := current.Load(); r != nil && r.tracer != nil {
		now := time.Now()

		if _, s := r.tracer.child(ctx, spanName(k, labels[:len(labels)-1]), now.Add(-took)); s != nil {
			s.finish(k, labels[:len(labels)-1], labels[len(labels)-1], now)
		}
	}
}

// spanName is the operation with its first label, as "dns_lookup mx".
func spanName(k Kind, labels []string) string {
	name := strings.TrimSuffix(families[k].name, "_seconds")
	if len(labels) > 0 {
		name += " " + strings.ToLower(labels[len(labels)-1])
	}

	return name
}

// Result names an error's outcome for operations without a finer one.
func Result(err error) string {
	if err != nil {
		return "failed"
	}

	return "ok"
}

// ReplyClass is a reply code's class.
func ReplyClass(code int) string {
	if code < 200 || code > 599 {
		return "none"
	}

	return string(rune('0'+code/100)) + "xx"
}
