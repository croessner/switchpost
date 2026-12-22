// Package luareg is the callback registry of the SwitchPost Lua policy
// API v1 (ARCHITECTURE "Callback registry"): every stage with its result
// type, owning role, readable fields, actions, error policies and reply
// keys. The configuration compiler and the roles share it; it holds data
// only.
package luareg

import "slices"

// APIVersion is the only API major of v1.
const APIVersion = 1

// Result types (ARCHITECTURE "Return types").
const (
	TypeGate   = "Gate"
	TypeNarrow = "Narrow"
	TypeEdit   = "Edit"
	TypePlan   = "Plan"
	TypeNotice = "Notice"
	TypeAdvice = "Advice"
)

// Row is one registry entry: a fully qualified stage, its result type,
// the role that owns it, the snapshot fields a binding may read and the
// actions beyond the type's own.
type Row struct {
	Stage string
	Type  string
	Role  string
	// Read lists the snapshot fields under ctx this stage can provide;
	// ctx.meta is always present and not listed.
	Read []string
	// Extra lists actions the row allows beyond its type's base set.
	Extra []string
	// Native marks a non-SMTP gate: continue, permit and defer only, with
	// a local reason and no reply key.
	Native bool
	// NoPermit marks a gate that may not permit (streaming inspection).
	NoPermit bool
	// Executed reports whether this build runs bindings at the stage.
	Executed bool
}

// Roles owning registry rows.
const (
	RoleReceive = "receive"
	RoleCleanup = "cleanup"
	RoleDeliver = "deliver"
	RoleQueue   = "queue"
	RoleConfig  = "config"
	RoleOps     = "ops"
)

// Registry lists all 41 callbacks of v1 in the order of the
// architecture's tables.
var Registry = []Row{
	{Stage: "inbound.connect", Type: TypeGate, Role: RoleReceive, Read: f("listener peer client tls"), Executed: true},
	{Stage: "inbound.helo", Type: TypeGate, Role: RoleReceive, Read: f("listener client helo_name helo_kind tls"), Executed: true},
	{Stage: "inbound.starttls", Type: TypeGate, Role: RoleReceive, Read: f("listener client tls"), Executed: true},
	{Stage: "inbound.tls_ready", Type: TypeNotice, Role: RoleReceive, Read: f("listener client tls"), Executed: true},
	{Stage: "inbound.auth_capabilities", Type: TypeNarrow, Role: RoleReceive, Read: f("listener client tls mechanisms"), Executed: true},
	{Stage: "inbound.auth", Type: TypeGate, Role: RoleReceive, Read: f("listener client tls auth"), Executed: true},
	{Stage: "inbound.mail_from", Type: TypeGate, Role: RoleReceive, Read: f("listener client auth tls sender ingress origin mail_options"), Executed: true},
	{Stage: "inbound.relay", Type: TypeGate, Role: RoleReceive, Read: f("listener client auth sender recipient recipient_domain destination"), Executed: true},
	{Stage: "inbound.rcpt", Type: TypeGate, Role: RoleReceive, Read: f("sender recipient recipient_domain destination auth rcpt_options accepted_count"), Executed: true},
	{Stage: "inbound.before_data", Type: TypeGate, Role: RoleReceive, Read: f("sender recipients accepted_count limits"), Executed: true},
	{Stage: "inbound.end_of_headers", Type: TypeGate, Role: RoleReceive, Read: f("sender auth headers header_bytes header_count"), Executed: true},
	{Stage: "inbound.body_chunk", Type: TypeGate, Role: RoleReceive, Read: f("chunk offset limits"), NoPermit: true, Executed: true},
	{Stage: "inbound.end_of_message", Type: TypeEdit, Role: RoleReceive, Read: f("sender recipients headers message_bytes findings"), Executed: true},
	{Stage: "inbound.reset", Type: TypeNotice, Role: RoleReceive, Read: f("listener reset_reason accepted_count"), Executed: true},
	{Stage: "inbound.disconnect", Type: TypeNotice, Role: RoleReceive, Read: f("listener close_reason"), Executed: true},
	{Stage: "submission.jmap", Type: TypeGate, Role: RoleReceive, Read: f("auth sender recipients ingress message_bytes"), Native: true},
	{Stage: "submission.handoff", Type: TypeGate, Role: RoleReceive, Read: f("service_id sender recipients origin ingress message_kind"), Native: true},
	{Stage: "cleanup.before_queue", Type: TypeEdit, Role: RoleCleanup, Read: f("sender recipients headers message_bytes ingress origin message_kind findings limits"), Executed: true},
	{Stage: "cleanup.committed", Type: TypeNotice, Role: RoleCleanup, Read: f("origin message_kind recipient_count commit_time"), Executed: true},
	{Stage: "outbound.route", Type: TypePlan, Role: RoleDeliver, Read: f("sender recipient recipient_domain route binding attempts last_result limits"), Extra: f("select"), Executed: true},
	{Stage: "outbound.resolve", Type: TypePlan, Role: RoleDeliver, Read: f("route binding recipient_domain candidates dns_status"), Extra: f("restrict"), Executed: true},
	{Stage: "outbound.connect", Type: TypePlan, Role: RoleDeliver, Read: f("route binding endpoint reused"), Executed: true},
	{Stage: "outbound.greeting", Type: TypePlan, Role: RoleDeliver, Read: f("endpoint reply protocol"), Executed: true},
	{Stage: "outbound.capabilities", Type: TypePlan, Role: RoleDeliver, Read: f("endpoint protocol capabilities tls"), Extra: f("require"), Executed: true},
	{Stage: "outbound.tls", Type: TypePlan, Role: RoleDeliver, Read: f("endpoint tls policy_sources reused"), Extra: f("require_tls"), Executed: true},
	{Stage: "outbound.auth", Type: TypePlan, Role: RoleDeliver, Read: f("endpoint tls mechanism reused"), Executed: true},
	{Stage: "outbound.transmit", Type: TypePlan, Role: RoleDeliver, Read: f("route sender recipients headers message_bytes protocol"), Extra: f("edit"), Executed: true},
	{Stage: "outbound.mail_from", Type: TypePlan, Role: RoleDeliver, Read: f("sender mail_options route protocol tls"), Executed: true},
	{Stage: "outbound.rcpt", Type: TypePlan, Role: RoleDeliver, Read: f("recipient recipient_domain rcpt_options route protocol"), Executed: true},
	{Stage: "outbound.before_data", Type: TypePlan, Role: RoleDeliver, Read: f("recipients protocol message_bytes capabilities"), Executed: true},
	{Stage: "outbound.reply", Type: TypeNotice, Role: RoleDeliver, Read: f("protocol command recipient reply final"), Executed: true},
	{Stage: "outbound.delivery", Type: TypeNotice, Role: RoleDeliver, Read: f("route results elapsed_ms"), Executed: true},
	{Stage: "outbound.handoff", Type: TypePlan, Role: RoleDeliver, Read: f("service_id route binding recipients message_bytes"), Executed: true},
	{Stage: "dsn.prepare", Type: TypePlan, Role: RoleQueue, Read: f("report_kind results original_queue_id return_mode message_bytes"), Executed: true},
	{Stage: "dsn.transmit", Type: TypePlan, Role: RoleDeliver, Read: f("report_kind original_queue_id route recipient return_mode tls"), Executed: true},
	{Stage: "dsn.result", Type: TypeNotice, Role: RoleQueue, Read: f("report_kind original_queue_id results"), Executed: true},
	{Stage: "queue.classify", Type: TypeAdvice, Role: RoleQueue, Read: f("origin auth message_kind message_bytes recipient_count"), Executed: true},
	{Stage: "queue.pace", Type: TypeAdvice, Role: RoleQueue, Read: f("binding recipient_domain reply recent_failures limits"), Executed: true},
	{Stage: "queue.retry", Type: TypeAdvice, Role: RoleQueue, Read: f("binding last_result attempts consecutive_failures remaining_ms limits"), Executed: true},
	// The queue manager runs the configuration and operations rows with
	// its management API (M4.5 WP-3).
	{Stage: "config.check", Type: TypeAdvice, Role: RoleConfig, Read: f("candidate previous_generation changed_paths"), Executed: true},
	{Stage: "ops.explain", Type: TypeAdvice, Role: RoleOps, Read: f("events question evidence_ids"), Executed: true},
}

func f(s string) []string {
	var out []string

	for start, i := 0, 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ' ' {
			if i > start {
				out = append(out, s[start:i])
			}

			start = i + 1
		}
	}

	return out
}

// Lookup returns the registry row of a stage.
func Lookup(stage string) (Row, bool) {
	i := slices.IndexFunc(Registry, func(r Row) bool { return r.Stage == stage })
	if i < 0 {
		return Row{}, false
	}

	return Registry[i], true
}

// Actions returns every action a result of the row may carry, continue
// included.
func (r Row) Actions() []string {
	var base []string

	switch r.Type {
	case TypeGate:
		switch {
		case r.Native:
			base = []string{"continue", "permit", "defer"}
		case r.NoPermit:
			base = []string{"continue", "reject", "defer"}
		default:
			base = []string{"continue", "permit", "reject", "defer"}
		}
	case TypeNarrow:
		base = []string{"continue", "restrict"}
	case TypeEdit:
		base = []string{"continue", "permit", "reject", "defer", "edit"}
	case TypePlan:
		base = []string{"continue", "defer"}
	case TypeNotice:
		base = []string{"continue"}
	case TypeAdvice:
		base = []string{"continue", "suggest"}
	}

	return append(base, r.Extra...)
}

// ErrorPolicies returns the lua.on_error values valid for the row in the
// given mode (ARCHITECTURE "Mode and failure matrix").
func (r Row) ErrorPolicies(mode string) []string {
	if mode == "observe" {
		return []string{"continue"}
	}

	switch {
	case r.Stage == "config.check":
		return []string{"block_activation"}
	case r.Stage == "ops.explain":
		return []string{"unavailable"}
	case r.Type == TypeGate || r.Type == TypeEdit || r.Type == TypePlan:
		return []string{"defer"}
	case r.Type == TypeNarrow:
		return []string{"disable_auth"}
	default: // Notice and the advice rows
		return []string{"continue"}
	}
}

// ReplyKeys maps the reply keys a binding may use at an executed SMTP
// stage to the stage result SwitchPost answers with its own reply
// (docs/status.md "Lua reply keys"). "error" is the RCPT result for an
// unavailable lookup.
var ReplyKeys = map[string]map[string]string{
	"inbound.connect":        {"connect.denied": "reject", "connect.deferred": "defer"},
	"inbound.starttls":       {"tls.deferred": "defer"},
	"inbound.auth":           {"auth.invalid": "reject", "auth.unavailable": "defer"},
	"cleanup.before_queue":   {"message.denied": "reject", "message.deferred": "defer"},
	"inbound.helo":           {"hello.denied": "reject", "hello.deferred": "defer"},
	"inbound.mail_from":      {"mail.sender_denied": "reject", "mail.sender_deferred": "defer"},
	"inbound.relay":          {"rcpt.relay_denied": "reject", "rcpt.relay_deferred": "defer"},
	"inbound.rcpt":           {"rcpt.denied": "reject", "rcpt.deferred": "defer", "rcpt.lookup_unavailable": "error"},
	"inbound.end_of_headers": {"header.denied": "reject", "header.deferred": "defer"},
	"inbound.before_data":    {"data.denied": "reject", "data.deferred": "defer"},
	"inbound.end_of_message": {"message.denied": "reject", "message.deferred": "defer"},
	"inbound.body_chunk":     {"message.denied": "reject", "message.deferred": "defer"},
}

// ReplyAction returns the stage result of a reply key used with a script
// action, and whether the key is registered for that action: a reject
// needs a permanent key, a defer a temporary one.
func ReplyAction(stage, action, key string) (string, bool) {
	r, ok := ReplyKeys[stage][key]
	if !ok {
		return "", false
	}

	switch action {
	case "reject":
		return r, r == "reject"
	case "defer":
		return r, r == "defer" || r == "error"
	default:
		return "", false
	}
}

// Protected are the header fields no binding may add, replace or remove:
// trace and authentication results belong to SwitchPost and the signers.
var Protected = []string{
	"received", "return-path", "authentication-results", "arc-seal", "arc-message-signature",
	"arc-authentication-results", "dkim-signature", "delivered-to",
}

// BodyChunkOverhead is the room an inbound.body_chunk call keeps in its
// input for meta and offset, BodyChunkMin the smallest piece it sees. JSON
// may encode an octet in six, so a binding's effective
// lua.max_input_bytes must hold BodyChunkOverhead+6*BodyChunkMin.
const (
	BodyChunkOverhead = 2048
	BodyChunkMin      = 1024
)

// unprovided are registry fields this build never fills; rcpt_options
// is filled at outbound.rcpt only (M4.4 WP-3), limits at the queue advice
// rows (M7.1).
var unprovided = []string{"rcpt_options", "limits", "findings"}

// Unprovided reports a field this build never fills at stage; a binding
// cannot require it.
func Unprovided(stage, field string) bool {
	switch {
	case stage == "outbound.rcpt" && field == "rcpt_options",
		(stage == "queue.pace" || stage == "queue.retry") && field == "limits":
		return false
	}

	return slices.Contains(unprovided, field)
}
