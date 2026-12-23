package receive

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/receive/policysvc"
)

// policyEntry binds a Postfix policy service into a stage list. It sends
// the stage's facts as attributes (SMTPD_POLICY_README) and maps the
// action; overrides apply in extEntry.run.
type policyEntry struct {
	c       *policysvc.Client
	context string // policy.context
}

func (p *policyEntry) kind() string       { return "policy_service" }
func (p *policyEntry) needsContent() bool { return false }

// protocolStates name the stages as the protocol does.
var protocolStates = map[string]string{
	"connect": "CONNECT", "helo": "EHLO", "mail_from": "MAIL", "rcpt": "RCPT", "before_data": "DATA", "end_of_message": "END-OF-MESSAGE",
}

func (p *policyEntry) call(ctx context.Context, req extRequest) (extResult, error) {
	rp, err := p.c.Query(ctx, p.attributes(req))
	if err != nil {
		return extResult{}, err
	}

	// Default mapping (ARCHITECTURE "Regular RCPT rule chain"); a
	// numeric 4NN or 5NN only selects the class, SwitchPost keeps the
	// reply.
	switch rp.Action {
	case policysvc.OK:
		return extResult{action: "permit"}, nil
	case policysvc.Dunno:
		return extResult{action: "continue"}, nil
	case policysvc.Prepend:
		// No stage edits headers yet: the header is dropped unless
		// smtpd.prepend maps the result, and the default defers.
		return extResult{action: "prepend"}, nil
	default: // reject, defer, defer_if_permit, defer_if_reject
		return extResult{action: rp.Action}, nil
	}
}

// attributes are what the service sees: never a password, a token or
// message content.
func (p *policyEntry) attributes(req extRequest) []policysvc.Attr {
	f := req.facts

	proto := "SMTP"

	switch {
	case f.ingress == "lmtp":
		proto = "LMTP"
	case f.proto == "ESMTP":
		proto = "ESMTP"
	}

	count, qid := 0, ""
	if req.stage == "before_data" || req.stage == "end_of_message" {
		count, qid = f.rcpts, f.qid // Postfix sends a count only from DATA on
	}

	state := protocolStates[req.stage]
	if req.stage == "helo" && f.heloVerb != "" {
		state = f.heloVerb
	}

	attrs := []policysvc.Attr{
		{Name: "request", Value: "smtpd_access_policy"},
		{Name: "protocol_state", Value: state},
		{Name: "protocol_name", Value: proto},
		{Name: "helo_name", Value: f.helo},
		{Name: "queue_id", Value: qid},
		{Name: "sender", Value: f.sender},
		{Name: "recipient", Value: req.rcpt},
		{Name: "recipient_count", Value: strconv.Itoa(count)},
		{Name: "client_address", Value: addrString(f)},
		{Name: "client_name", Value: clientName(f.sessionFacts)},
		{Name: "reverse_client_name", Value: "unknown"},
		{Name: "instance", Value: f.instance},
		{Name: "sasl_username", Value: f.account},
		{Name: "encryption_protocol", Value: strings.Replace(f.tlsVersion, "TLS ", "TLSv", 1)},
		{Name: "encryption_cipher", Value: f.tlsCipher},
		{Name: "encryption_keysize", Value: keySize(f.tlsCipher)},
		{Name: "size", Value: strconv.FormatInt(f.size, 10)},
	}

	if p.context != "" {
		attrs = append(attrs, policysvc.Attr{Name: "policy_context", Value: p.context})
	}

	return attrs
}

// keySize is the symmetric key size of a TLS cipher suite name, empty
// without TLS.
func keySize(cipher string) string {
	switch {
	case cipher == "":
		return ""
	case strings.Contains(cipher, "AES_128"):
		return "128"
	case strings.Contains(cipher, "AES_256"), strings.Contains(cipher, "CHACHA20"):
		return "256"
	case strings.Contains(cipher, "3DES"):
		return "168"
	default:
		return ""
	}
}

func addrString(f stageFacts) string {
	if !f.client.IsValid() {
		return ""
	}

	return f.client.Unmap().String()
}

// openPolicyServices starts one client per policy.services entry.
func openPolicyServices(ic config.Instance) (map[string]*policysvc.Client, []func()) {
	out := map[string]*policysvc.Client{}

	var closers []func()

	for name, s := range ic.PolicyServices {
		c := policysvc.New(policyConfig(s))
		out[name] = c
		closers = append(closers, c.Close)
	}

	return out, closers
}

// policyExt is the external entry of a rule naming a policy service, or
// nil for a static rule.
func policyExt(ref string, o config.PolicyOverrides, ic config.Instance, clients map[string]*policysvc.Client) *extEntry {
	if ref == "" {
		return nil
	}

	overrides := map[string]string{}

	for k, v := range map[string]string{
		"permit": o.OK, "continue": o.Dunno, "reject": o.Reject, "defer": o.Defer,
		"defer_if_permit": o.DeferIfPermit, "defer_if_reject": o.DeferIfReject, "prepend": o.Prepend,
	} {
		if v != "" {
			overrides[k] = v
		}
	}

	return &extEntry{
		ext:       &policyEntry{c: clients[ref], context: strings.TrimSpace(ic.PolicyServices[ref].Context)},
		overrides: overrides,
	}
}

// ruleExt is the external entry a rule names, or nil for a static rule.
func ruleExt(e config.StageRule, ic config.Instance, lk *lookups) *extEntry {
	var x *extEntry

	switch {
	case e.LuaRef != "":
		x, _ := luaExt(e.LuaRef, lk)

		return x
	case e.HookRef != "":
		return hookExt(e.HookRef, lk)
	case e.MilterRef != "":
		x = milterExt(e.MilterRef, e.OnError, lk)
	case e.NauthilusRef != "":
		x = lk.sim.entry("nauthilus", e.NauthilusRef, false, nauthilusExt(e.NauthilusRef, e.Overrides, lk.instance, ic, lk.nauthilus))
	default:
		x = lk.sim.entry("policy", e.PolicyServiceRef, false, policyExt(e.PolicyServiceRef, e.Overrides, ic, lk.policies))
	}

	if x != nil {
		x.onError = e.OnError
	}

	return x
}

// policyConfig is the client configuration of a policy service.
func policyConfig(s config.PolicyService) policysvc.Config {
	network, address := endpoint(s.Endpoint)

	return policysvc.Config{
		Network: network, Address: address, Control: dialGuard(s.Network),
		Timeout: time.Duration(s.Timeout), ConnectTimeout: time.Duration(s.ConnectTimeout),
		IdleTimeout: time.Duration(s.IdleTimeout), MaxAge: time.Duration(s.MaxAge), MaxReply: int(s.MaxReplyBytes),
	}
}
