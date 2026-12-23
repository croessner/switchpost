package receive

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/hooks"
	"github.com/croessner/switchpost/smtp"
)

// What a session tells MTA hook scanners beyond the envelope (draft-03 §§5.3,
// 5.4, 5.6, 5.7, 5.9). A value SwitchPost does not have is null: it knows
// neither the network nor the country of an address.

// hookCounters are the session counters SwitchPost maintains (§11.3.3).
type hookCounters struct {
	commands, errors, invalid, rsets, transactions, accepted, rejected int64

	greeted    time.Time
	firstDelay int64 // milliseconds; -1 before the first command
	inContent  bool  // the last reply was the 354 of DATA
	answered   bool  // the last reply ended the content of DATA
}

// count follows the replies of the session; final is the one that answers a
// message's content.
func (c *hookCounters) count(verb string, code int, took time.Duration, final bool) {
	if verb == "CONNECT" {
		c.greeted, c.firstDelay = time.Now(), -1

		return
	}

	// The replies after 354 belong to the DATA command already counted, on
	// LMTP one per recipient.
	more := verb == "DATA" && code != 354 && (c.inContent || c.answered)
	c.inContent, c.answered = verb == "DATA" && code == 354, more

	if !more {
		if c.commands++; c.commands == 1 && !c.greeted.IsZero() {
			c.firstDelay = max(time.Since(c.greeted)-took, 0).Milliseconds()
		}
	}

	if code >= 400 {
		c.errors++
	}

	if code == 500 || code == 501 {
		c.invalid++
	}

	c.outcome(verb, code/100 == 2, final)
}

// outcome counts what the command achieved.
func (c *hookCounters) outcome(verb string, ok, final bool) {
	switch {
	case final && !ok:
		c.rejected++
	case !ok:
	case final:
		c.accepted++
	case verb == "RSET":
		c.rsets++
	case verb == "MAIL":
		c.transactions++
	}
}

func jsonInt(n int64) json.Number { return json.Number(strconv.FormatInt(n, 10)) }

// object are the counters at a stage; the command under way counts.
func (c *hookCounters) object(stage string) map[string]any {
	commands, transactions := c.commands, c.transactions

	if stage != hooks.StageConnect && !c.inContent {
		commands++
	}

	if stage == hooks.StageMail {
		transactions++
	}

	out := map[string]any{
		"commands": jsonInt(commands), "errors": jsonInt(c.errors), "invalidCommands": jsonInt(c.invalid), "rsets": jsonInt(c.rsets),
		"transactions": jsonInt(transactions), "messagesAccepted": jsonInt(c.accepted), "messagesRejected": jsonInt(c.rejected),
	}

	if c.firstDelay >= 0 && commands > 1 {
		out["firstCommandDelayMs"] = jsonInt(c.firstDelay)
	}

	return out
}

// hookCert is the client's certificate as presented (§5.3).
type hookCert struct {
	chain        [][]byte
	verification string
}

func certificateOf(chain []*x509.Certificate, verified bool) *hookCert {
	if len(chain) == 0 {
		return nil
	}

	c := &hookCert{verification: "pass"}
	for _, x := range chain {
		c.chain = append(c.chain, x.Raw)
	}

	if !verified {
		c.verification = "certificate-not-trusted"
		if t := time.Now(); t.After(chain[0].NotAfter) || t.Before(chain[0].NotBefore) {
			c.verification = "certificate-expired"
		}
	}

	return c
}

func (c *hookCert) object() any {
	if c == nil {
		return nil
	}

	chain := make([]any, len(c.chain))
	for i, b := range c.chain {
		chain[i] = b
	}

	return map[string]any{"chain": chain, "verification": c.verification}
}

// hookProxy is how the client's identity was conveyed (§5.3).
type hookProxy struct {
	protocol   string
	port       uint16
	overridden []string
}

func (p *hookProxy) object(peer netip.Addr) any {
	if p == nil || p.protocol == "" {
		return nil
	}

	list := make([]any, len(p.overridden))
	for i, s := range p.overridden {
		list[i] = s
	}

	return map[string]any{"protocol": p.protocol, "ip": peer.String(), "port": jsonInt(int64(p.port)), "overridden": list}
}

// xclientPaths are the session members an XCLIENT attribute replaces.
var xclientPaths = map[string]string{"ADDR": "/session/client/ip", "PORT": "/session/client/port", "NAME": "/session/client/ptr", "HELO": "/session/client/ehlo"}

// xclient records the attributes a trusted intermediary sent.
func (p *hookProxy) xclient(attrs map[string]string, port uint16) {
	if p.protocol != "xclient" {
		*p = hookProxy{protocol: "xclient", port: port}
	}

	for _, a := range smtp.XClientAttributes {
		if path := xclientPaths[a]; path != "" && !slices.Contains(p.overridden, path) {
			if _, ok := attrs[a]; ok {
				p.overridden = append(p.overridden, path)
			}
		}
	}
}

// reverse is a client's PTR name and the result of iprev (RFC 8601 §3): a name
// that resolves to the address again.
type reverse struct {
	name, iprev string
}

// maxReverse is how many PTR names are looked up again.
const maxReverse = 10

func (r *rules) reverseOf(ctx context.Context, addr netip.Addr) reverse {
	if r == nil || r.dns == nil || !addr.IsValid() {
		return reverse{}
	}

	names, err := r.dns.PTR(ctx, addr)

	switch {
	case err != nil:
		return reverse{iprev: "temperror"}
	case len(names) == 0:
		return reverse{iprev: "permerror"}
	}

	out := reverse{name: names[0], iprev: "fail"}

	for _, n := range names[:min(len(names), maxReverse)] {
		a, err := r.dns.Addrs(ctx, n)
		if slices.Contains(a.IPs, addr.Unmap()) {
			return reverse{name: n, iprev: "pass"}
		}

		if err != nil {
			out.iprev = "temperror"
		}
	}

	return out
}

// wantsReverse reports a subscription that is shown what a reverse lookup says.
func wantsReverse(sub *hooks.Subscription) bool {
	return slices.ContainsFunc(sub.Properties, func(p hooks.Pointer) bool {
		s := p.String()

		return s == "/session" || s == "/session/client" || s == "/session/client/ptr" || s == "/senderAuth" || s == "/senderAuth/iprev"
	})
}

// clientReverse asks once per client and session.
func (h *hookSession) clientReverse(ctx context.Context, r *rules, addr netip.Addr) reverse {
	if h.reversed != addr || h.reverse == (reverse{}) {
		h.reversed, h.reverse = addr, r.reverseOf(ctx, addr)
	}

	return h.reverse
}

// esmtpParameters are the parameters of a MAIL or RCPT command by name; what
// its extension writes as xtext is decoded (§5.4).
func esmtpParameters(params []smtp.Param) map[string]any {
	out := map[string]any{}

	for _, p := range params {
		k := strings.ToUpper(p.Keyword)

		if !p.HasValue {
			out[k] = nil

			continue
		}

		v := p.Value

		switch k {
		case "ENVID", "AUTH":
			if d, ok := smtp.DecodeXtext(v); ok {
				v = d
			}
		case "ORCPT":
			if kind, addr, ok := strings.Cut(v, ";"); ok {
				if d, ok := smtp.DecodeXtext(addr); ok {
					v = kind + ";" + d
				}
			}
		}

		out[k] = strings.ToValidUTF8(v, "\ufffd")
	}

	return out
}

// hookReply is an SMTP reply as an SmtpResponse (§5.9).
func hookReply(rp smtp.Reply) map[string]any {
	enhanced := any(nil)
	if rp.Enhanced.Class != 0 {
		enhanced = rp.Enhanced.String()
	}

	return map[string]any{"code": jsonInt(int64(rp.Code)), "enhancedCode": enhanced, "message": strings.Join(rp.Lines, "\n"), "delayMs": nil}
}

// maxHookText bounds the text a scanner may have sent to a client.
const maxHookText = 400

// scannerReply reads the reply a scanner set for an action, or false where the
// default stands: its code does not suit the action (§6.4), or its text is
// nothing SwitchPost sends.
func scannerReply(stage, action string, response any) (smtp.Reply, bool) {
	r, _ := response.(map[string]any)

	n, _ := r["code"].(json.Number)
	code, err := strconv.Atoi(n.String())

	text, _ := r["message"].(string)
	if err != nil || !suits(stage, action, code) || text == "" || len(text) > maxHookText || strings.ContainsFunc(text, func(c rune) bool { return c < 32 || c > 126 }) {
		return smtp.Reply{}, false
	}

	rp := smtp.Reply{Code: code, Enhanced: smtp.EnhancedCode{Class: code / 100}, Lines: []string{text}}

	if e, ok := r["enhancedCode"].(string); ok {
		x, ok := enhancedOf(e)
		if !ok || x.Class != code/100 {
			return smtp.Reply{}, false
		}

		rp.Enhanced = x
	}

	return rp, true
}

// suits reports a code that may answer an action (§6.4).
func suits(stage, action string, code int) bool {
	switch {
	case action == hooks.ActionDisconnect:
		return code == 421
	case action != hooks.ActionReject:
		return false
	case stage == hooks.StageConnect:
		return code == 554
	default:
		return code >= 400 && code <= 599 && code != 421
	}
}

func enhancedOf(s string) (smtp.EnhancedCode, bool) {
	var n [3]int

	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return smtp.EnhancedCode{}, false
	}

	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 999 || strconv.Itoa(v) != p {
			return smtp.EnhancedCode{}, false
		}

		n[i] = v
	}

	return smtp.EnhancedCode{Class: n[0], Subject: n[1], Detail: n[2]}, true
}

// failureReply is what a failed scanner under tempfail answers (§7.3).
func failureReply(stage string) smtp.Reply {
	code, text := 451, "Local policy unavailable, try again later"
	if stage == hooks.StageConnect || stage == hooks.StageEHLO {
		code, text = 421, "Service not available, closing connection"
	}

	return smtp.Reply{Code: code, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 3}, Lines: []string{text}}
}

// override replaces the reply of the command with the one a scanner chose when
// its decision stands, and forgets it. A decision that something else changed
// keeps SwitchPost's own reply.
func (h *hookSession) override(rp smtp.Reply) (smtp.Reply, bool) {
	if h == nil || h.reply.Code == 0 {
		return rp, false
	}

	own := h.reply
	h.reply = smtp.Reply{}

	if rp.Code/100 != own.Code/100 || (rp.Code == 421) != (own.Code == 421) {
		return rp, false
	}

	return own, true
}
