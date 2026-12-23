package receive

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"io"
	"mime"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/smtp"
)

var (
	replyHeaderDenied = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"Header sender not permitted"}}
	replyHeaderDefer  = smtp.Reply{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 1}, Lines: []string{"Header sender check unavailable, try again later"}}
)

// headerStageTimeout bounds all lookups of the end_of_headers stage.
const headerStageTimeout = 10 * time.Second

// maxHeaderScan bounds the header section kept for the end_of_headers
// rules, as cleanup bounds the header section it parses.
const maxHeaderScan = 1 << 20

// headerRule is a compiled header_sender_login rule (ARCHITECTURE
// "Confirmed visible sender check").
type headerRule struct {
	check        mailRule // the sender_login check, reused per address; id and mode of a Lua rule
	from, sender bool
	ext          *extEntry // a Lua rule's inbound.end_of_headers binding
	action       string    // a static rule's action under cond
	cond         headerCond
	access       *headerAccess // an access map rule
}

func compileHeaders(r *rules, ic config.Instance, lk *lookups) {
	r.headerDeny = ic.EndOfHeadersDefault == "reject"
	r.headerAll = r.headerDeny

	for _, c := range ic.EndOfHeadersRules {
		r.headerAll = r.headerAll || c.Use != "header_sender_login"

		switch {
		case c.LuaRef != "":
			ext, mode := luaExtMode(c.LuaRef, c.Mode, lk)
			r.headerRules = append(r.headerRules, headerRule{check: mailRule{id: c.ID, mode: mode}, ext: ext})

			continue
		case c.Action != "":
			r.headerRules = append(r.headerRules, headerRule{check: mailRule{id: c.ID, mode: c.Mode}, action: c.Action, cond: compileHeaderCond(c.When)})

			continue
		case c.Use == "access_map":
			r.headerRules = append(r.headerRules, headerRule{
				check:  mailRule{id: c.ID, mode: c.Mode, mapName: c.MapRef},
				access: &headerAccess{m: lk.build(ic, c.MapRef, accessMap), name: c.MapRef, key: c.Key},
			})

			continue
		}

		h := headerRule{
			check: mailRule{
				id: c.ID, mode: c.Mode, use: c.Use, mapName: c.MapRef,
				logins: lk.build(ic, c.MapRef, senderMap), checker: lk.senders[c.MapRef],
			},
			from:   len(c.Fields) == 0 || slices.Contains(c.Fields, "from"),
			sender: len(c.Fields) == 0 || slices.Contains(c.Fields, "sender"),
		}
		r.headerRules = append(r.headerRules, h)
	}
}

// headerScan keeps the header section of streamed content: the bytes up
// to the empty line, or all content without one.
type headerScan struct {
	buf        []byte
	done, over bool
	recheck    bool // the re-run after granted header changes
}

// headerScan keeps the header section only where an end_of_headers rule
// applies: the sender checks need an authenticated session, every other
// rule and the default reject run in all; nil otherwise.
func (s *session) headerScan() *headerScan {
	if s.p.Rules == nil || !s.p.Rules.headerStage(s.account()) && !s.p.Rules.endOfMessage.needsKind() {
		return nil
	}

	return &headerScan{}
}

// needsKind reports whether a rule of the list asks for the message kind.
func (st *stage) needsKind() bool {
	return slices.ContainsFunc(st.rules, func(c stageRule) bool { return len(c.kinds) > 0 })
}

// kind is the message's kind by its first Content-Type field; a section
// too long to keep is a plain message.
func (h *headerScan) kind() string {
	if h == nil || h.over {
		return "message"
	}

	fields, _, _ := parseHeader(bytes.NewReader(h.buf), int64(len(h.buf)))
	for _, f := range fields {
		if strings.EqualFold(f.name, "Content-Type") {
			return luahost.ReportKind(f.rawValue())
		}
	}

	return "message"
}

func (h *headerScan) write(p []byte) {
	if h == nil || h.done || h.over {
		return
	}

	from := max(len(h.buf)-2, 0)
	h.buf = append(h.buf, p...)

	if n := headerEnd(h.buf, from); n >= 0 && n <= maxHeaderScan {
		h.buf, h.done = h.buf[:n], true

		return
	}

	// A section that ends beyond the bound in one write is over it too.
	if len(h.buf) > maxHeaderScan {
		h.buf, h.over = nil, true
	}
}

// headerEnd is the length of the header section if b holds its end: the
// content starts with an empty line, or a line ending is followed by an
// empty line. The search starts at from.
func headerEnd(b []byte, from int) int {
	if from == 0 && (bytes.HasPrefix(b, []byte("\r\n")) || bytes.HasPrefix(b, []byte("\n"))) {
		return 0
	}

	for i := from; i < len(b)-1; i++ {
		if b[i] != '\n' {
			continue
		}

		if b[i+1] == '\n' || (b[i+1] == '\r' && i+2 < len(b) && b[i+2] == '\n') {
			return i + 1
		}
	}

	return -1
}

// visibleSenders are the parsed From mailboxes and Sender mailboxes; ok
// is false if the section, a From or a Sender field cannot be parsed or
// From is missing or empty.
func visibleSenders(section []byte, maxTokens int) (from, sender []string, ok bool) {
	tp := textproto.NewReader(bufio.NewReader(io.MultiReader(bytes.NewReader(section), bytes.NewReader([]byte("\r\n\r\n")))))

	h, err := tp.ReadMIMEHeader()
	if err != nil {
		return nil, nil, false
	}

	// Whitespace before the colon is obsolete syntax that textproto keeps
	// under a name of its own, so "From :" would escape the check.
	for k := range h {
		if strings.ContainsAny(k, " \t") {
			return nil, nil, false
		}
	}

	// Display names are irrelevant here: an unknown charset must not
	// make a valid mailbox unparseable.
	p := mail.AddressParser{WordDecoder: &lenientWords}

	for _, v := range slices.Concat(h.Values("From"), h.Values("Sender")) {
		if maxTokens > 0 && addressTokens(v) > maxTokens {
			return nil, nil, false
		}
	}

	for _, v := range h.Values("From") {
		as, err := p.ParseList(v)
		if err != nil {
			return nil, nil, false
		}

		for _, a := range as {
			from = append(from, a.Address)
		}
	}

	for _, v := range h.Values("Sender") {
		a, err := p.Parse(v)
		if err != nil {
			return nil, nil, false
		}

		sender = append(sender, a.Address)
	}

	return from, sender, len(from) > 0
}

// addressTokens counts the pieces an address parser has to look at: the
// words and the specials between them.
func addressTokens(v string) int {
	n, word := 0, false

	for _, c := range []byte(v) {
		switch {
		case strings.IndexByte(" \t\r\n", c) >= 0:
			word = false
		case strings.IndexByte(`()<>[]:;@\,."`, c) >= 0:
			n, word = n+1, false
		case !word:
			n, word = n+1, true
		}
	}

	return n
}

// lenientWords decodes display names without judging their character set.
var lenientWords = mime.WordDecoder{CharsetReader: func(_ string, in io.Reader) (io.Reader, error) { return in, nil }}

// headerStage reports whether the end_of_headers stage runs in a session.
func (r *rules) headerStage(account string) bool {
	return r.headerAll || (len(r.headerRules) > 0 && account != "")
}

// headers runs the end_of_headers rules on the header section, sender rules
// after AUTH only; a zero reply continues. Every checked mailbox
// needs its own permission; reject wins over defer. Anonymous sessions
// skip the account comparison. The first permit of an enforced rule ends
// the list for the rules after it, except the sender checks, which stay
// required, as at MAIL FROM; without one the default decides.
func (r *rules) headers(ctx context.Context, f sessionFacts, scan *headerScan) (smtp.Reply, string) {
	ctx = r.withBudget(ctx, "end_of_headers")
	if !r.headerStage(f.account) {
		return smtp.Reply{}, ""
	}

	ctx, cancel := context.WithTimeout(ctx, headerStageTimeout)
	defer cancel()

	// Cleanup refuses a section beyond the same bound permanently, so no
	// rule may turn it into a deferral.
	if scan.over && r.headerAll {
		return replyHeaderTooBig, ""
	}

	h := r.newHeaderRun(f, scan)

	permitted := false

	for i := range r.headerRules {
		rule := &r.headerRules[i]
		if skip := permitted; rule.login() && f.account == "" || !rule.login() && skip {
			continue
		}

		action := h.decide(ctx, rule)
		noteRule(ctx, "end_of_headers", rule.check.id, kindOf(rule.ext, cmp.Or(rule.check.use, map[bool]string{true: "access_map"}[rule.access != nil])), "", heard(rule.ext, rule.check.mode, action, action), rule.check.mode == "observe")

		if r.held(f, rule.check.id, rule.check.mode, action) {
			continue
		}

		attrs := []any{"rule", rule.check.id, "index", i, "listener", f.listener, "from_count", len(h.from), "sender_count", len(h.sender), "result", action}

		switch {
		case action == "continue":
			r.log.Debug("header rule", attrs...)
		case rule.check.mode == "observe":
			r.log.Info("header rule observed", attrs...)
		case action == "permit":
			r.log.Info("header rule", attrs...)

			permitted = true
		default:
			r.log.Info("header rule", attrs...)

			return headerReply(rule, action)
		}
	}

	if r.headerDeny && !permitted {
		r.log.Info("header default", "listener", f.listener, "result", "reject")

		return replyMessageDenied, "header.denied"
	}

	return smtp.Reply{}, ""
}

// headerRun is one run of the stage over a header section.
type headerRun struct {
	r            *rules
	f            sessionFacts
	scan         *headerScan
	from, sender []string
	parsed       bool
	fields       []headerField
}

func (r *rules) newHeaderRun(f sessionFacts, scan *headerScan) *headerRun {
	h := &headerRun{r: r, f: f, scan: scan}
	h.from, h.sender, h.parsed = r.headerSenders(f, scan)

	if r.headerAll {
		// Within the scan's bound nothing fails.
		h.fields, _, _ = parseHeader(bytes.NewReader(scan.buf), int64(len(scan.buf)))
	}

	return h
}

// login reports a header_sender_login rule.
func (h *headerRule) login() bool { return h.ext == nil && h.action == "" && h.access == nil }

func (h *headerRun) decide(ctx context.Context, rule *headerRule) string {
	switch {
	case rule.ext != nil:
		return h.r.headerLuaAction(ctx, rule, h.f, h.scan)
	case rule.access != nil:
		return rule.access.decide(ctx, h.r, h.f, rule.check.id, rule.check.mode, h.from, h.sender, h.parsed)
	case rule.action != "":
		switch hit, ok := rule.cond.matches(h.f, h.fields); {
		case !ok:
			return "too_long"
		case hit:
			return rule.action
		}

		return "continue"
	default:
		return h.r.headerAction(ctx, rule, h.f, h.from, h.sender, h.parsed)
	}
}

// headerSenders parses the visible senders for the account comparison,
// which only authenticated sessions make, and for access maps.
func (r *rules) headerSenders(f sessionFacts, scan *headerScan) (from, sender []string, parsed bool) {
	if f.account == "" && !slices.ContainsFunc(r.headerRules, func(h headerRule) bool { return h.access != nil }) {
		return nil, nil, false
	}

	from, sender, parsed = visibleSenders(scan.buf, r.addressTokens)

	return from, sender, parsed && !scan.over
}

// headerReply is the reply to an enforced refusal and its catalog key: a
// static, access map or Lua rule's header.denied and header.deferred keys
// take the message replies (docs/status.md), a sender rule has its own.
func headerReply(h *headerRule, action string) (smtp.Reply, string) {
	message := h.ext != nil || h.action != "" || h.access != nil

	switch {
	case action == "too_long":
		return replyHeaderTooBig, ""
	case message && action == "reject":
		return replyMessageDenied, "header.denied"
	case message:
		return replyDataDefer, "header.deferred"
	case action == "reject":
		return replyHeaderDenied, "header.denied"
	default:
		return replyHeaderDefer, "header.deferred"
	}
}

// headerAction is one rule's decision over all checked mailboxes.
func (r *rules) headerAction(ctx context.Context, h *headerRule, f sessionFacts, from, sender []string, parsed bool) string {
	if !parsed {
		// A missing or unparseable From, or a Sender that cannot be
		// parsed, is never authorized (review L10).
		return "reject"
	}

	var check []string
	if h.from {
		check = append(check, from...)
	}

	if h.sender {
		check = append(check, sender...)
	}

	result := "continue"

	for _, a := range check {
		switch r.senderLogin(ctx, &h.check, f, a) {
		case "continue":
		case "reject":
			return "reject"
		default:
			result = "defer"
		}
	}

	return result
}

// headerLuaAction runs a Lua end_of_headers rule on the header section;
// a section beyond the scan limit gives the script no headers, so a
// required headers field takes the error policy.
func (r *rules) headerLuaAction(ctx context.Context, h *headerRule, f sessionFacts, scan *headerScan) string {
	req := extRequest{stage: "end_of_headers", uncharged: scan.recheck}
	if !scan.over {
		req.content, req.size = bytes.NewReader(scan.buf), int64(len(scan.buf))
	}

	return r.entryAction(ctx, h.ext, h.check.mode, h.check.id, f, req)
}
