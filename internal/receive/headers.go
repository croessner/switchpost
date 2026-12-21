package receive

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"mime"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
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
}

func compileHeaders(r *rules, ic config.Instance, lk *lookups) {
	for _, c := range ic.EndOfHeadersRules {
		if c.LuaRef != "" {
			ext, mode := luaExtMode(c.LuaRef, c.Mode, lk)
			r.headerRules = append(r.headerRules, headerRule{check: mailRule{id: c.ID, mode: mode}, ext: ext})
			r.headerLua = true

			continue
		}

		h := headerRule{
			check: mailRule{
				id: c.ID, mode: c.Mode, use: c.Use, mapName: c.MapRef,
				logins: senderMap(ic.Maps[c.MapRef], lk.maps[c.MapRef]), checker: lk.senders[c.MapRef],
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
// applies: a Lua rule, or an authenticated session with sender rules;
// nil otherwise.
func (s *session) headerScan() *headerScan {
	if s.p.Rules == nil || len(s.p.Rules.headerRules) == 0 || (s.account() == "" && !s.p.Rules.headerLua) {
		return nil
	}

	return &headerScan{}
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
func visibleSenders(section []byte) (from, sender []string, ok bool) {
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
	p := mail.AddressParser{WordDecoder: &mime.WordDecoder{CharsetReader: func(_ string, in io.Reader) (io.Reader, error) { return in, nil }}}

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

// headers runs the end_of_headers rules on the header section: Lua rules
// in every session, sender rules after AUTH; a zero reply continues. Every checked mailbox
// needs its own permission; reject wins over defer. Anonymous sessions
// skip the account comparison.
func (r *rules) headers(ctx context.Context, f sessionFacts, scan *headerScan) (smtp.Reply, string) {
	if len(r.headerRules) == 0 || (f.account == "" && !r.headerLua) {
		return smtp.Reply{}, ""
	}

	ctx, cancel := context.WithTimeout(ctx, headerStageTimeout)
	defer cancel()

	// Cleanup refuses a section beyond the same bound permanently, so a
	// Lua rule must not turn it into a deferral.
	if scan.over && r.headerLua {
		return replyHeaderTooBig, ""
	}

	from, sender, parsed := headerSenders(f, scan)

	// A Lua permit ends the list for the later Lua rules only: the
	// sender-login checks behind it stay required, as at MAIL FROM.
	permitted := false

	for i := range r.headerRules {
		h := &r.headerRules[i]

		var action string

		switch {
		case h.ext != nil && permitted:
			continue
		case h.ext != nil:
			action = r.headerLuaAction(ctx, h, f, scan)
		case f.account == "":
			continue // anonymous sessions skip the account comparison
		default:
			action = r.headerAction(ctx, h, f, from, sender, parsed)
		}

		attrs := []any{"rule", h.check.id, "index", i, "listener", f.listener, "from_count", len(from), "sender_count", len(sender), "result", action}

		switch {
		case action == "continue":
			r.log.Debug("header rule", attrs...)
		case h.check.mode == "observe":
			r.log.Info("header rule observed", attrs...)
		case action == "permit":
			r.log.Info("header rule", attrs...)

			permitted = true
		default:
			r.log.Info("header rule", attrs...)

			return headerReply(h, action)
		}
	}

	return smtp.Reply{}, ""
}

// headerSenders parses the visible senders for the account comparison,
// which only authenticated sessions make.
func headerSenders(f sessionFacts, scan *headerScan) (from, sender []string, parsed bool) {
	if f.account == "" {
		return nil, nil, false
	}

	from, sender, parsed = visibleSenders(scan.buf)

	return from, sender, parsed && !scan.over
}

// headerReply is the reply to an enforced refusal and its catalog key: a
// Lua rule's header.denied and header.deferred keys take the message
// replies (docs/status.md), a sender rule has its own.
func headerReply(h *headerRule, action string) (smtp.Reply, string) {
	switch {
	case h.ext != nil && action == "reject":
		return replyMessageDenied, "header.denied"
	case h.ext != nil:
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
