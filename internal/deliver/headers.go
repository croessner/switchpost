package deliver

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/smtp"
)

// reasonDeliveryLoop fails a recipient whose effective address already
// stands in a Delivered-To field of the message (ARCHITECTURE "Final
// delivery and delivery headers per route", D).
const reasonDeliveryLoop = "delivery.loop"

// maxHeaderPeek bounds the header section read before the copy leaves.
// Cleanup accepts at most 1 MiB of it from the client; the queued copy
// adds Received and a signed one its signature fields, so the bound
// leaves room for those.
const maxHeaderPeek = 4 << 20

// reasonHeaderTooLong fails a recipient whose copy has a header section
// beyond maxHeaderPeek.
const reasonHeaderTooLong = "delivery.header_too_long"

var errHeaderTooLong = errors.New("deliver: header section too long")

// capRecipients sends at most the route's smtp.max_recipients in one
// transaction (M5): the queue leases no more, and a lease of a queue
// that ran with another cap sends the first and makes the others due
// again at once, as a peer's LIMITS would.
func (a *run) capRecipients(route Route, env *smtp.Envelope, sendIdx []int, results []queuewire.Result) []int {
	if n := route.MaxRecipients; n > 0 && len(sendIdx) > n {
		a.fill(results, sendIdx[n:], queuewire.OutcomeDeferred, reasonLimited)
		sendIdx, env.To = sendIdx[:n], env.To[:n]
	}

	return sendIdx
}

// readHead reads the header section of the copy; on failure it settles
// the recipients of sendIdx and reports false.
func (a *run) readHead(ctx context.Context, data *queueConn, sendIdx []int, results []queuewire.Result) ([]byte, io.Reader, bool) {
	// A stalled queue stream must not outlive the attempt, as in transact.
	stop := context.AfterFunc(ctx, func() { _ = data.c.SetDeadline(time.Unix(1, 0)) })
	head, rest, err := a.headerSection(data)

	stop()

	if errors.Is(err, errHeaderTooLong) {
		// Not a queue fault: no attempt would succeed.
		for _, k := range sendIdx {
			results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 554, "5.3.4", reasonHeaderTooLong
		}

		return nil, nil, false
	}

	if err != nil {
		a.fill(results, sendIdx, queuewire.OutcomeDeferred, "queue.unavailable")

		return nil, nil, false
	}

	return head, rest, true
}

// deliveryHeaders adds the route's delivery header fields to the copy
// of the one recipient it carries (M4.1 WP-1): Return-Path, X-Original-To
// and Delivered-To in this order, above every existing field. Delivered-To
// is refused for a recipient already named in one (a loop); Return-Path
// replaces the fields of that name the message carries (RFC 5321 §4.4).
// The queued original is never changed; every attempt builds the copy
// anew. It returns the recipients still to send.
func (a *run) deliveryHeaders(ctx context.Context, route Route, data *queueConn, env *smtp.Envelope, sendIdx []int, results []queuewire.Result) []int {
	h := route.Headers
	// A copy srsmail prepared keeps every field its signatures may cover
	// (M6.1): smtp.remove does not apply to it. The final-delivery fields
	// still do: they go above the signed section, and Return-Path, which
	// final delivery owns (RFC 5321 §4.4), replaces the copy's own.
	if a.l.Prepared {
		h.Remove = nil
	}

	if !h.DeliveredTo && !h.XOriginalTo && !h.ReturnPath && len(h.Remove) == 0 {
		return sendIdx
	}

	// The queue leases one recipient on such a route; a lease of an older
	// queue that carries more sends the first and makes the others due
	// again at once.
	if h.PerRecipient() && len(sendIdx) > 1 {
		a.fill(results, sendIdx[1:], queuewire.OutcomeDeferred, reasonLimited)
		sendIdx, env.To = sendIdx[:1], env.To[:1]
	}

	head, rest, ok := a.readHead(ctx, data, sendIdx, results)
	if !ok {
		return nil
	}

	r := a.l.Recipients[sendIdx[0]]
	if h.DeliveredTo && deliveredTo(head, r.Address) {
		for _, k := range sendIdx {
			results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 554, "5.4.6", reasonDeliveryLoop
		}

		return nil
	}

	before := len(head)
	head = removeFields(head, h)
	removed := before - len(head)

	prefix := headerPrefix(h, env.From, r)
	if !queuewire.ASCII(string(prefix)) {
		env.UTF8Header = true
	}

	env.Size += int64(len(prefix) - removed)
	a.stream = io.MultiReader(bytes.NewReader(prefix), bytes.NewReader(head), rest)

	return sendIdx
}

// removeFields drops the fields the copy leaves without: Return-Path,
// which the route adds anew, and the route's smtp.remove names.
func removeFields(head []byte, h config.DeliveryHeaders) []byte {
	names := make([]string, 0, len(h.Remove)+1)
	if h.ReturnPath {
		names = append(names, "Return-Path")
	}

	return dropFields(head, append(names, h.Remove...)...)
}

// headerPrefix renders the added fields. Return-Path is this copy's
// reverse-path: R needs a final route, whose copies are never revised
// under a forwarder's reverse-path, and an automatic copy leaves with
// the null one. X-Original-To names the address received before aliases
// and rewriting (the first origin's).
func headerPrefix(hd config.DeliveryHeaders, from smtp.Path, r queuewire.LeaseRecipient) []byte {
	var b bytes.Buffer

	if hd.ReturnPath {
		b.WriteString("Return-Path: " + from.String() + "\r\n")
	}

	if hd.XOriginalTo {
		orig := r.Original
		if orig == "" {
			orig = r.Address
		}

		b.WriteString("X-Original-To: " + orig + "\r\n")
	}

	if hd.DeliveredTo {
		b.WriteString("Delivered-To: " + r.Address + "\r\n")
	}

	return b.Bytes()
}

// headerSection reads the header section of the copy, without the empty
// line, and returns it with a reader of everything after it. A signed copy
// is already in memory; its added fields count as part of the section.
func (a *run) headerSection(data *queueConn) ([]byte, io.Reader, error) {
	src := a.copyContent(data)
	buf := make([]byte, 0, 8192)
	chunk := make([]byte, 8192)

	for {
		if n := headerEnd(buf); n >= 0 {
			return buf[:n], io.MultiReader(bytes.NewReader(buf[n:]), src), nil
		}

		if len(buf) >= maxHeaderPeek {
			return nil, nil, errHeaderTooLong
		}

		n, err := src.Read(chunk[:min(len(chunk), maxHeaderPeek-len(buf))])
		buf = append(buf, chunk[:n]...)

		if errors.Is(err, io.EOF) {
			// A message of header fields only.
			return buf, bytes.NewReader(nil), nil
		}

		if err != nil {
			return nil, nil, err
		}
	}
}

// headerEnd is the length of the header section in buf, through the
// line end of its last field, or -1 while it is not decided yet. The
// section ends where cleanup's ends: at the first empty line or at the
// first line that is neither a field nor a continuation, which then
// starts the body. An empty section is 0.
func headerEnd(buf []byte) int {
	started := false

	for pos := 0; pos < len(buf); {
		i := bytes.IndexByte(buf[pos:], '\n')
		if i < 0 {
			return -1
		}

		line := buf[pos : pos+i+1]

		switch {
		case fieldLine(line):
			started = true
		case started && (line[0] == ' ' || line[0] == '\t'):
		default:
			return pos
		}

		pos += i + 1
	}

	return -1
}

// fieldLine reports whether line starts a header field: a name of
// printable characters other than the colon, then the colon.
func fieldLine(line []byte) bool {
	for i, c := range line {
		switch {
		case c == ':':
			return i > 0
		case c < 33 || c > 126:
			return false
		}
	}

	return false
}

// field is one header field of a section: its name and where it lies,
// continuation lines included.
type field struct {
	name       string
	start, end int
}

// fields lists the header fields of head, a section headerEnd measured,
// in order.
func fields(head []byte) []field {
	var out []field

	for pos := 0; pos < len(head); {
		end := lineEnd(head, pos)
		line := head[pos:end]

		if line[0] == ' ' || line[0] == '\t' {
			if len(out) > 0 {
				out[len(out)-1].end = end
			}

			pos = end

			continue
		}

		if i := bytes.IndexByte(line, ':'); i > 0 {
			out = append(out, field{name: string(line[:i]), start: pos, end: end})
		}

		pos = end
	}

	return out
}

// lineEnd is the position after the line starting at pos, its line end
// included.
func lineEnd(b []byte, pos int) int {
	if i := bytes.IndexByte(b[pos:], '\n'); i >= 0 {
		return pos + i + 1
	}

	return len(b)
}

// value is the unfolded value of f without surrounding white space.
func value(head []byte, f field) string {
	v := string(head[f.start:f.end])
	v = v[strings.IndexByte(v, ':')+1:]
	v = strings.NewReplacer("\r\n", "", "\n", "").Replace(v)

	return strings.Trim(v, " \t\r")
}

// deliveredTo reports whether a Delivered-To field of head names addr.
// Addresses compare case-insensitively, as Postfix does, and a quoted
// local part equals its unquoted spelling (RFC 5321 §4.1.2).
func deliveredTo(head []byte, addr string) bool {
	want := unquoteLocal(addr)

	for _, f := range fields(head) {
		if strings.EqualFold(f.name, "Delivered-To") && strings.EqualFold(unquoteLocal(mailbox(value(head, f))), want) {
			return true
		}
	}

	return false
}

// mailbox is a Delivered-To value without angle brackets and without a
// trailing comment.
func mailbox(v string) string {
	if i := strings.IndexByte(v, '('); i > 0 && strings.HasSuffix(v, ")") {
		v = strings.TrimRight(v[:i], " \t")
	}

	return strings.Trim(v, "<>")
}

// unquoteLocal returns addr with a quoted local part written without
// quotes and quoted-pair backslashes.
func unquoteLocal(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at < 2 || addr[0] != '"' || addr[at-1] != '"' {
		return addr
	}

	var b strings.Builder

	q := addr[1 : at-1]
	for i := 0; i < len(q); i++ {
		if q[i] == '\\' && i+1 < len(q) {
			i++
		}

		b.WriteByte(q[i])
	}

	return b.String() + addr[at:]
}

// dropFields returns head without the fields named name.
func dropFields(head []byte, names ...string) []byte {
	if len(names) == 0 {
		return head
	}

	var (
		out  []byte
		last int
	)

	for _, f := range fields(head) {
		if !slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(f.name, n) }) {
			continue
		}

		if out == nil {
			out = make([]byte, 0, len(head))
		}

		out = append(out, head[last:f.start]...)
		last = f.end
	}

	if out == nil {
		return head
	}

	return append(out, head[last:]...)
}
