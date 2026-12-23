package cleanup

import (
	"bytes"
	"net/netip"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
)

// Trace describes the transaction for the Received field.
type Trace struct {
	Helo          string
	ClientAddress string
	Hostname      string
	// Protocol is the with clause's keyword; empty writes none.
	Protocol string
	// TLS names the negotiated version and cipher suite, empty without
	// TLS. No certificate data and no account appear in the field.
	TLS     string
	QueueID string
	// For is set only for a single recipient: naming one of several would
	// disclose the others' existence to it (RFC 5321 §7.2).
	For  string
	Date time.Time
	// Local renders the field of a message the system generated: no from
	// and no with clause.
	Local bool
}

// traceHeader is the Received field and below it the header fields of
// receive's PREPEND actions (M5), each on its own line.
func (m *msg) traceHeader(t Trace, signatures []byte) []byte {
	var b strings.Builder

	b.WriteString(Received(t))
	b.Write(signatures)

	for _, f := range m.b.Prepend {
		b.WriteString(f)
		b.WriteString("\r\n")
	}

	return []byte(b.String())
}

// separated ends hdr with an empty line when the content after it starts
// with a space or tab: such a line is no header field (RFC 5322 §2.2.3
// needs a field before a continuation), so it starts the body, and
// joined to hdr it would continue cleanup's own last field.
func separated(hdr, next []byte) []byte {
	if len(next) > 0 && (next[0] == ' ' || next[0] == '\t') {
		return append(hdr, '\r', '\n')
	}

	return hdr
}

// Received renders the trace field that cleanup prepends (RFC 5321 §4.4,
// with-protocols per RFC 3848). Only validated values appear: the hello
// name the session checked, the client address as a literal, the instance
// hostname and the queue ID. The field is folded, every line ends with
// CRLF.
func Received(t Trace) string {
	var b strings.Builder

	// A report the queue manager generated was received from no one
	// (RFC 5321 §4.4: the from clause names a connection).
	if t.Local {
		b.WriteString("Received: by ")
		b.WriteString(t.Hostname)
		b.WriteString(" id ")
		b.WriteString(t.QueueID)
		b.WriteString(";\r\n\t")
		b.WriteString(t.Date.Format("Mon, 2 Jan 2006 15:04:05 -0700"))
		b.WriteString("\r\n")

		return b.String()
	}

	b.WriteString("Received: from ")
	b.WriteString(t.Helo)

	if t.ClientAddress != "" {
		b.WriteString(" (")
		b.WriteString(literal(t.ClientAddress))
		b.WriteString(")")
	}

	b.WriteString("\r\n\tby ")
	b.WriteString(t.Hostname)

	if t.Protocol != "" {
		b.WriteString(" with ")
		b.WriteString(t.Protocol)
	}

	if t.TLS != "" {
		b.WriteString(" (")
		b.WriteString(t.TLS)
		b.WriteString(")")
	}

	b.WriteString(" id ")
	b.WriteString(t.QueueID)

	if t.For != "" {
		b.WriteString("\r\n\tfor <")
		b.WriteString(t.For)
		b.WriteString(">")
	}

	b.WriteString(";\r\n\t")
	b.WriteString(t.Date.Format("Mon, 2 Jan 2006 15:04:05 -0700"))
	b.WriteString("\r\n")

	return b.String()
}

// literal renders an address literal (RFC 5321 §4.1.3); anything that is
// not an IP address becomes "unknown".
func literal(addr string) string {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return "unknown"
	}

	ip = ip.Unmap()
	if ip.Is6() {
		return "[IPv6:" + ip.WithZone("").String() + "]"
	}

	return "[" + ip.String() + "]"
}

// maxHeaderSection is the most smtpd.max_header_bytes allows.
const maxHeaderSection = 1 << 20

// headerScanner tracks where the header section ends: at the first empty
// line, or at the first line that is not a header field or continuation
// (such a message has no header separator; the line starts the body).
type headerScanner struct {
	n       int64
	first   bool // at the first octet of a line
	done    bool
	lineLen int
	name    bool // still in the field name of the current line
	gap     bool // white space after the field name, before its colon
	valid   bool // the current line is a field or a continuation
	started bool // at least one field seen
	eight   bool // a non-ASCII octet in a header line
	line8   bool // a non-ASCII octet in the current line, not yet known as a header line
	// field holds the start of the current field name, dkim2 marks a
	// DKIM2-Signature or Message-Instance field (M6.1).
	field []byte
	dkim2 bool
	// received counts the outer Received fields; maxReceived bounds them
	// (0: no bound) and hops records that the bound was passed (RFC 5321
	// §6.3, ARCHITECTURE "Loop detection at the end of the headers").
	received    int
	maxReceived int
	hops        bool
	// fields counts the header fields; limits bounds them and the
	// section's octets.
	fields int
	limits cleanupwire.ParseLimits
}

// newHeaderScanner scans a header section; maxReceived bounds its Received
// fields (0: no bound).
func newHeaderScanner(maxReceived int, limits cleanupwire.ParseLimits) *headerScanner {
	return &headerScanner{first: true, maxReceived: maxReceived, limits: limits}
}

// dkim2Name reports the name of a DKIM2-Signature or Message-Instance
// field, in any case.
func dkim2Name(n []byte) bool {
	return bytes.EqualFold(n, []byte("DKIM2-Signature")) || bytes.EqualFold(n, []byte("Message-Instance"))
}

// scan consumes content and reports whether the header section stayed
// within its bounds: its size and the number of Received fields.
func (h *headerScanner) scan(p []byte) bool {
	for _, c := range p {
		if h.done {
			return true
		}

		if h.hops {
			return false
		}

		h.n++
		if h.n > int64(h.limits.HeaderBytes) || h.fields > h.limits.HeaderFields {
			return false
		}

		h.line8 = h.line8 || c >= 0x80

		h.step(c)
	}

	return true
}

func (h *headerScanner) step(c byte) {
	if h.first {
		h.first, h.lineLen = false, 0

		switch {
		case c == '\r':
			h.done = true // empty line: end of the header section

			return
		case (c == ' ' || c == '\t') && h.started:
			h.name, h.valid = false, true
		default:
			h.name, h.valid, h.field, h.gap = true, false, h.field[:0], false
		}
	}

	h.lineLen++

	switch {
	case c == '\n':
		if !h.valid {
			h.done = true // not a header line: the body starts here

			return
		}

		// Only a field or continuation line marks the header section.
		h.eight, h.line8, h.first = h.eight || h.line8, false, true
	case h.name:
		h.nameOctet(c)
	}
}

// nameOctet consumes an octet of the current line's field name: a colon
// after at least one name octet ends a field name, an octet outside it
// ends the name without a field. White space may stand between the name
// and the colon (obsolete syntax, RFC 5322 §4.5.3), as the MIME scanner
// reads it.
func (h *headerScanner) nameOctet(c byte) {
	switch {
	case c == ':' && h.lineLen > 1:
		h.name, h.valid, h.started, h.gap = false, true, true, false
		h.fields++
		h.dkim2 = h.dkim2 || dkim2Name(h.field)

		if bytes.EqualFold(h.field, []byte("Received")) {
			h.received++
			h.hops = h.maxReceived > 0 && h.received > h.maxReceived
		}
	case (c == ' ' || c == '\t') && h.lineLen > 1:
		h.gap = true
	case c < 33 || c > 126 || h.gap:
		h.name, h.gap = false, false
	case len(h.field) <= len("Message-Instance"):
		h.field = append(h.field, c)
	}
}
