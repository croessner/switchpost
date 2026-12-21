package smtp

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
)

// EnhancedCode is an enhanced mail system status code (RFC 3463 §2). The
// zero value means "no enhanced code"; class 0 is never valid.
type EnhancedCode struct {
	Class, Subject, Detail int
}

// IsZero reports whether no enhanced code is set.
func (e EnhancedCode) IsZero() bool { return e == EnhancedCode{} }

func (e EnhancedCode) String() string {
	return strconv.Itoa(e.Class) + "." + strconv.Itoa(e.Subject) + "." + strconv.Itoa(e.Detail)
}

func (e EnhancedCode) valid() bool {
	return (e.Class == 2 || e.Class == 4 || e.Class == 5) &&
		e.Subject >= 0 && e.Subject <= 999 && e.Detail >= 0 && e.Detail <= 999
}

// ParseEnhanced parses "class.subject.detail" strictly: class 2, 4 or 5,
// subject and detail of one to three digits without leading zeros.
func ParseEnhanced(s string) (EnhancedCode, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return EnhancedCode{}, recoverable(KindEnhancedCode, 0)
	}

	var n [3]int

	for i, p := range parts {
		v, ok := enhancedNumber(p)
		if !ok {
			return EnhancedCode{}, recoverable(KindEnhancedCode, 0)
		}

		n[i] = v
	}

	e := EnhancedCode{Class: n[0], Subject: n[1], Detail: n[2]}
	if len(parts[0]) != 1 || !e.valid() {
		return EnhancedCode{}, recoverable(KindEnhancedCode, 0)
	}

	return e, nil
}

func enhancedNumber(p string) (int, bool) {
	if p == "" || len(p) > 3 || (len(p) > 1 && p[0] == '0') {
		return 0, false
	}

	v := 0

	for i := range len(p) {
		if p[i] < '0' || p[i] > '9' {
			return 0, false
		}

		v = v*10 + int(p[i]-'0')
	}

	return v, true
}

// Reply is a single- or multi-line SMTP reply.
type Reply struct {
	Code int
	// Enhanced is written on every line when set (RFC 2034 §4). On read it
	// holds the first enhanced code found, if the caller asked for codes.
	Enhanced EnhancedCode
	// Lines holds the text of each line. On read the text is kept raw,
	// including any enhanced code prefix and 8-bit octets.
	Lines []string
	// EnhancedMismatch is set on read when an enhanced code's class differs
	// from the reply class or lines carry different enhanced codes. The
	// primary Code stays authoritative.
	EnhancedMismatch bool
}

// validReplyCode applies the RFC 5321 §4.2 grammar
// %x32-35 %x30-35 %x30-39 (200-559).
func validReplyCode(c int) bool {
	return c >= 200 && c <= 559 && (c/10)%10 <= 5
}

func validReplyText(s string) bool {
	for i := range len(s) {
		if c := s[i]; c != '\t' && (c < 0x20 || c > 0x7e) {
			return false
		}
	}

	return true
}

// RenderedLen returns the octets Encode writes for one line with this text,
// including CRLF, so callers can check a footer against the 512-octet limit
// (RFC 5321 §4.5.3.1.5) without re-implementing the encoder. last selects
// the final line, which has no separator when it carries no text.
func RenderedLen(enhanced EnhancedCode, text string, last bool) int {
	body := len(text)

	if !enhanced.IsZero() {
		body = len(enhanced.String())
		if text != "" {
			body += 1 + len(text)
		}
	}

	n := 3 + body + 2 // code, body, CRLF
	if !last || body > 0 {
		n++ // separator
	}

	return n
}

// Encode validates the reply and writes it. Nothing is written if the reply
// is invalid: a code outside the RFC 5321 §4.2 grammar, text other than
// printable ASCII and HT, a line longer than 512 octets, or an enhanced code
// that is malformed, used with a 3xx reply or of a different class than the
// reply. The caller omits the enhanced code for the greeting and for EHLO
// and HELO replies (RFC 2034 §4).
func (rp Reply) Encode(w io.Writer) (int64, error) {
	if !validReplyCode(rp.Code) {
		return 0, recoverable(KindReplyCode, 0)
	}

	if !rp.Enhanced.IsZero() && (!rp.Enhanced.valid() || rp.Enhanced.Class != rp.Code/100) {
		return 0, recoverable(KindEnhancedCode, 0)
	}

	lines := rp.Lines
	if len(lines) == 0 {
		lines = []string{""}
	}

	var buf bytes.Buffer

	code := strconv.Itoa(rp.Code)

	for i, text := range lines {
		if !validReplyText(text) {
			return 0, recoverable(KindReplyText, int64(i))
		}

		if RenderedLen(rp.Enhanced, text, i == len(lines)-1) > MaxReplyLine {
			return 0, recoverable(KindReplyTooLong, int64(i))
		}

		buf.WriteString(code)

		last := i == len(lines)-1

		body := text
		if !rp.Enhanced.IsZero() {
			body = rp.Enhanced.String()
			if text != "" {
				body += " " + text
			}
		}

		switch {
		case !last:
			buf.WriteByte('-')
		case body != "" || rp.Code == 334:
			// An empty challenge is "334" SP CRLF (RFC 4954 §4).
			buf.WriteByte(' ')
		}

		buf.WriteString(body)
		buf.WriteString("\r\n")
	}

	n, err := w.Write(buf.Bytes())
	if err != nil {
		return int64(n), writeFailure(err)
	}

	return int64(n), nil
}

// ReplyOptions bounds ReadReply.
type ReplyOptions struct {
	// MaxLine is the longest accepted reply line including CRLF. Zero
	// selects 2048 (remote servers sometimes exceed 512); smaller values
	// are raised to 512, the length every client must accept.
	MaxLine int
	// MaxLines bounds a multi-line reply. Zero selects 128.
	MaxLines int
	// Enhanced asks for enhanced status codes. Set it only when the server
	// advertised ENHANCEDSTATUSCODES, and not for the greeting or the
	// EHLO/HELO reply.
	Enhanced bool
}

// ReadReply reads one reply. Framing is strict: CRLF, three digits with a
// first digit of 2 to 5, separator "-", SP or end of line, and the same code
// on every line. Text is lenient: any octets except CR and LF are kept raw;
// unknown codes are accepted and interpreted by their first digit (RFC 5321
// §4.2.1).
//
// Every failure, including the end of input before the first octet and a
// read deadline, matches ErrReplySyncLost: the outcome of the command this
// reply answers is uncertain. ReadReply never returns a bare io.EOF.
func (r *Reader) ReadReply(o ReplyOptions) (Reply, error) {
	if r.data != nil {
		return Reply{}, replyFatal(KindReaderBusy, r.offset, nil)
	}

	switch {
	case o.MaxLine == 0:
		o.MaxLine = 2048
	case o.MaxLine < MaxReplyLine:
		o.MaxLine = MaxReplyLine
	}

	if o.MaxLines <= 0 {
		o.MaxLines = 128
	}

	var rp Reply

	for {
		start := r.offset

		line, err := r.ReadLine(o.MaxLine, 0)
		if err != nil {
			return Reply{}, asReplyError(err, r.offset)
		}

		code, sep, ok := replyPrefix(line)
		if !ok || (rp.Code != 0 && code != rp.Code) {
			return Reply{}, replyFatal(KindReplySyntax, start, nil)
		}

		if len(rp.Lines) == o.MaxLines {
			return Reply{}, replyFatal(KindReplyTooManyLines, start, nil)
		}

		rp.Code = code

		text := ""
		if len(line) > 4 {
			text = string(line[4:])
		}

		rp.Lines = append(rp.Lines, text)

		if o.Enhanced {
			rp.noteEnhanced(text)
		}

		if sep != '-' {
			return rp, nil
		}
	}
}

func asReplyError(err error, offset int64) error {
	var pe *ProtocolError
	if errors.As(err, &pe) {
		return replyFatal(pe.Kind, pe.Offset, pe.err)
	}

	if errors.Is(err, io.EOF) {
		return replyFatal(KindUnexpectedEOF, offset, io.ErrUnexpectedEOF)
	}

	return replyFatal(KindIO, offset, err)
}

// replyPrefix checks the code and separator of one reply line.
func replyPrefix(line []byte) (code int, sep byte, ok bool) {
	if len(line) < 3 {
		return 0, 0, false
	}

	for i := range 3 {
		if line[i] < '0' || line[i] > '9' {
			return 0, 0, false
		}
	}

	if line[0] < '2' || line[0] > '5' {
		return 0, 0, false
	}

	code = int(line[0]-'0')*100 + int(line[1]-'0')*10 + int(line[2]-'0')

	if len(line) == 3 {
		return code, ' ', true
	}

	if line[3] != ' ' && line[3] != '-' {
		return 0, 0, false
	}

	return code, line[3], true
}

// noteEnhanced parses an enhanced code at the start of a line's text, keeps
// the first one and flags inconsistencies. A missing code is not an error.
func (rp *Reply) noteEnhanced(text string) {
	class := rp.Code / 100
	if class == 3 {
		return
	}

	word, _, _ := strings.Cut(text, " ")

	e, err := ParseEnhanced(word)
	if err != nil {
		return
	}

	if e.Class != class {
		rp.EnhancedMismatch = true
	}

	switch {
	case rp.Enhanced.IsZero():
		rp.Enhanced = e
	case rp.Enhanced != e:
		rp.EnhancedMismatch = true
	}
}
