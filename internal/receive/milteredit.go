package receive

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/receive/milter"
)

// maxMilterHeader bounds the header section a filter sees and edits;
// cleanup applies the configured header limits to the final message.
const maxMilterHeader = 1 << 20

// errHeaderTooLarge is a header section over maxMilterHeader: the
// client's doing, never a filter failure.
var errHeaderTooLarge = errors.New("milter: header section too large")

// headerField is one field of the header section as received.
type headerField struct {
	name string
	raw  []byte // the whole field with its folded lines and the last CRLF
}

// milterValue is the field value as Milter sends it: without the
// colon and, unless the filter negotiated the leading space, without
// one leading space; folded lines joined by LF, no last line end.
func (h headerField) milterValue(leadingSpace bool) string {
	// Obsolete syntax allows space before the colon (RFC 5322 §4.5).
	v := h.raw[bytes.IndexByte(h.raw, ':')+1:]
	v = bytes.TrimSuffix(v, []byte("\r\n"))

	if !leadingSpace {
		v = bytes.TrimPrefix(v, []byte(" "))
	}

	return strings.ReplaceAll(string(v), "\r\n", "\n")
}

// parseHeader reads the header section up to the empty line; without
// one the whole message is header. bodyAt is where the body starts.
func parseHeader(r io.ReaderAt, size int64) ([]headerField, int64, error) {
	br := bufio.NewReader(io.NewSectionReader(r, 0, min(size, maxMilterHeader+2)))

	var (
		fields []headerField
		at     int64
	)

	for {
		line, err := br.ReadBytes('\n')
		if len(line) == 0 && errors.Is(err, io.EOF) {
			if at < size {
				return nil, 0, errHeaderTooLarge
			}

			return fields, at, nil
		}

		if err != nil && !errors.Is(err, io.EOF) {
			return nil, 0, err
		}

		at += int64(len(line))

		switch {
		case bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")):
			return fields, at, nil
		case (line[0] == ' ' || line[0] == '\t') && len(fields) > 0:
			fields[len(fields)-1].raw = append(fields[len(fields)-1].raw, line...)
		default:
			i := bytes.IndexByte(line, ':')
			if i <= 0 {
				// Not a field: the rest is body, as cleanup treats it.
				return fields, at - int64(len(line)), nil
			}

			fields = append(fields, headerField{name: string(bytes.TrimRight(line[:i], " \t")), raw: append([]byte(nil), line...)})
		}

		if at > maxMilterHeader {
			return nil, 0, errHeaderTooLarge
		}
	}
}

// editedHeaders reports whether any change touches header fields, so
// the end_of_headers rules check the final fields again.
func editedHeaders(edits []milterEdits) bool {
	for _, e := range edits {
		if e.replace {
			return true
		}

		for _, m := range e.mods {
			if m.Kind != milter.ModReplBody {
				return true
			}
		}
	}

	return false
}

// applyEdits writes the message with every granted change, in list
// order, into a new spool file and replaces the old one. A change that
// would break the message is a contract error of its filter, and
// nothing is changed.
func (sp *spool) applyEdits(edits []milterEdits) error {
	fields, bodyAt, err := currentFields(sp.f, sp.n, edits)
	if err != nil {
		return err
	}

	body, exact := replacedBody(edits)

	f, err := os.CreateTemp(filepath.Dir(sp.f.Name()), "msg-*")
	if err != nil {
		return fmt.Errorf("spool: %w", err)
	}

	w := bufio.NewWriter(f)

	for _, h := range fields {
		_, _ = w.Write(h.raw)
	}

	// A message that is all header stays so.
	if bodyAt < sp.n || body != nil || endsHeader(sp, bodyAt) {
		_, _ = w.WriteString("\r\n")
	}

	if body == nil {
		_, err = io.Copy(w, io.NewSectionReader(sp.f, bodyAt, sp.n-bodyAt))
	} else {
		b := bytes.Join(body, nil)
		if !exact {
			b = crlf(b)
		}

		if len(b) > 0 && !bytes.HasSuffix(b, []byte("\r\n")) {
			b = append(b, '\r', '\n')
		}

		_, err = w.Write(b)
	}

	if err == nil {
		err = w.Flush()
	}

	if err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())

		return fmt.Errorf("spool: %w", err)
	}

	n, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())

		return fmt.Errorf("spool: %w", err)
	}

	sp.remove()
	sp.f, sp.n, sp.edited = f, n, true

	return nil
}

// currentFields is the header section with the pending changes applied,
// as the next MTA hook sees it.
func currentFields(r io.ReaderAt, size int64, edits []milterEdits) ([]headerField, int64, error) {
	fields, bodyAt, err := parseHeader(r, size)
	if err != nil {
		return nil, 0, err
	}

	for _, e := range edits {
		if e.replace {
			fields = slices.Clone(e.header)

			continue
		}

		for _, m := range e.mods {
			if m.Kind == milter.ModReplBody {
				continue
			}

			if fields, err = editHeader(fields, m); err != nil {
				return nil, 0, fmt.Errorf("milter %s: %w", e.filter, err)
			}
		}
	}

	return fields, bodyAt, nil
}

// replacedBody is the body of the last entry that replaced it, in the
// chunks it sent, or nil; exact reports one that is built already.
func replacedBody(edits []milterEdits) (body [][]byte, exact bool) {
	for _, e := range edits {
		var repl [][]byte

		for _, m := range e.mods {
			if m.Kind == milter.ModReplBody {
				repl = append(repl, m.Body)
			}
		}

		if e.body != nil {
			repl = [][]byte{e.body}
		}

		if repl != nil {
			body, exact = repl, e.body != nil
		}
	}

	return body, exact
}

// pendingBody reads the body as the entries before this one left it.
func pendingBody(r io.ReaderAt, size, bodyAt int64, edits []milterEdits) io.Reader {
	body, exact := replacedBody(edits)
	if body == nil {
		return io.NewSectionReader(r, bodyAt, size-bodyAt)
	}

	b := bytes.Join(body, nil)
	if !exact {
		b = crlf(b)
	}

	return bytes.NewReader(b)
}

// pendingMessage is the whole message with the pending changes.
func pendingMessage(r io.ReaderAt, size int64, edits []milterEdits) ([]byte, error) {
	if len(edits) == 0 {
		b := make([]byte, size)
		_, err := r.ReadAt(b, 0)

		return b, ignoreEOF(err)
	}

	fields, bodyAt, err := currentFields(r, size, edits)
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer

	for _, h := range fields {
		out.Write(h.raw)
	}

	out.WriteString("\r\n")

	_, err = out.ReadFrom(pendingBody(r, size, bodyAt, edits))

	return out.Bytes(), err
}

func ignoreEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return nil
	}

	return err
}

// editHeader applies one header change (libmilter smfi_addheader,
// smfi_insheader, smfi_chgheader).
func editHeader(fields []headerField, m milter.Modification) ([]headerField, error) {
	if !validFieldName(m.Name) || !validFieldValue(m.Value) {
		return nil, errors.New("invalid header change")
	}

	sep := ": "
	if m.Verbatim {
		sep = ":"
	}

	field := headerField{name: m.Name, raw: []byte(m.Name + sep + strings.ReplaceAll(m.Value, "\n", "\r\n") + "\r\n")}

	switch m.Kind {
	case milter.ModAddHeader:
		return append(fields, field), nil
	case milter.ModInsHeader:
		// libmilter counts positions in the MTA's header list, which
		// starts with its own Received field: 0 is above it, 1 below
		// it. The spool has none yet (cleanup adds it on top), so 0 and
		// 1 are the top of the spooled header.
		i := min(max(int(m.Index)-1, 0), len(fields))

		return append(fields[:i:i], append([]headerField{field}, fields[i:]...)...), nil
	case milter.ModChgHeader:
		n := uint32(0)

		for i, h := range fields {
			if !strings.EqualFold(h.name, m.Name) {
				continue
			}

			if n++; n != max(m.Index, 1) {
				continue
			}

			if m.Value == "" {
				return append(fields[:i:i], fields[i+1:]...), nil
			}

			fields[i] = field

			return fields, nil
		}

		if m.Value != "" {
			return append(fields, field), nil
		}

		return fields, nil
	default:
		return nil, fmt.Errorf("modification %q", m.Kind)
	}
}

// validFieldName is an RFC 5322 §3.6.8 field name.
func validFieldName(n string) bool {
	if n == "" || len(n) > 76 {
		return false
	}

	for i := range len(n) {
		if c := n[i]; c < 33 || c > 126 || c == ':' {
			return false
		}
	}

	return true
}

// validFieldValue allows folded lines (LF followed by space or tab)
// without NUL, bare CR or overlong lines.
func validFieldValue(v string) bool {
	for i, line := range strings.Split(v, "\n") {
		if len(line) > 900 || strings.ContainsAny(line, "\r\x00") {
			return false
		}

		if i > 0 && (line == "" || (line[0] != ' ' && line[0] != '\t')) {
			return false
		}
	}

	return true
}

// crlf turns bare LF into CRLF.
func crlf(b []byte) []byte {
	var out bytes.Buffer

	for i, c := range b {
		if c == '\n' && (i == 0 || b[i-1] != '\r') {
			out.WriteByte('\r')
		}

		out.WriteByte(c)
	}

	return out.Bytes()
}
