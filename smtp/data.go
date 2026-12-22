package smtp

import (
	"errors"
	"fmt"
	"io"
)

// contentScanner accounts for message content independently of its
// framing, so DATA and BDAT share one implementation. It
// counts octets, measures lines and detects bare CR and bare LF across
// arbitrary chunk boundaries.
type contentScanner struct {
	maxSize int64
	maxLine int // including CRLF; 0 = no limit

	n       int64
	lineLen int
	longest int
	prevCR  bool

	errKind   Kind
	errOffset int64
}

func (s *contentScanner) fail(kind Kind) {
	if s.errKind == KindUnknown {
		s.errKind = kind
		s.errOffset = s.n
	}
}

// feed accounts for one content octet.
func (s *contentScanner) feed(b byte) {
	if s.prevCR && b != '\n' {
		s.fail(KindBareCR)
	}

	s.n++
	s.lineLen++

	if s.maxLine > 0 && s.lineLen > s.maxLine {
		s.fail(KindDataLineTooLong)
	}

	if s.n > s.maxSize {
		s.fail(KindMessageTooLarge)
	}

	switch b {
	case '\n':
		if !s.prevCR {
			s.fail(KindBareLF)
		}

		s.endLine()
	case '\r':
		// Decided by the next octet.
	}

	s.prevCR = b == '\r'
}

func (s *contentScanner) endLine() {
	s.longest = max(s.longest, s.lineLen)

	if s.maxLine > 0 && s.lineLen > s.maxLine {
		s.fail(KindDataLineTooLong)
	}

	s.lineLen = 0
}

// finish ends the content. A trailing CR without LF is a bare CR; a final
// unterminated line is measured.
func (s *contentScanner) finish() {
	if s.prevCR {
		s.fail(KindBareCR)
	}

	if s.lineLen > 0 {
		s.endLine()
	}
}

// DataOptions bounds a DataReader.
type DataOptions struct {
	// MaxSize is the largest accepted message in octets, counted after
	// dot removal including the CRLF before the terminator and excluding
	// the terminating ".CRLF". It applies without a SIZE declaration.
	// Required (> 0).
	MaxSize int64
	// MaxLineLength caps a content line including CRLF and excluding a
	// stuffed dot. Zero disables the cap. RFC 5321 §4.5.3.1.6 (1000
	// octets) is a minimum a receiver must accept, not a ceiling.
	MaxLineLength int
	// DiscardBudget bounds the content octets accounted after the first
	// content error while looking for the genuine terminator (stuffed dots,
	// at most one per line, are not counted). When it is exhausted the
	// caller may send one final reply and must close the connection.
	DiscardBudget int64
}

type dataState int

const (
	dataBOL   dataState = iota // at the start of a line
	dataMid                    // inside a line
	dataDot                    // read "." at the start of a line
	dataDotCR                  // read ".\r" at the start of a line
	dataDone
	dataFailed
)

// DataReader returns the message content sent after a 354 reply. Only
// CRLF "." CRLF at a line boundary ends it; the 354 reply is the first line
// boundary, so "." CRLF alone is an empty message. One leading dot is
// removed from each line (RFC 5321 §4.5.2).
//
// Read returns io.EOF only after the terminator was consumed and no content
// error occurred. A bare LF, a bare CR, an oversized message or an overlong
// line is a recoverable content error: the reader keeps consuming to the
// genuine terminator (nothing ends at LF "." LF or similar sequences), then
// returns the first error with Terminated true; the caller replies and the
// session continues. Content returned before an error must be discarded.
// An exhausted discard budget, the end of input or an I/O error loses
// synchronization. Errors are sticky. The reader never consumes an octet
// past the terminator.
type DataReader struct {
	r       *Reader
	opts    DataOptions
	scan    contentScanner
	state   dataState
	err     error
	discard int64
}

// DataReader starts reading message content. While the returned reader has
// not reached its terminator, ReadLine and ReadReply fail without consuming
// input. Invalid options are a programming error and panic.
func (r *Reader) DataReader(o DataOptions) (*DataReader, error) {
	if o.MaxSize <= 0 || o.MaxLineLength < 0 || o.DiscardBudget < 0 {
		panic(fmt.Sprintf("smtp: invalid DATA options %+v", o))
	}

	if err := r.checkIdle(); err != nil {
		return nil, err
	}

	d := &DataReader{r: r, opts: o, scan: contentScanner{maxSize: o.MaxSize, maxLine: o.MaxLineLength}}
	r.data = d

	return d, nil
}

// N returns the counted content octets so far, also after an error.
func (d *DataReader) N() int64 { return d.scan.n }

// Longest returns the longest content line seen, including CRLF.
func (d *DataReader) Longest() int { return d.scan.longest }

func (d *DataReader) final() bool { return true }

// ContentError returns the kind of the first content error, also when the
// discard budget ran out afterwards, or KindUnknown.
func (d *DataReader) ContentError() Kind { return d.scan.errKind }

// Terminated reports whether the genuine terminator was consumed.
func (d *DataReader) Terminated() bool { return d.state == dataDone }

// drain reads to the terminator: DATA has no earlier reply boundary.
func (d *DataReader) drain(b *body) { _, _ = io.Copy(io.Discard, b) }

// Read implements io.Reader.
func (d *DataReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	if d.err != nil {
		return 0, d.err
	}

	n := 0

	for n < len(p) && d.err == nil {
		// Return available content instead of waiting for a full buffer,
		// so a slow honest sender shows progress.
		if n > 0 && d.r.Buffered() == 0 {
			break
		}

		b, err := d.r.readByte()
		if err != nil {
			d.failSync(d.r.readFailure(err, true))

			break
		}

		n += d.step(b, p[n:])
	}

	if n > 0 {
		return n, nil
	}

	return 0, d.err
}

// step processes one raw octet and writes at most one delivered content
// octet to out, which has room for at least one.
func (d *DataReader) step(b byte, out []byte) int {
	switch d.state {
	case dataBOL:
		if b == '.' {
			d.state = dataDot

			return 0
		}

		return d.content(b, out)
	case dataDot:
		if b == '\r' {
			d.state = dataDotCR

			return 0
		}

		// The dot was transparency; drop it.
		return d.content(b, out)
	case dataDotCR:
		if b == '\n' {
			d.terminate()

			return 0
		}

		// ".\r" followed by something else: the dot was transparency and
		// the CR is content. b is not LF, so the CR is bare and b is
		// accounted in discard mode: it is never delivered.
		k := d.content('\r', out)
		d.content(b, nil)

		return k
	default:
		return d.content(b, out)
	}
}

// content accounts for one content octet and delivers it unless the reader
// is discarding after an error.
func (d *DataReader) content(b byte, out []byte) int {
	prevCR := d.scan.prevCR
	d.scan.feed(b)

	if b == '\n' && prevCR {
		d.state = dataBOL
	} else {
		d.state = dataMid
	}

	if d.scan.errKind != KindUnknown {
		d.discard++
		if d.discard > d.opts.DiscardBudget {
			d.failSync(fatal(KindDiscardExhausted, d.r.offset, nil))
		}

		return 0
	}

	if len(out) == 0 {
		panic("smtp: content octet without room") // unreachable, see step
	}

	out[0] = b

	return 1
}

func (d *DataReader) terminate() {
	d.scan.finish()
	d.state = dataDone
	d.r.data = nil

	if d.scan.errKind != KindUnknown {
		d.err = recoverable(d.scan.errKind, d.scan.errOffset)

		return
	}

	d.err = io.EOF
}

func (d *DataReader) failSync(err error) {
	if errors.Is(err, io.EOF) {
		err = fatal(KindUnexpectedEOF, d.r.offset, io.ErrUnexpectedEOF)
	}

	d.state = dataFailed
	d.err = err
}
