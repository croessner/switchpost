package smtp

import "io"

// DataWriter sends message content after a 354 reply (client side). The
// content must already use canonical CRLF line endings: the writer applies
// dot transparency once (RFC 5321 §4.5.2) and never repairs input.
//
// A bare LF, a bare CR or content that does not end with CRLF makes the
// writer fail permanently with an error matching ErrSyncLost, and Close
// then writes no terminator. Complete checks the final CRLF without
// writing, so a caller can find it before it records a handoff risk. Some
// content may already have been sent, so the caller must close the
// connection; the message was certainly not handed off.
type DataWriter struct {
	w      io.Writer
	bol    bool
	prevCR bool
	n      int64
	err    error
	closed bool
	// chunked content goes in BDAT chunks (RFC 3030): the same checks,
	// but no transparency and another end.
	chunked bool
}

// NewDataWriter returns a writer for message content.
func NewDataWriter(w io.Writer) *DataWriter { return &DataWriter{w: w, bol: true} }

// N returns the content octets accepted so far, before transparency.
func (d *DataWriter) N() int64 { return d.n }

// Write validates p completely, applies transparency and writes it. On a
// framing error nothing of p is written and the writer stays failed.
func (d *DataWriter) Write(p []byte) (int, error) {
	if d.err != nil {
		return 0, d.err
	}

	if d.closed {
		return 0, io.ErrClosedPipe
	}

	out := make([]byte, 0, len(p)+len(p)/64+1)
	bol, prevCR := d.bol, d.prevCR

	for i, b := range p {
		switch {
		case prevCR && b != '\n':
			return 0, d.fail(KindBareCR, d.n+int64(i))
		case b == '\n' && !prevCR:
			return 0, d.fail(KindBareLF, d.n+int64(i))
		}

		if bol && b == '.' && !d.chunked {
			out = append(out, '.')
		}

		out = append(out, b)
		bol = prevCR && b == '\n'
		prevCR = b == '\r'
	}

	if _, err := d.w.Write(out); err != nil {
		d.err = writeFailure(err)

		return 0, d.err
	}

	d.bol, d.prevCR = bol, prevCR
	d.n += int64(len(p))

	return len(p), nil
}

// Close writes the terminator ".CRLF", or an empty last chunk, if the content is empty or ends with
// CRLF. Otherwise it fails and writes nothing.
func (d *DataWriter) Close() error {
	if d.err != nil {
		return d.err
	}

	if d.closed {
		return nil
	}

	if !d.bol {
		return d.fail(KindMissingFinalCRLF, d.n)
	}

	d.closed = true

	end := ".\r\n"
	if d.chunked {
		end = lastChunk
	}

	if _, err := io.WriteString(d.w, end); err != nil {
		d.err = writeFailure(err)

		return d.err
	}

	return nil
}

// Complete reports whether the content so far can be terminated: it is
// empty or ends with CRLF. It writes nothing; a failure is the error Close
// would return.
func (d *DataWriter) Complete() error {
	if d.err != nil {
		return d.err
	}

	if !d.bol {
		return d.fail(KindMissingFinalCRLF, d.n)
	}

	return nil
}

func (d *DataWriter) fail(kind Kind, offset int64) error {
	d.err = fatal(kind, offset, nil)

	return d.err
}
