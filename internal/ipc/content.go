package ipc

import (
	"errors"
	"io"
)

// ErrInterrupted reports content closed by a control frame other than the
// expected end frame; ContentReader.Last returns that frame.
var ErrInterrupted = errors.New("ipc: content interrupted")

// ContentReader reads content frames until a control frame closes them.
// Content ends only with the expected end frame: the reader then returns
// io.EOF. A connection failure is never the end of content.
type ContentReader struct {
	c     *Conn
	endOp string
	buf   []byte
	last  *Message
	err   error
}

// Content returns a reader for content closed by a control frame with op
// endOp.
func (c *Conn) Content(endOp string) *ContentReader {
	return &ContentReader{c: c, endOp: endOp}
}

func (r *ContentReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		if r.err != nil {
			return 0, r.err
		}

		r.next()
	}

	n := copy(p, r.buf)
	r.buf = r.buf[n:]

	return n, nil
}

func (r *ContentReader) next() {
	t, p, err := r.c.ReadFrame()
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}

		r.err = err

		return
	}

	if t == FrameContent {
		r.buf = p

		return
	}

	m, err := ParseMessage(p)
	if err != nil {
		r.err = err

		return
	}

	r.last = &m

	if m.Op == r.endOp {
		r.err = io.EOF
	} else {
		r.err = ErrInterrupted
	}
}

// Last returns the control frame that closed the content, if any.
func (r *ContentReader) Last() (Message, bool) {
	if r.last == nil {
		return Message{}, false
	}

	return *r.last, true
}

// Drain discards the rest of the content and returns the reason it ended:
// nil for the end frame.
func (r *ContentReader) Drain() error {
	_, err := io.Copy(io.Discard, r)

	return err
}
