package smtp

import (
	"bufio"
	"errors"
	"fmt"
	"io"
)

// Limits from RFC 5321 §4.5.3.1 and RFC 4954 §4. Line limits include the
// terminating CRLF.
const (
	MaxCommandLine   = 512   // RFC 5321 §4.5.3.1.4
	MaxReplyLine     = 512   // RFC 5321 §4.5.3.1.5
	MaxTextLine      = 1000  // RFC 5321 §4.5.3.1.6, a minimum to accept
	MaxAuthLine      = 12288 // RFC 4954 §4
	MaxLocalPart     = 64    // RFC 5321 §4.5.3.1.1
	MaxDomain        = 255   // RFC 5321 §4.5.3.1.2
	MaxPath          = 256   // RFC 5321 §4.5.3.1.3, including brackets
	defaultReadAhead = 4096
)

// Reader owns the single read buffer of one connection. Commands, AUTH
// responses, DATA content and replies are all read through it, so read-ahead
// is never lost between them (RFC 2920 §3.2) and Buffered can tell a state
// machine whether a peer sent bytes before it was allowed to.
type Reader struct {
	br     *bufio.Reader
	offset int64
	// data is the DataReader that has not reached its terminator yet.
	// Lines and replies cannot be read while it is set.
	data *DataReader
}

// checkIdle refuses to read lines or replies while DATA content is
// unfinished: those bytes belong to the message, never to a command.
func (r *Reader) checkIdle() error {
	if r.data != nil {
		return fatal(KindReaderBusy, r.offset, nil)
	}

	return nil
}

// NewReader returns a Reader with a read buffer of size octets (a
// non-positive size selects 4096). Line limits do not depend on the buffer
// size.
func NewReader(r io.Reader, size int) *Reader {
	if size <= 0 {
		size = defaultReadAhead
	}

	return &Reader{br: bufio.NewReaderSize(r, size)}
}

// Buffered returns the number of octets read from the connection but not
// yet consumed. After a STARTTLS command line it must be zero; a server
// rejects and closes otherwise (RFC 3207 §4).
func (r *Reader) Buffered() int { return r.br.Buffered() }

// Offset returns the number of octets consumed so far.
func (r *Reader) Offset() int64 { return r.offset }

func (r *Reader) readByte() (byte, error) {
	b, err := r.br.ReadByte()
	if err == nil {
		r.offset++
	}

	return b, err
}

// readSome reads what is available, at least one octet, into p.
func (r *Reader) readSome(p []byte) (int, error) {
	n, err := r.br.Read(p)
	r.offset += int64(n)

	return n, err
}

// readFailure converts an error of the underlying reader. started reports
// whether part of the current unit was already read.
func (r *Reader) readFailure(err error, started bool) error {
	if errors.Is(err, io.EOF) {
		if !started {
			return io.EOF
		}

		return fatal(KindUnexpectedEOF, r.offset, io.ErrUnexpectedEOF)
	}

	return fatal(KindIO, r.offset, err)
}

// ReadLine reads one line terminated by CRLF and returns it without the
// CRLF. The returned slice is owned by the caller.
//
// max is the hard limit for the line including CRLF; the caller checks the
// limit of the parsed verb afterwards (CheckCommandLength). A longer line is
// discarded up to the next CRLF, consuming at most discard further octets;
// if the boundary is reached the error is a recoverable KindLineTooLong
// (reply 500, RFC 5321 §4.5.3.1.9). A bare LF, a CR not followed by LF, an
// exhausted discard budget or the end of input inside a line lose
// synchronization. io.EOF is returned only when the input ends before the
// first octet of a line.
func (r *Reader) ReadLine(maxLen, discard int) ([]byte, error) {
	if maxLen < 3 {
		panic(fmt.Sprintf("smtp: line limit %d too small", maxLen))
	}

	if err := r.checkIdle(); err != nil {
		return nil, err
	}

	var (
		line      []byte
		started   bool
		cr        bool
		overflow  bool
		discarded int
	)

	for {
		b, err := r.readByte()
		if err != nil {
			return nil, r.readFailure(err, started)
		}

		started = true

		if cr {
			if b != '\n' {
				return nil, fatal(KindBareCR, r.offset-2, nil)
			}

			if overflow {
				return nil, recoverable(KindLineTooLong, r.offset)
			}

			if line == nil {
				line = []byte{}
			}

			return line, nil
		}

		switch {
		case b == '\r':
			cr = true

			continue
		case b == '\n':
			return nil, fatal(KindBareLF, r.offset-1, nil)
		case overflow:
			discarded++
			if discarded > discard {
				return nil, fatal(KindDiscardExhausted, r.offset, nil)
			}
		case len(line) >= maxLen-2:
			overflow = true
			discarded = 1
			line = nil

			if discarded > discard {
				return nil, fatal(KindDiscardExhausted, r.offset, nil)
			}
		default:
			line = append(line, b)
		}
	}
}

// IsAuthCancel reports whether an AUTH response line is the cancellation
// "*" (RFC 4954 §4).
func IsAuthCancel(line []byte) bool { return len(line) == 1 && line[0] == '*' }
