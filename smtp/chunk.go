package smtp

import (
	"errors"
	"io"
	"math"
	"strconv"
	"strings"
)

// ErrAbandoned is what Handler.Data reads when the client ends a message
// sent with BDAT before its last chunk, by RSET, QUIT or a new hello.
// Nothing may be published; the session answers the command itself.
var ErrAbandoned = errors.New("smtp: message abandoned before its last chunk")

// content is the source of a message: DATA or BDAT framing.
type content interface {
	io.Reader
	// N is the counted octets, ContentError the kind of the first content
	// error or KindUnknown.
	N() int64
	ContentError() Kind
	// Terminated: the framing is in step and the next octet is a command.
	Terminated() bool
	// drain skips what the client still sends of its current unit.
	drain(b *body)
	// final reports that the outcome ends the message: LMTP answers it for
	// every recipient, and a refused chunk before the last one once.
	final() bool
}

// ParseBdat parses the argument of a BDAT command (RFC 3030 §2): the size of
// the chunk and whether it is the last one.
func ParseBdat(cmd Command) (size int64, last bool, err error) {
	f := strings.Split(cmd.Arg, " ")
	if !cmd.HasArg || len(f) > 2 || len(f) == 2 && !strings.EqualFold(f[1], "LAST") || f[0] == "" || len(f[0]) > 20 {
		return 0, false, recoverable(KindSyntax, int64(len(cmd.Verb)))
	}

	for _, c := range f[0] {
		if c < '0' || c > '9' {
			return 0, false, recoverable(KindSyntax, int64(len(cmd.Verb)))
		}
	}

	size, convErr := strconv.ParseInt(f[0], 10, 64)
	if convErr != nil || size == math.MaxInt64 {
		return 0, false, recoverable(KindSyntax, int64(len(cmd.Verb)))
	}

	return size, len(f) == 2, nil
}

// chunkSource reads a message sent with BDAT. Between two chunks it answers
// the first and reads the next command, so that a handler sees one message.
// The counters and the line checks go on across chunk boundaries.
type chunkSource struct {
	s    *session
	scan contentScanner
	// size and left are the announced and the unread octets of the current
	// chunk.
	size, left int64
	last       bool
	// tail completes a last line without CRLF.
	tail []byte
	err  error // sticky
	// synced is false once the position in the input is lost.
	synced bool
	// next is the command that abandoned the message.
	next *Command
}

func newChunkSource(s *session, size int64, last bool) *chunkSource {
	return &chunkSource{s: s, scan: contentScanner{maxSize: s.cfg.MaxMessageBytes, maxLine: s.cfg.MaxDataLine}, size: size, left: size, last: last, synced: true}
}

func (c *chunkSource) N() int64           { return c.scan.n }
func (c *chunkSource) ContentError() Kind { return c.scan.errKind }
func (c *chunkSource) Terminated() bool   { return c.synced && c.left == 0 && (c.last || c.err != nil) }

func (c *chunkSource) final() bool { return c.last }

// drain skips the rest of the current chunk only: a refusal is answered at
// its end, not after the client sent all the others.
func (c *chunkSource) drain(*body) {
	if err := c.s.skip(c.left); err != nil {
		c.lose(err)
	}

	c.left = 0
}

// lose ends the message and the session. The end of the input between two
// chunks is a clean one for commands, but it must never read as the end of
// the message.
func (c *chunkSource) lose(err error) {
	if errors.Is(err, io.EOF) {
		err = fatal(KindUnexpectedEOF, c.s.r.offset, io.ErrUnexpectedEOF)
	}

	c.err, c.synced = err, false
}

// Read implements io.Reader.
func (c *chunkSource) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	for {
		switch {
		case len(c.tail) > 0:
			n := copy(p, c.tail)
			c.tail = c.tail[n:]

			return n, nil
		case c.err != nil:
			return 0, c.err
		case c.left > 0:
			if n := c.chunk(p); n > 0 {
				return n, nil
			}
		case c.last:
			c.finish()
		default:
			c.between()

			if c.err == nil {
				// The caller checks the rate before it waits again, so empty
				// chunks do not evade it.
				return 0, nil
			}
		}
	}
}

// chunk reads available octets of the current chunk; 0 when an error ended
// the message.
func (c *chunkSource) chunk(p []byte) int {
	n, err := c.s.r.readSome(p[:min(int64(len(p)), c.left)])
	c.left -= int64(n)

	for _, b := range p[:n] {
		c.scan.feed(b)
	}

	switch {
	case c.scan.errKind != KindUnknown:
		c.fail()

		return 0
	case err != nil:
		c.lose(c.s.r.readFailure(err, true))
	}

	return n
}

// fail ends the message at a content error, behind its chunk.
func (c *chunkSource) fail() {
	c.err = recoverable(c.scan.errKind, c.scan.errOffset)

	if err := c.s.skip(c.left); err != nil {
		c.lose(err)
	}

	c.left = 0
}

// finish ends the content. A last line without CRLF gets one: DATA cannot
// carry it otherwise, and signatures count it as present (RFC 6376 §3.4.3).
func (c *chunkSource) finish() {
	open := c.scan.lineLen > 0
	if open {
		c.scan.feed('\r')
		c.scan.feed('\n')
	}

	c.scan.finish()

	if c.scan.errKind != KindUnknown {
		c.err = recoverable(c.scan.errKind, c.scan.errOffset)

		return
	}

	c.err = io.EOF

	if open {
		c.tail = []byte("\r\n")
	}
}

// between answers the finished chunk and reads commands up to the next one.
func (c *chunkSource) between() {
	s := c.s

	if s.cfg.ForbidUnauthPipelining && s.cfg.NoPipelining && s.r.Buffered() > 0 {
		c.lose(s.closeWith(replyPipelining, ErrUnauthPipeline))

		return
	}

	err := s.send(Reply{Code: 250, Enhanced: EnhancedCode{2, 0, 0}, Lines: []string{strconv.FormatInt(c.size, 10) + " octets received"}})
	for err == nil {
		var (
			cmd Command
			ok  bool
		)

		if cmd, ok, err = s.command(); err != nil || !ok {
			continue
		}

		switch cmd.Verb {
		case "BDAT":
			size, last, perr := ParseBdat(cmd)
			if perr != nil {
				c.lose(s.closeWith(replyUnavailable, ErrPipelinedData))

				return
			}

			c.size, c.left, c.last = size, size, last

			return
		case "RSET", "QUIT", "EHLO", "HELO", "LHLO":
			if s.endsMessage(cmd) {
				c.next, c.err = &cmd, ErrAbandoned

				return
			}

			err = s.dispatch(cmd) // refused, and the message goes on
		case "NOOP":
			err = s.idleReply(replyOK)
		case "VRFY", "HELP":
			err = s.cmdInfo(cmd)
		default:
			// MAIL, RCPT and DATA too: the message has begun.
			err = s.refuse(replySequence, true)
		}
	}

	c.lose(err)
}

// endsMessage reports a well-formed RSET, QUIT or hello.
func (s *session) endsMessage(cmd Command) bool {
	if cmd.Verb == "RSET" || cmd.Verb == "QUIT" {
		return NoArgument(cmd) == nil
	}

	return s.validHello(cmd)
}

// abandon answers the command that ended a message between two chunks. A
// hello the handler refuses leaves the transaction open, but its content is
// gone: only RSET or a new transaction can carry a message again.
func (s *session) abandon(cmd Command) error {
	err := s.dispatch(cmd)
	s.contentLost = s.inMail

	return err
}

// skip reads n octets of a refused chunk, at most DataDiscard of them.
func (s *session) skip(n int64) error {
	if n > s.cfg.DataDiscard {
		return fatal(KindDiscardExhausted, s.r.offset, nil)
	}

	buf := make([]byte, min(n, 32<<10))

	for n > 0 {
		k, err := s.r.readSome(buf[:min(int64(len(buf)), n)])
		n -= int64(k)

		if err != nil {
			return s.r.readFailure(err, true)
		}
	}

	return nil
}

// cmdBdat starts a message with its first chunk. Every refusal is sent
// behind the chunk, whose octets are never commands (RFC 3030 §2).
func (s *session) cmdBdat(cmd Command) error {
	if !s.cfg.Chunking || !s.extended {
		// Without the offer the octets that follow cannot be told apart
		// from commands; never interpret them.
		return s.closeWith(replyUnavailable, ErrPipelinedData)
	}

	size, last, err := ParseBdat(cmd)
	if err != nil {
		return s.closeWith(replyUnavailable, ErrPipelinedData)
	}

	switch {
	case s.needsTLS("BDAT"):
		return s.refuseChunk(size, replyTLSRequired)
	case !s.inMail || s.rcpts == 0 || s.contentLost:
		// Also a chunk pipelined behind a refused one.
		return s.refuseChunk(size, replySequence)
	}

	rp, err := s.call(func() Reply { return s.h.DataStart(s.ctx) })
	if err != nil {
		return err
	}

	if !validClass(rp, true) {
		return s.closeWith(replyUnavailable, ErrHandlerReply)
	}

	if rp.Code != 0 && rp.Code != 354 {
		n := 1
		if s.cfg.LMTP && last {
			n = s.rcpts
		}

		s.endTransaction()

		return s.refuseChunk(size, repeat(rp, n)...)
	}

	return s.receive(newChunkSource(s, size, last))
}

// refuseChunk skips a chunk and answers it. A chunk too large to skip ends
// the session after the reply.
func (s *session) refuseChunk(size int64, replies ...Reply) error {
	if err := s.readDeadline(s.cfg.DataTimeout); err != nil {
		return s.readError(err)
	}

	if err := s.skip(size); err != nil {
		if KindOf(err) != KindDiscardExhausted {
			return s.readError(err)
		}

		for _, rp := range replies {
			if err := s.send(rp); err != nil {
				return err
			}
		}

		return s.closeNow(ErrSessionLimit)
	}

	if len(replies) > 1 {
		return s.sendSet(replies)
	}

	return s.refuse(replies[0], true)
}
