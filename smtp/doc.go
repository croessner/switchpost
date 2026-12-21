// Package smtp is SwitchPost's independent SMTP and LMTP wire library.
//
// It depends only on the Go standard library and works on io.Reader and
// io.Writer, so it can be tested with recorded byte dialogues. It contains
// the codecs, the server session (ServerConfig.Serve) and the client
// transaction (ClientConfig.Send).
//
// # One reader per connection
//
// A connection has exactly one Reader, which owns the read buffer: command
// lines, AUTH responses, DATA content and replies are all read through it,
// so read-ahead is never lost and pipelined bytes stay visible (Buffered).
// After a STARTTLS command line Buffered must be zero; a new Reader is
// created over the TLS connection. While a DataReader has not reached its
// terminator, ReadLine and ReadReply refuse to read.
//
// # Errors
//
// Errors are *ProtocolError values that carry a kind and an offset, never
// input octets: any line may hold AUTH data or message content. Two
// exceptions: ReadLine returns a bare io.EOF when the input ends cleanly
// before the first octet of a line (the peer closed between commands), and
// invalid limits or options passed by the caller are programming errors
// that panic.
//
//   - ErrSyncLost matches every error after which framing cannot be
//     trusted: a bare LF or bare CR in a command, AUTH or reply line, an
//     exhausted discard budget, the end of input inside a unit, any read or
//     write failure, or a framing error while sending DATA. The caller
//     closes the connection without reading further commands or replies.
//   - ErrReplySyncLost additionally matches every ReadReply failure,
//     including the end of input before the first octet: the outcome of
//     the command the reply answers is uncertain.
//   - Every other error is recoverable: the genuine boundary has been
//     consumed and the caller replies (an over-long command line, a DATA
//     content error, a syntax error).
//
// # DATA
//
// Only CRLF "." CRLF at a line boundary ends DATA. Dot transparency is
// removed once on input and applied once on output. A bare LF or bare CR
// inside DATA is a content error: the reader consumes to the genuine
// terminator within a budget and then reports it, so no smuggled command
// is ever read as a command. Content accounting (size, line length, bare
// line endings) is separate from the DATA framing so BDAT can share it.
//
// # Server session
//
// ServerConfig.Serve owns the wire of one SMTP or LMTP session: greeting,
// command sequence, PIPELINING reply batching (replies are flushed when the
// input buffer is empty and at group ends, RFC 2920 §3), limits, error and
// non-progress budgets and deadlines. A Handler only decides. Octets sent
// before the greeting (with GreetingDelay), after DATA before 354, or after
// an unadvertised BDAT end the session with 421 and are never executed.
// After DATA the handler's outcome is sent only when it is definite: a
// handler panic, Close, or a positive reply without the complete content
// closes the session without a reply, so a message that may have been
// published is never refused.
//
// # Client transaction
//
// ClientConfig.Send runs greeting, EHLO (HELO after 500 or 502; LHLO for
// LMTP), MAIL and RCPT pipelined as one group when offered, DATA only after
// at least one accepted RCPT, the content and QUIT. Hooks.BeforeFinalDot
// runs after the content is flushed and before the terminator, so the
// caller can record the handoff risk or abort. Recipients are uncertain
// only when the terminator was sent and no reply decided them; a failure
// before it is temporary, except malformed content (a bare LF or CR, no
// final CRLF), which is a local permanent refusal found before the hook.
// Cancellation interrupts only before the terminator; decide by the
// per-recipient outcome, since Err may match more than one sentinel.
//
// # Addresses
//
// ParseCommand refuses 8-bit octets except in MAIL and RCPT arguments.
// Those are parsed strictly by RFC 5321 §4.1.2 with the RFC 6531
// extensions; non-ASCII where SMTPUTF8 does not apply is reported as
// KindNonASCII, distinct from a syntax error. Local parts and domains keep
// their wire form so relaying never rewrites an address. Client encoders
// re-parse what they render and write nothing on error.
package smtp
