package smtp

import (
	"errors"
	"fmt"
)

// Kind classifies a protocol error.
type Kind int

// Error kinds. The numeric values are not stable; compare with the
// constants.
const (
	KindUnknown Kind = iota
	// Framing.
	KindBareLF
	KindBareCR
	KindLineTooLong
	KindDiscardExhausted
	KindUnexpectedEOF
	KindIO
	KindReaderBusy
	// Replies (client side).
	KindReplySyntax
	KindReplyTooLong
	KindReplyTooManyLines
	KindReplyText
	KindReplyCode
	KindEnhancedCode
	// DATA content.
	KindMessageTooLarge
	KindDataLineTooLong
	KindMissingFinalCRLF
	// Commands and addresses.
	KindSyntax
	KindUnexpectedArgument
	KindNullPathNotAllowed
	KindLocalPartTooLong
	KindDomainTooLong
	KindPathTooLong
	KindDuplicateParameter
	KindSMTPUTF8Required
	KindSMTPUTF8NotOffered
	KindNonASCII
)

var kindNames = map[Kind]string{
	KindBareLF:             "bare LF",
	KindBareCR:             "bare CR",
	KindLineTooLong:        "line too long",
	KindDiscardExhausted:   "discard budget exhausted",
	KindUnexpectedEOF:      "unexpected end of input",
	KindIO:                 "I/O failure",
	KindReaderBusy:         "read while DATA is unfinished",
	KindReplySyntax:        "reply syntax",
	KindReplyTooLong:       "reply line too long",
	KindReplyTooManyLines:  "too many reply lines",
	KindReplyText:          "invalid reply text",
	KindReplyCode:          "invalid reply code",
	KindEnhancedCode:       "invalid enhanced status code",
	KindMessageTooLarge:    "message too large",
	KindDataLineTooLong:    "message line too long",
	KindMissingFinalCRLF:   "content does not end with CRLF",
	KindSyntax:             "syntax error",
	KindUnexpectedArgument: "unexpected argument",
	KindNullPathNotAllowed: "null path not allowed",
	KindLocalPartTooLong:   "local part too long",
	KindDomainTooLong:      "domain too long",
	KindPathTooLong:        "path too long",
	KindDuplicateParameter: "duplicate parameter",
	KindSMTPUTF8Required:   "SMTPUTF8 parameter required",
	KindSMTPUTF8NotOffered: "SMTPUTF8 not offered",
	KindNonASCII:           "non-ASCII octet",
}

func (k Kind) String() string {
	if s, ok := kindNames[k]; ok {
		return s
	}

	return fmt.Sprintf("kind %d", int(k))
}

var (
	// ErrSyncLost matches every error after which the framing of the
	// connection can no longer be trusted. The caller must close the
	// connection without reading further commands or replies.
	ErrSyncLost = errors.New("smtp: synchronization lost")
	// ErrReplySyncLost matches a client-side reply that could not be framed.
	// An outcome that depended on this reply is uncertain.
	ErrReplySyncLost = errors.New("smtp: reply synchronization lost")
)

// ProtocolError describes a protocol violation. It never contains input
// octets, because any line may carry AUTH data or message content: only the
// kind and the octet offset are reported.
type ProtocolError struct {
	Kind Kind
	// Offset locates the violation. Its unit depends on the source: octets
	// consumed from the Reader for framing and reply errors, counted
	// content octets for DATA content errors, and the position in the
	// argument for parser and encoder errors.
	Offset int64
	fatal  bool
	reply  bool
	err    error
}

// Fatal reports that synchronization is lost.
func (e *ProtocolError) Fatal() bool { return e.fatal }

func (e *ProtocolError) Error() string {
	s := fmt.Sprintf("smtp: %s at octet %d", e.Kind, e.Offset)
	if e.err != nil {
		s += ": " + e.err.Error()
	}

	return s
}

// Is matches ErrSyncLost for fatal errors and ErrReplySyncLost for fatal
// reply errors.
func (e *ProtocolError) Is(target error) bool {
	switch target {
	case ErrSyncLost:
		return e.fatal
	case ErrReplySyncLost:
		return e.fatal && e.reply
	}

	return false
}

// Unwrap returns the underlying I/O error, if any.
func (e *ProtocolError) Unwrap() error { return e.err }

func fatal(kind Kind, offset int64, err error) *ProtocolError {
	return &ProtocolError{Kind: kind, Offset: offset, fatal: true, err: err}
}

// replyFatal marks a client-side reply failure: the outcome of the command
// it answers is uncertain.
func replyFatal(kind Kind, offset int64, err error) *ProtocolError {
	return &ProtocolError{Kind: kind, Offset: offset, fatal: true, reply: true, err: err}
}

// writeFailure wraps an error of the underlying writer. The peer may have
// received part of the output, so synchronization is lost.
func writeFailure(err error) error {
	return fatal(KindIO, 0, err)
}

func recoverable(kind Kind, offset int64) *ProtocolError {
	return &ProtocolError{Kind: kind, Offset: offset}
}

// KindOf returns the kind of a *ProtocolError in err's chain, or
// KindUnknown.
func KindOf(err error) Kind {
	var pe *ProtocolError
	if errors.As(err, &pe) {
		return pe.Kind
	}

	return KindUnknown
}
