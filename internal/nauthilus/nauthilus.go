// Package nauthilus checks SMTP AUTH credentials with Nauthilus: PLAIN and
// LOGIN passwords with nauthilus.auth.v1.AuthService/Authenticate over
// gRPC and TLS, XOAUTH2 and OAUTHBEARER bearer tokens with OAuth 2.0 token
// introspection (RFC 7662). A check yields a Verdict: OK with the stable
// account ID, Invalid, or Unavailable. Submitted secrets, service
// credentials and Nauthilus status messages never appear in a Verdict or
// an error.
package nauthilus

import (
	"io"
	"strings"
	"unicode/utf8"

	"google.golang.org/grpc/grpclog"
)

// gRPC's own logger would print peer and transport details to stderr;
// the receive role logs bounded causes instead.
func init() {
	grpclog.SetLoggerV2(grpclog.NewLoggerV2(io.Discard, io.Discard, io.Discard))
}

// Result is the outcome of one check.
type Result int

const (
	// Unavailable means the check could not decide (454 4.7.0).
	Unavailable Result = iota
	// OK means the credentials are valid; Verdict.Account is set.
	OK
	// Invalid means the credentials were refused (535 5.7.8).
	Invalid
)

// Verdict is the outcome of one check. Cause is a short, fixed word for
// logs and metrics; it never carries submitted or remote text.
type Verdict struct {
	Result  Result
	Account string
	Cause   string
}

// Causes of a Verdict.
const (
	CauseOK              = "ok"
	CauseRefused         = "refused"
	CauseTempFail        = "tempfail"
	CauseUnavailable     = "unavailable"
	CauseTimeout         = "timeout"
	CauseServiceAuth     = "service_credentials"
	CauseContract        = "contract"
	CauseInactive        = "inactive"
	CauseExpired         = "expired"
	CauseNotYetValid     = "not_yet_valid"
	CauseWrongIssuer     = "issuer"
	CauseWrongAudience   = "audience"
	CauseMissingScope    = "scope"
	CauseWrongTokenType  = "token_type"
	CauseAuthzIDMismatch = "authzid"
)

// MaxAccountBytes bounds an account ID; a longer value is a contract
// error, never truncated.
const MaxAccountBytes = 256

// validAccount accepts a non-empty account ID without control characters,
// surrounding space or invalid UTF-8; queuewire.ValidAccount applies the
// same rule where the account enters the queue.
func validAccount(a string) bool {
	if a == "" || len(a) > MaxAccountBytes || !utf8.ValidString(a) || strings.TrimSpace(a) != a {
		return false
	}

	return !strings.ContainsFunc(a, func(r rune) bool { return r < 0x20 || (r >= 0x7f && r < 0xa0) })
}

func invalid(cause string) Verdict     { return Verdict{Result: Invalid, Cause: cause} }
func unavailable(cause string) Verdict { return Verdict{Result: Unavailable, Cause: cause} }
