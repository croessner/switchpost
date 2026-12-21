package smtp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
)

// ClientAuth is the service account of a fixed relay host (ARCHITECTURE
// "Outbound SMTP AUTH for a fixed relay host"). Only PLAIN (RFC 4616) is
// implemented, and only inside TLS.
type ClientAuth struct {
	Mechanism string // "PLAIN"
	Username  string
	Password  string
}

// String never renders the credentials.
func (ClientAuth) String() string { return "ClientAuth(<protected>)" }

// GoString redacts %#v.
func (a ClientAuth) GoString() string { return a.String() }

// LogValue redacts structured logs.
func (a ClientAuth) LogValue() slog.Value { return slog.StringValue(a.String()) }

// MarshalJSON redacts JSON renderings, also inside ClientConfig.
func (a ClientAuth) MarshalJSON() ([]byte, error) { return json.Marshal(a.String()) }

// MaxAuthResponse bounds the base64 response line (RFC 4954 §4: a
// server takes at least 12288 octets with CRLF); deliver refuses a
// longer account at activation.
const MaxAuthResponse = 12288 - 2

// AuthResponseLen is the length of the PLAIN response line for the
// account, without CRLF.
func (a ClientAuth) AuthResponseLen() int {
	return base64.StdEncoding.EncodedLen(2 + len(a.Username) + len(a.Password))
}

// Client AUTH errors. They never carry the credentials or the peer's text.
var (
	ErrAuthUnavailable = errors.New("smtp: the service login is not possible on this session")
	ErrAuthRefused     = errors.New("smtp: the peer refused the service login")
)

var (
	replyLocalAuthNoTLS = Reply{Code: 451, Enhanced: EnhancedCode{4, 7, 10}, Lines: []string{"The service login needs TLS on this route"}}
	replyLocalAuthMech  = Reply{Code: 451, Enhanced: EnhancedCode{4, 7, 0}, Lines: []string{"The peer does not offer the configured login mechanism"}}
)

// maxMechanisms bounds the mechanisms kept from a peer's AUTH line.
const maxMechanisms = 32

func (e *peerExtensions) addMechanisms(list []string) {
	for _, m := range list {
		if len(e.mechanisms) >= maxMechanisms {
			return
		}

		if m = strings.ToUpper(m); !slices.Contains(e.mechanisms, m) {
			e.mechanisms = append(e.mechanisms, m)
		}
	}
}

// auth logs in before MAIL (RFC 4954 §4). It needs TLS and the
// configured mechanism in the protected session's offer; a mechanism
// offered only before STARTTLS does not count, since the extensions are
// read again inside TLS (RFC 3207 §4.2). Every failure defers the
// recipients: no anonymous retry, no other mechanism, no fallback.
func (c *client) auth() bool {
	a := c.cfg.Auth
	if a == nil {
		return true
	}

	if !c.verifiedTLS() {
		c.setErr(ErrAuthUnavailable)

		return c.localTemp(PhaseAuth, replyLocalAuthNoTLS)
	}

	mech := strings.ToUpper(a.Mechanism)
	if mech != "PLAIN" || !slices.Contains(c.ext.mechanisms, mech) {
		c.setErr(ErrAuthUnavailable)

		return c.localTemp(PhaseAuth, replyLocalAuthMech)
	}

	if c.hooks.BeforeAuth != nil && c.hooks.BeforeAuth(mech) != nil {
		return c.hookDefer(PhaseAuth, c.open())
	}

	// RFC 4616 §2: [authzid] NUL authcid NUL passwd. The lines are
	// written directly: they must not pass through any path that could
	// echo them.
	resp := base64.StdEncoding.EncodeToString([]byte("\x00" + a.Username + "\x00" + a.Password))

	rp, ok := c.authExchange(resp)
	if !ok {
		return false
	}

	switch rp.Code {
	case 235:
		return true
	case 334:
		// A challenge after a complete response: cancel (RFC 4954 §4)
		// and defer with a local code, since 334 is no failure; the reply to "*" is read and dropped.
		if _, err := io.WriteString(c.w, "*\r\n"); err == nil && c.flush(c.cfg.HelloTimeout) == nil {
			c.expect("AUTH", -1, false)
			_, _ = c.read(c.cfg.HelloTimeout, c.ext.enhanced)
		}

		c.setErr(fmt.Errorf("%w: unexpected challenge", ErrAuthRefused))

		return c.localTemp(PhaseAuth, replyLocalAuthMech)
	}

	c.setErr(fmt.Errorf("%w: %d", ErrAuthRefused, rp.Code))

	return c.decideAll(PhaseAuth, Reply{Code: rp.Code, Enhanced: rp.Enhanced})
}

// maxCommandLine is the SMTP command line limit with CRLF (RFC 5321
// §4.5.3.1.4).
const maxCommandLine = 512

// authExchange sends the response: as the initial response when the
// command stays within the line limit, else after an empty challenge
// (RFC 4954 §4). It returns the reply that decides the login.
func (c *client) authExchange(resp string) (Reply, bool) {
	line := "AUTH PLAIN " + resp + "\r\n"
	initial := len(line) <= maxCommandLine

	if !initial {
		line = "AUTH PLAIN\r\n"
	}

	rp, ok := c.authLine(line)
	if !ok || initial {
		return rp, ok
	}

	if rp.Code/100 == 2 {
		// Success before the credentials were sent is no login: defer without MAIL.
		c.setErr(fmt.Errorf("%w: success without a response", ErrAuthRefused))

		return rp, c.localTemp(PhaseAuth, replyLocalAuthMech)
	}

	if rp.Code != 334 || len(rp.Lines) != 1 || rp.Lines[0] != "" {
		// PLAIN has no server data: one empty challenge line only (RFC
		// 4954 §4, RFC 4616 §2). Another 334 is cancelled by the caller.
		return rp, true
	}

	return c.authLine(resp + "\r\n")
}

// authLine writes one AUTH line and reads its reply.
func (c *client) authLine(line string) (Reply, bool) {
	if _, err := io.WriteString(c.w, line); err != nil {
		return Reply{}, c.failAll(PhaseAuth, writeFailure(err))
	}

	if err := c.flush(c.cfg.HelloTimeout); err != nil {
		return Reply{}, c.failAll(PhaseAuth, err)
	}

	c.expect("AUTH", -1, false)

	rp, err := c.read(c.cfg.HelloTimeout, c.ext.enhanced)
	if err != nil {
		return Reply{}, c.failAll(PhaseAuth, err)
	}

	return rp, true
}

// verifiedTLS reports a session whose peer certificate was verified:
// credentials never go to an unauthenticated peer, whatever the caller
// configured (RFC 4616 §5; ARCHITECTURE "Credential boundary").
// The chains are empty after InsecureSkipVerify, also with a custom
// verification such as DANE's.
func (c *client) verifiedTLS() bool {
	return c.res.TLS != nil && len(c.res.TLS.VerifiedChains) > 0
}
