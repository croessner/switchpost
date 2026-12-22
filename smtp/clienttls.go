package smtp

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// ClientTLS asks a client to use STARTTLS (RFC 3207).
type ClientTLS struct {
	// Config is cloned for every handshake; MinVersion is raised to TLS
	// 1.2 (RFC 9325 §3.1). ServerName and verification are the caller's
	// policy: an opportunistic caller may skip verification and judge
	// the peer by Result.TLS afterwards.
	Config *tls.Config
	// Required refuses cleartext: a peer that does not offer STARTTLS
	// defers every recipient. Without it such a peer is served in
	// cleartext.
	Required bool
}

// Client TLS errors.
var (
	ErrTLSUnavailable = errors.New("smtp: the peer does not offer STARTTLS")
	ErrTLSRefused     = errors.New("smtp: the peer refused STARTTLS")
	ErrTLSInjection   = errors.New("smtp: the peer sent data before the TLS handshake")
	ErrTLSHandshake   = errors.New("smtp: TLS handshake failed")
)

// TLS failure kinds, a bounded set for reasons and reports.
const (
	TLSFailureUnavailable = "unavailable" // STARTTLS not offered
	TLSFailureRefused     = "refused"     // STARTTLS answered other than 220
	TLSFailureName        = "name"        // the certificate does not name the peer
	TLSFailureUntrusted   = "untrusted"   // the chain does not lead to a trusted root
	TLSFailureCertificate = "certificate" // expired, not yet valid or otherwise invalid
	TLSFailureHandshake   = "handshake"   // any other handshake failure, injection included
)

// A KindedError names its own TLS failure kind, such as a peer that a
// VerifyConnection function refused ("dane"); TLSFailure reports it.
type KindedError interface {
	error
	TLSFailureKind() string
}

// TLSFailure classifies a client error into one of the TLS failure
// kinds, "" for an error that is not a TLS failure.
func TLSFailure(err error) string {
	var (
		name      x509.HostnameError
		authority x509.UnknownAuthorityError
		invalid   x509.CertificateInvalidError
	)

	var kinded KindedError

	switch {
	case errors.As(err, &kinded):
		return kinded.TLSFailureKind()
	case errors.Is(err, ErrTLSUnavailable):
		return TLSFailureUnavailable
	case errors.Is(err, ErrTLSRefused):
		return TLSFailureRefused
	case errors.As(err, &name):
		return TLSFailureName
	case errors.As(err, &authority):
		return TLSFailureUntrusted
	case errors.As(err, &invalid):
		return TLSFailureCertificate
	case errors.Is(err, ErrTLSHandshake), errors.Is(err, ErrTLSInjection):
		return TLSFailureHandshake
	}

	return ""
}

var replyLocalNoTLS = Reply{Code: 451, Enhanced: EnhancedCode{4, 7, 10}, Lines: []string{"The peer offers no STARTTLS, which this route requires"}}

// startTLS runs STARTTLS after a successful EHLO when the peer offers it,
// and then EHLO again (RFC 3207 §4.2). Once STARTTLS was offered and
// asked for, any failure defers the transaction: a refused STARTTLS or a
// failed handshake never continues in cleartext, also when TLS is not
// required (ARCHITECTURE "Outbound TLS floor").
func (c *client) startTLS() bool {
	t := c.cfg.TLS
	if t == nil {
		return true
	}

	if !c.ext.startTLS {
		if t.Required {
			c.setErr(ErrTLSUnavailable)

			return c.localTemp(PhaseHello, replyLocalNoTLS)
		}

		return true
	}

	nc, ok := c.conn.(net.Conn)
	if !ok {
		return c.failAll(PhaseHello, errors.New("smtp: STARTTLS needs a network connection"))
	}

	rp, err := c.command("STARTTLS", "", c.cfg.HelloTimeout, false)
	if err != nil {
		return c.failAll(PhaseHello, err)
	}

	if rp.Code != 220 {
		c.setErr(fmt.Errorf("%w: %d", ErrTLSRefused, rp.Code))

		// The peer's reply is kept as sent; any class is temporary at
		// this phase (classify, decideAll).
		return c.decideAll(PhaseHello, rp)
	}

	// Octets after the 220 were sent before the handshake and cannot be
	// trusted (RFC 3207 §5, command injection).
	if c.r.Buffered() > 0 {
		return c.failAll(PhaseHello, fmt.Errorf("%w: %w", ErrTLSHandshake, ErrTLSInjection))
	}

	cfg := t.Config.Clone()
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}

	tc := tls.Client(nc, cfg)
	_ = nc.SetDeadline(c.cfg.Now().Add(c.cfg.HelloTimeout))

	start := time.Now()
	err = tc.HandshakeContext(c.ctx)

	if c.hooks.Handshake != nil {
		c.hooks.Handshake(time.Since(start), err)
	}

	if err != nil {
		return c.failAll(PhaseHello, fmt.Errorf("%w: %w", ErrTLSHandshake, err))
	}

	_ = nc.SetDeadline(time.Time{})

	state := tc.ConnectionState()
	c.res.TLS = &state
	c.conn = tc
	c.r = NewReader(tc, 0)
	c.ext = peerExtensions{}

	return c.hello()
}

// localTemp defers every recipient by a local decision.
func (c *client) localTemp(phase Phase, rp Reply) bool {
	for i := range c.res.Recipients {
		c.res.Recipients[i] = RecipientResult{Outcome: OutcomeTemporary, Phase: phase, Reply: rp, Local: true}
	}

	return false
}

func startTLSKeyword(f []string) bool { return len(f) > 0 && strings.EqualFold(f[0], "STARTTLS") }
