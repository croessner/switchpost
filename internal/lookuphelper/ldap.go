package lookuphelper

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"time"

	"github.com/go-ldap/ldap/v3"
)

func init() {
	// The library reports broken connections on the default logger; the
	// helper's answer carries the outcome.
	ldap.Logger(log.New(io.Discard, "", 0))
}

// LDAPConfig is one directory, as ldap.profiles names it.
type LDAPConfig struct {
	Endpoints []string
	// TLS returns the client configuration for a host; nil speaks without
	// TLS. StartTLS upgrades a plain connection instead of starting in TLS.
	TLS      func(host string) (*tls.Config, error)
	StartTLS bool
	// External binds with SASL EXTERNAL, a DN with its password; neither
	// binds anonymously.
	External         bool
	BindDN, Password string
	ConnectTimeout   time.Duration
	IdleTimeout      time.Duration
	PoolSize         int
}

// OpenLDAP prepares the connections to a directory.
func OpenLDAP(c LDAPConfig) *pool[*ldap.Conn] {
	return newPool(c.PoolSize, c.IdleTimeout, func(ctx context.Context) (*ldap.Conn, error) {
		var errs []error

		for _, e := range c.Endpoints {
			conn, err := c.connect(ctx, e)
			if err == nil {
				return conn, nil
			}

			if errs = append(errs, err); ctx.Err() != nil {
				break
			}
		}

		return nil, errors.Join(errs...)
	})
}

// connect opens, encrypts and binds one connection within ConnectTimeout.
func (c LDAPConfig) connect(ctx context.Context, endpoint string) (*ldap.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, c.ConnectTimeout)
	defer cancel()

	nc, err := dialEndpoint(ctx, endpoint)
	if err != nil {
		return nil, err
	}

	// The library's own timeout covers replies, not a handshake.
	deadline, _ := ctx.Deadline()
	_ = nc.SetDeadline(deadline)

	var tc *tls.Config

	if c.TLS != nil {
		host, _, _ := net.SplitHostPort(endpoint)
		if tc, err = c.TLS(host); err != nil {
			_ = nc.Close()

			return nil, err
		}
	}

	if tc != nil && !c.StartTLS {
		t := tls.Client(nc, tc)
		if err := t.HandshakeContext(ctx); err != nil {
			_ = nc.Close()

			return nil, err
		}

		nc = t
	}

	conn := ldap.NewConn(nc, tc != nil && !c.StartTLS)
	conn.Start()
	conn.SetTimeout(time.Until(deadline))

	if err := c.login(conn, tc); err != nil {
		_ = conn.Close()

		return nil, err
	}

	_ = nc.SetDeadline(time.Time{})

	return conn, nil
}

func (c LDAPConfig) login(conn *ldap.Conn, tc *tls.Config) error {
	if tc != nil && c.StartTLS {
		if err := conn.StartTLS(tc); err != nil {
			return err
		}
	}

	switch {
	case c.External:
		return conn.ExternalBind()
	case c.BindDN != "":
		return conn.Bind(c.BindDN, c.Password)
	default:
		return conn.UnauthenticatedBind("")
	}
}

func validFilter(f string) bool {
	_, err := ldap.CompileFilter(f)

	return err == nil
}

// LDAPMap searches with one fixed filter; the key goes into it escaped.
type LDAPMap struct {
	DB         *pool[*ldap.Conn]
	BaseDN     string
	Scope      string // sub, one or base
	Filter     string
	Attributes []string
	Timeout    time.Duration
	MaxRows    int
	MaxBytes   int
}

var ldapScopes = map[string]int{"": ldap.ScopeWholeSubtree, "sub": ldap.ScopeWholeSubtree, "one": ldap.ScopeSingleLevel, "base": ldap.ScopeBaseObject}

// Lookup answers the values of the attributes of every entry found, in the
// order of the configuration. An entry without them counts as no value, no
// value as a genuine miss.
func (m LDAPMap) Lookup(ctx context.Context, key string) Answer {
	ctx, cancel := context.WithTimeout(ctx, m.Timeout)
	defer cancel()

	filter, ok := substitute(m.Filter, key, ldap.EscapeFilter)
	if !ok {
		return Answer{Outcome: NotFound}
	}

	v := values{maxRows: m.MaxRows, maxBytes: m.MaxBytes}

	var a Answer

	err := m.DB.use(ctx, func(c *ldap.Conn) (keep, retry bool, err error) {
		v = values{maxRows: m.MaxRows, maxBytes: m.MaxBytes}
		a, err = m.search(ctx, c, filter, &v)

		// A result, also a refusal, leaves the connection usable.
		var le *ldap.Error

		result := err == nil || errors.As(err, &le) && le.ResultCode < ldap.ErrorNetwork

		return result, !result, err
	})
	if err != nil {
		return ldapFailed(ctx, err)
	}

	return a
}

// search waits for the whole result: the library's streaming search ends
// without an error when its context or its connection does, which would read
// as a genuine miss.
func (m LDAPMap) search(ctx context.Context, c *ldap.Conn, filter string, v *values) (Answer, error) {
	left := max(time.Until(deadlineOf(ctx)), time.Millisecond)
	c.SetTimeout(left)

	// One entry more than allowed tells a full result from a cut one; a
	// server that sends more ends the search.
	req := ldap.NewSearchRequest(m.BaseDN, ldapScopes[m.Scope], ldap.NeverDerefAliases,
		min(m.MaxRows+1, math.MaxInt32), int(math.Ceil(left.Seconds())), false, filter, m.Attributes, nil)
	req.EnforceSizeLimit = true

	res, err := c.Search(req)
	if errors.Is(err, ldap.ErrSizeLimitExceeded) {
		return tooManyRows, nil // the server ignored the limit
	}

	if err != nil {
		return Answer{}, err
	}

	for _, e := range res.Entries { // referrals are not followed
		if !v.row() {
			return tooManyRows, nil
		}

		for _, name := range m.Attributes {
			for _, val := range e.GetEqualFoldAttributeValues(name) {
				if !v.add(val) {
					return tooLong, nil
				}
			}
		}
	}

	return v.answer(), nil
}

// expired reports a context at its end; the library's own timer may fire a
// moment before the context's.
func expired(ctx context.Context) bool {
	return ctx.Err() != nil || time.Until(deadlineOf(ctx)) < 5*time.Millisecond
}

func deadlineOf(ctx context.Context) time.Time {
	d, ok := ctx.Deadline()
	if !ok {
		d = time.Now().Add(time.Minute)
	}

	return d
}

// ldapFailed classifies an error by its result code, without its text,
// which may quote the directory.
func ldapFailed(ctx context.Context, err error) Answer {
	var le *ldap.Error

	switch {
	case expired(ctx) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errNoSlot):
		return Answer{Outcome: TimedOut, Reason: "search deadline"}
	case !errors.As(err, &le) || le.ResultCode >= ldap.ErrorNetwork:
		return Answer{Outcome: Temporary, Reason: "directory unavailable"}
	}

	reason := fmt.Sprintf("result code %d", le.ResultCode)

	switch le.ResultCode {
	case ldap.LDAPResultTimeLimitExceeded:
		return Answer{Outcome: TimedOut, Reason: reason}
	case ldap.LDAPResultSizeLimitExceeded, ldap.LDAPResultNoSuchObject, ldap.LDAPResultInvalidDNSyntax, ldap.LDAPResultUndefinedAttributeType,
		ldap.LDAPResultInappropriateMatching, ldap.LDAPResultInvalidAttributeSyntax, ldap.LDAPResultProtocolError, ldap.LDAPResultReferral:
		// The base, the filter or the limits are the configuration's fault.
		return Answer{Outcome: Permanent, Reason: "search refused, " + reason}
	default:
		return Answer{Outcome: Temporary, Reason: reason}
	}
}
