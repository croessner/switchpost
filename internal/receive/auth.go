package receive

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/nauthilus"
	"github.com/croessner/switchpost/smtp"
)

// passwordChecker and tokenChecker are the Nauthilus paths; tests replace
// them.
type passwordChecker interface {
	Check(ctx context.Context, username, password string, f nauthilus.Facts) nauthilus.Verdict
	Lookup(ctx context.Context, username string, f nauthilus.Facts) nauthilus.Verdict
}

type tokenChecker interface {
	Check(ctx context.Context, token, authzid string) nauthilus.Verdict
}

// authService is an instance's authentication: the Nauthilus paths and the
// rules that narrow each listener's mechanisms.
type authService struct {
	password passwordChecker // nil without a password path
	token    tokenChecker    // nil without an OAuth path
	timeout  time.Duration
	attempts int
	defaults []string // nil: no narrowing
	rules    []capabilityRule
	log      *slog.Logger
	closers  []func()
}

type capabilityRule struct {
	listeners []string
	prefixes  []netip.Prefix
	verified  bool
	allow     []string
}

// buildAuth prepares the instance's authentication service; nil when no
// listener offers AUTH. Secrets are read here; an unreadable or empty file
// stops the role. Errors name the field, never a path or file content.
func buildAuth(ic config.Instance, profiles map[string]config.NauthilusProfile, tlsProfiles map[string]config.TLSProfile, log *slog.Logger) (*authService, error) {
	offered := ic.JMAPSubmit.Enabled
	for _, l := range ic.Listeners {
		offered = offered || len(l.AuthMechanisms) > 0
	}

	if !offered {
		return nil, nil //nolint:nilnil // no AUTH configured
	}

	a := ic.Authentication

	p, ok := profiles[string(a.ProfileRef)]
	if !ok {
		return nil, fmt.Errorf("unknown nauthilus profile %s", a.ProfileRef)
	}

	s := &authService{timeout: a.Timeout.Std(), attempts: int(a.MaxAttempts), defaults: ic.AuthDefaultMechs, log: log}

	for _, r := range ic.AuthCapabilityRule {
		cr := capabilityRule{listeners: r.When.Listeners, verified: r.When.CertVerified, allow: r.Allow}
		for _, c := range r.When.ClientIPs {
			cr.prefixes = append(cr.prefixes, netip.MustParsePrefix(c)) // validated at load
		}

		s.rules = append(s.rules, cr)
	}

	if err := s.buildPassword(p.Password, tlsProfiles); err != nil {
		s.close()

		return nil, fmt.Errorf("nauthilus password path: %w", err)
	}

	if err := s.buildToken(p.OAuth, tlsProfiles); err != nil {
		s.close()

		return nil, fmt.Errorf("nauthilus OAuth path: %w", err)
	}

	return s, nil
}

func (s *authService) buildPassword(p config.NauthilusPassword, tlsProfiles map[string]config.TLSProfile) error {
	if p.Endpoint == "" {
		return nil
	}

	host := p.ServerName
	if host == "" {
		host, _, _ = net.SplitHostPort(p.Endpoint)
	}

	tc, err := clientTLS(tlsProfiles[string(p.TLSProfile)], host)
	if err != nil {
		return err
	}

	c := nauthilus.PasswordConfig{Endpoint: p.Endpoint, TLS: tc, UniqueUserID: p.AccountIDSource == "unique_user_id_field", Tenant: p.Tenant}

	switch p.ServiceAuth.Method {
	case "basic":
		if c.BasicUser, err = readSecret(p.ServiceAuth.Username, "nauthilus.username"); err != nil {
			return err
		}

		if c.BasicPassword, err = readSecret(p.ServiceAuth.Password, "nauthilus.password"); err != nil {
			return err
		}
	case "bearer":
		if c.Bearer, err = readSecret(p.ServiceAuth.Token, "nauthilus.token"); err != nil {
			return err
		}
	}

	if p.ServiceAuth.Method == "client_credentials" {
		if c.Client, err = clientCredentials(p.ServiceAuth, tlsProfiles[string(p.TLSProfile)]); err != nil {
			return err
		}
	}

	pw, err := nauthilus.NewPassword(c)
	if err != nil {
		return err
	}

	s.password = pw
	s.closers = append(s.closers, func() { _ = pw.Close() })

	return nil
}

// clientCredentials reads the grant's credential; the token endpoint is
// verified under its own name with the path's TLS profile.
func clientCredentials(sa config.NauthilusServiceAuth, profile config.TLSProfile) (*nauthilus.ClientCredentials, error) {
	u, err := url.Parse(sa.TokenURL)
	if err != nil {
		return nil, errors.New("invalid token URL")
	}

	c := &nauthilus.ClientCredentials{TokenURL: sa.TokenURL, Post: sa.ClientAuth == "client_secret_post", Scopes: sa.Scopes}

	if c.TLS, err = clientTLS(profile, u.Hostname()); err != nil {
		return nil, err
	}

	if c.ClientID, err = readSecret(sa.ClientID, "nauthilus.client_id"); err != nil {
		return nil, err
	}

	if c.ClientSecret, err = readSecret(sa.ClientSecret, "nauthilus.client_secret"); err != nil {
		return nil, err
	}

	return c, nil
}

func (s *authService) buildToken(o config.NauthilusOAuth, tlsProfiles map[string]config.TLSProfile) error {
	if o.IntrospectionURL == "" {
		return nil
	}

	u, err := url.Parse(o.IntrospectionURL)
	if err != nil {
		return errors.New("invalid introspection URL")
	}

	var tc *tls.Config

	if o.TLSProfile != "" {
		if tc, err = clientTLS(tlsProfiles[string(o.TLSProfile)], u.Hostname()); err != nil {
			return err
		}
	}

	c := nauthilus.OAuthConfig{URL: o.IntrospectionURL, TLS: tc, AccountClaim: o.AccountClaim, Issuer: o.Issuer, Audience: o.Audience, Scope: o.Scope}

	if c.ClientID, err = readSecret(o.ServiceAuth.ClientID, "nauthilus.client_id"); err != nil {
		return err
	}

	if c.ClientSecret, err = readSecret(o.ServiceAuth.ClientSecret, "nauthilus.client_secret"); err != nil {
		return err
	}

	tok, err := nauthilus.NewOAuth(c)
	if err != nil {
		return err
	}

	s.token = tok
	s.closers = append(s.closers, tok.Close)

	return nil
}

func (s *authService) close() {
	if s == nil {
		return
	}

	for _, c := range s.closers {
		c()
	}
}

// clientTLS is a client configuration from a profile (credfile).
func clientTLS(p config.TLSProfile, serverName string) (*tls.Config, error) {
	return credfile.ClientTLS(p, serverName)
}

// readSecret reads a protected single-line value (credfile).
func readSecret(s config.Secret, field string) (string, error) {
	return credfile.ReadSecret(s, field)
}

// sessionAuth is one session's view of the authentication service.
type sessionAuth struct {
	svc      *authService
	listener string
	mechs    []string // the listener's smtpd.auth_mechanisms
	proxies  []string // the listener's smtpd.auth_proxy_accounts
	domains  []string // the listener's smtpd.auth_proxy_domains
	service  string   // the proxy account of a delegated login
	facts    nauthilus.Facts
	account  string
	mech     string // the mechanism of the successful AUTH
	attempt  uint32
}

func newSessionID() string {
	var b [8]byte

	_, _ = rand.Read(b[:])

	return hex.EncodeToString(b[:])
}

// AuthMechanisms is the effective set: the listener's mechanisms narrowed
// by the first matching capability rule or the defaults. Nothing is
// offered before TLS or after a login.
func (s *session) AuthMechanisms(ctx context.Context) []string {
	a := s.auth
	if a == nil || len(a.mechs) == 0 || s.tls == nil || a.account != "" {
		return nil
	}

	if !s.p.Rules.hasCalls("inbound.auth_capabilities") {
		return s.offered()
	}

	if s.mechs == nil {
		s.mechs = append([]string{}, s.p.Rules.callNarrow(ctx, s.facts(), s.offered())...)
	}

	return slices.Clone(s.mechs)
}

// offered is the listener's mechanisms narrowed by the capability rules.
func (s *session) offered() []string {
	a := s.auth

	allow := a.svc.defaults

	for _, r := range a.svc.rules {
		if r.matches(a.listener, s.clientAddr, s.verified) {
			allow = r.allow

			break
		}
	}

	if allow == nil {
		return slices.Clone(a.mechs)
	}

	var out []string

	for _, m := range a.mechs {
		if slices.Contains(allow, m) {
			out = append(out, m)
		}
	}

	return out
}

func (r capabilityRule) matches(listener string, client netip.Addr, verified bool) bool {
	if len(r.listeners) > 0 && !slices.Contains(r.listeners, listener) {
		return false
	}

	if len(r.prefixes) > 0 && !slices.ContainsFunc(r.prefixes, func(p netip.Prefix) bool { return client.IsValid() && p.Contains(client) }) {
		return false
	}

	return !r.verified || verified
}

// Authenticate checks one exchange with the path of its mechanism. The
// outcome is logged with the mechanism and a fixed cause; the account
// only on success.
func (s *session) Authenticate(ctx context.Context, c smtp.Credentials) smtp.AuthResult {
	a := s.auth
	a.attempt++

	ctx, cancel := context.WithTimeout(ctx, a.svc.timeout)
	defer cancel()

	var v nauthilus.Verdict

	a.service = ""

	switch {
	case (c.Mechanism == smtp.MechPlain || c.Mechanism == smtp.MechLogin) && a.svc.password != nil:
		f := a.facts
		f.Method, f.Attempt = strings.ToLower(c.Mechanism), a.attempt
		f.TLSProtocol, f.TLSCipher, f.ClientVerify = s.tlsFacts()
		v = a.password(ctx, c, f)
	case (c.Mechanism == smtp.MechXOAUTH2 || c.Mechanism == smtp.MechOAuthBearer) && a.svc.token != nil:
		v = a.svc.token.Check(ctx, c.Secret, c.AuthzID)
	default:
		v = nauthilus.Verdict{Result: nauthilus.Unavailable, Cause: "no_path"}
	}

	if v.Result == nauthilus.OK && s.p.Rules.hasCalls("inbound.auth") {
		v = s.authGate(ctx, v, c.Mechanism)
	}

	s.tel.authChecked(a.listener, c.Mechanism, v.Result)
	s.journal.login(c.Mechanism, v)

	switch v.Result {
	case nauthilus.OK:
		a.account, a.mech = v.Account, c.Mechanism
		if a.service != "" {
			// Logged after the inbound.auth gate, which sees the user's
			// account only.
			a.svc.log.Info("authentication succeeded", "session", a.facts.SessionID, "listener", a.listener, "mechanism", c.Mechanism, "account", v.Account, "service", a.service)

			return smtp.AuthOK
		}

		a.svc.log.Info("authentication succeeded", "session", a.facts.SessionID, "listener", a.listener, "mechanism", c.Mechanism, "account", v.Account)

		return smtp.AuthOK
	case nauthilus.Invalid:
		a.svc.log.Info("authentication failed", "session", a.facts.SessionID, "listener", a.listener, "mechanism", c.Mechanism, "cause", v.Cause, "soft_bounce", s.p.SoftBounce)

		// Soft bounce answers a refused login with the temporary
		// 454 4.7.0 after the mechanism's own failure exchange
		// (ARCHITECTURE "SMTP reject footers and soft bounce", M3.5
		// WP-6b, RFC 7628 §3.2.2); the log keeps the refusal.
		if s.p.SoftBounce {
			return smtp.AuthInvalidTemporary
		}

		return smtp.AuthInvalid
	default:
		a.svc.log.Warn("authentication unavailable", "session", a.facts.SessionID, "listener", a.listener, "mechanism", c.Mechanism, "cause", v.Cause)

		return smtp.AuthUnavailable
	}
}

// password checks PLAIN or LOGIN credentials. A PLAIN authorization
// identity for another user is refused without a call unless the
// listener lists proxy accounts; then the service's own login must
// succeed with one of them, and the named user is resolved with
// Nauthilus: the session takes the user's account, so sender rules,
// quotas and the job see the user, never the service (ARCHITECTURE
// "Migrating ShardPost submission from Postfix"; M4.2 WP-2).
func (a *sessionAuth) password(ctx context.Context, c smtp.Credentials, f nauthilus.Facts) nauthilus.Verdict {
	if c.AuthzID == "" || c.AuthzID == c.Username {
		return a.svc.password.Check(ctx, c.Username, c.Secret, f)
	}

	if len(a.proxies) == 0 {
		return nauthilus.Verdict{Result: nauthilus.Invalid, Cause: nauthilus.CauseAuthzIDMismatch}
	}

	v := a.svc.password.Check(ctx, c.Username, c.Secret, f)
	if v.Result != nauthilus.OK {
		return v
	}

	if !slices.Contains(a.proxies, v.Account) || !a.permitted(c.AuthzID) {
		return nauthilus.Verdict{Result: nauthilus.Invalid, Cause: nauthilus.CauseAuthzIDMismatch}
	}

	u := a.svc.password.Lookup(ctx, c.AuthzID, f)
	if u.Result == nauthilus.OK && slices.Contains(a.proxies, u.Account) {
		// A service never becomes another service.
		return nauthilus.Verdict{Result: nauthilus.Invalid, Cause: nauthilus.CauseAuthzIDMismatch}
	}

	if u.Result == nauthilus.OK {
		a.service = v.Account
	}

	return u
}

// permitted reports an authorization identity in one of the listener's
// smtpd.auth_proxy_domains.
func (a *sessionAuth) permitted(authzid string) bool {
	at := strings.LastIndexByte(authzid, '@')
	if at < 0 {
		return false
	}

	d := strings.TrimSuffix(authzid[at+1:], ".")

	return slices.ContainsFunc(a.domains, func(p string) bool { return strings.EqualFold(strings.TrimSuffix(p, "."), d) })
}

// authGate runs the inbound.auth calls after a Nauthilus success and
// before the session takes the login on: a call may veto it, never grant
// one (ARCHITECTURE "inbound.auth").
func (s *session) authGate(ctx context.Context, v nauthilus.Verdict, mech string) nauthilus.Verdict {
	switch s.p.Rules.callGate(ctx, "inbound.auth", s.facts(), extRequest{stage: "auth", authAccount: v.Account, authMech: mech}) {
	case "continue", "permit":
		return v
	case "reject":
		return nauthilus.Verdict{Result: nauthilus.Invalid, Cause: "lua_veto"}
	default:
		return nauthilus.Verdict{Result: nauthilus.Unavailable, Cause: "lua_deferred"}
	}
}

// tlsFacts names the session's TLS as Nauthilus expects it.
func (s *session) tlsFacts() (protocol, cipher, verify string) {
	if s.tls == nil {
		return "", "", ""
	}

	verify = "NONE"

	switch {
	case s.verified:
		verify = "SUCCESS"
	case s.certPresented:
		verify = "FAILED"
	}

	return strings.Replace(s.tls.Version, "TLS ", "TLSv", 1), s.tls.Cipher, verify
}
