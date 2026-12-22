package smtp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

// SASL mechanisms the session can run (RFC 4954). EXTERNAL is not
// offered (ARCHITECTURE: deferred until Nauthilus support is proven).
const (
	MechPlain       = "PLAIN"       // RFC 4616
	MechLogin       = "LOGIN"       // draft-murchison-sasl-login
	MechXOAUTH2     = "XOAUTH2"     // Google's XOAUTH2 protocol
	MechOAuthBearer = "OAUTHBEARER" // RFC 7628
)

// Bounds of decoded SASL values: names fit an address,
// secrets fit long application passwords and bearer tokens.
const (
	maxAuthName   = 512
	maxAuthSecret = 8192
)

// Credentials are what a client presented in one AUTH exchange. They must
// never be logged, stored or passed on except to the verifying service.
type Credentials struct {
	Mechanism string
	// Username is the authentication identity: PLAIN's authcid, LOGIN's
	// user name, XOAUTH2's user=; empty for OAUTHBEARER.
	Username string
	// AuthzID is the requested authorization identity: PLAIN's authzid,
	// passed on even when it names another user, so the handler must
	// refuse one it does not permit (M4.2 WP-2); OAUTHBEARER's a=;
	// XOAUTH2's user=.
	AuthzID string
	// Secret is the password (PLAIN, LOGIN) or the bearer token (XOAUTH2,
	// OAUTHBEARER).
	Secret string
}

// AuthResult is a handler's verdict on Credentials.
type AuthResult int

const (
	// AuthUnavailable means the verifier could not decide: 454 4.7.0.
	AuthUnavailable AuthResult = iota
	// AuthOK means authenticated: 235 2.7.0.
	AuthOK
	// AuthInvalid means the credentials were refused: 535 5.7.8, for the
	// OAuth mechanisms after the error challenge (RFC 7628 §3.2.2).
	AuthInvalid
	// AuthInvalidTemporary refuses the credentials like AuthInvalid,
	// error challenge included, but answers 454 4.7.0: the handler's
	// policy makes the refusal temporary (soft bounce).
	AuthInvalidTemporary
)

// AuthHandler is implemented by a Handler that offers SMTP AUTH.
type AuthHandler interface {
	// AuthMechanisms returns the mechanisms to offer now, in EHLO order.
	// The session asks after every accepted EHLO; the handler decides from
	// its listener, TLS and client state. An empty result offers no AUTH,
	// and AUTH is then answered 502 without a verifier call.
	AuthMechanisms(ctx context.Context) []string
	// Authenticate verifies one complete exchange. It is called at most
	// MaxAuthAttempts times per session.
	Authenticate(ctx context.Context, c Credentials) AuthResult
}

// ErrAuthLimit ends a session that sent AUTH after its attempts were used up.
var ErrAuthLimit = errors.New("smtp: authentication attempts exhausted")

var (
	replyAuthOK          = Reply{Code: 235, Enhanced: EnhancedCode{2, 7, 0}, Lines: []string{"Authentication successful"}}
	replyAuthInvalid     = Reply{Code: 535, Enhanced: EnhancedCode{5, 7, 8}, Lines: []string{"Authentication credentials invalid"}}
	replyAuthUnavailable = Reply{Code: 454, Enhanced: EnhancedCode{4, 7, 0}, Lines: []string{"Temporary authentication failure"}}
	replyAuthMechanism   = Reply{Code: 504, Enhanced: EnhancedCode{5, 5, 4}, Lines: []string{"Unrecognized authentication type"}}
	replyAuthCancelled   = Reply{Code: 501, Enhanced: EnhancedCode{5, 0, 0}, Lines: []string{"Authentication canceled"}}
	replyAuthEncoding    = Reply{Code: 501, Enhanced: EnhancedCode{5, 5, 2}, Lines: []string{"Invalid base64 data"}}
	replyAuthTooLong     = Reply{Code: 500, Enhanced: EnhancedCode{5, 5, 6}, Lines: []string{"Authentication exchange line is too long"}}
	replyAuthRequired    = Reply{Code: 530, Enhanced: EnhancedCode{5, 7, 0}, Lines: []string{"Authentication required"}}
)

// oauthError is the error challenge of the OAuth mechanisms (RFC 7628
// §3.2.2): the client must answer it before the final 535. It names no
// scope or configuration.
var oauthError = base64.StdEncoding.EncodeToString([]byte(`{"status":"invalid_token"}`))

// authMechanisms asks the handler which mechanisms to offer now.
func (s *session) authMechanisms() []string {
	ah, ok := s.h.(AuthHandler)
	if !ok || s.cfg.LMTP || s.authenticated {
		return nil
	}

	var out []string

	func() {
		defer func() {
			if v := recover(); v != nil {
				s.panicked(v)

				out = nil
			}
		}()

		for _, m := range ah.AuthMechanisms(s.ctx) {
			if knownMechanism(m) && !slices.Contains(out, m) {
				out = append(out, m)
			}
		}
	}()

	return out
}

func knownMechanism(m string) bool {
	switch m {
	case MechPlain, MechLogin, MechXOAUTH2, MechOAuthBearer:
		return true
	default:
		return false
	}
}

// authLine is the EHLO line for the offered mechanisms, "" for none.
func authLine(mechs []string) string {
	if len(mechs) == 0 {
		return ""
	}

	return "AUTH " + strings.Join(mechs, " ")
}

// errAuthCancel and errAuthEncoding end an exchange before the verifier.
var (
	errAuthCancel   = errors.New("cancelled")
	errAuthEncoding = errors.New("encoding")
	errAuthSyntax   = errors.New("syntax")
	errAuthTooLong  = errors.New("too long")
)

func (s *session) cmdAuth(cmd Command) error {
	// Once per session (RFC 4954 §4).
	if s.authenticated {
		return s.refuse(replySequence, true)
	}

	if len(s.mechs) == 0 {
		return s.refuse(replyNotImplemented, true)
	}

	// After EHLO, outside a transaction.
	if !s.extended || s.inMail {
		return s.refuse(replySequence, true)
	}

	if s.authAttempts >= s.cfg.MaxAuthAttempts {
		return s.closeWith(replyLimit, ErrAuthLimit)
	}

	if s.nonProgress() {
		return s.closeWith(replyLimit, ErrSessionLimit)
	}

	// Charged before the exchange, once per AUTH command, so a cancelled
	// or malformed exchange counts too.
	// cmdAuth counted the command as non-progress above.
	if done, err := s.gated("AUTH", false); done {
		return err
	}

	mech, initial, hasInitial, ok := splitAuth(cmd)
	if !ok {
		return s.refuse(replySyntax, false)
	}

	if !slices.Contains(s.mechs, mech) {
		// A hidden or unknown mechanism never reaches the verifier.
		return s.refuse(replyAuthMechanism, false)
	}

	c, err := s.saslExchange(mech, initial, hasInitial)
	if err != nil {
		return s.exchangeFailed(err)
	}

	s.authAttempts++

	res, err := s.callAuth(c)
	if err != nil {
		return err
	}

	return s.verdict(mech, res)
}

// exchangeFailed answers an exchange that ended before the verifier.
func (s *session) exchangeFailed(err error) error {
	switch {
	case errors.Is(err, errAuthCancel):
		return s.refuse(replyAuthCancelled, false)
	case errors.Is(err, errAuthEncoding):
		return s.refuse(replyAuthEncoding, false)
	case errors.Is(err, errAuthTooLong):
		return s.refuse(replyAuthTooLong, false)
	case errors.Is(err, errAuthSyntax):
		// Malformed, empty or contradictory credentials: refused without
		// a check, charged to the error budget.
		return s.refuse(replyAuthInvalid, false)
	default:
		return err
	}
}

// verdict answers the verifier's result.
func (s *session) verdict(mech string, res AuthResult) error {
	switch res {
	case AuthOK:
		s.authenticated, s.mechs = true, nil

		return s.answer(replyAuthOK)
	case AuthInvalid, AuthInvalidTemporary:
		if mech == MechXOAUTH2 || mech == MechOAuthBearer {
			if err := s.oauthFailure(); errors.Is(err, errAuthCancel) {
				return s.exchangeFailed(err)
			} else if err != nil {
				return err
			}
		}

		if res == AuthInvalidTemporary {
			return s.answer(replyAuthUnavailable)
		}

		return s.answer(replyAuthInvalid)
	default:
		return s.answer(replyAuthUnavailable)
	}
}

// splitAuth parses "AUTH mechanism [initial-response]".
func splitAuth(cmd Command) (mech, initial string, hasInitial, ok bool) {
	if !cmd.HasArg {
		return "", "", false, false
	}

	fields := strings.Split(cmd.Arg, " ")
	if len(fields) > 2 || fields[0] == "" {
		return "", "", false, false
	}

	mech = strings.ToUpper(fields[0])
	if len(fields) == 2 {
		if fields[1] == "" {
			return "", "", false, false
		}

		return mech, fields[1], true, true
	}

	return mech, "", false, true
}

func (s *session) callAuth(c Credentials) (res AuthResult, err error) {
	defer func() {
		if v := recover(); v != nil {
			s.panicked(v)

			err = s.closeWith(replyUnavailable, ErrHandlerPanic)
		}
	}()

	return s.h.(AuthHandler).Authenticate(s.ctx, c), nil
}

// challenge sends a 334 with the payload and reads the client's response
// line. The payload and the response are never logged.
func (s *session) challenge(payload string) ([]byte, error) {
	if err := s.sendNow(Reply{Code: 334, Lines: []string{payload}}); err != nil {
		return nil, err
	}

	if err := s.readDeadline(s.cfg.CommandTimeout); err != nil {
		return nil, err
	}

	line, err := s.r.ReadLine(MaxAuthLine, s.cfg.CommandDiscard)
	if err != nil {
		if KindOf(err) == KindLineTooLong {
			return nil, errAuthTooLong
		}

		return nil, s.readError(err)
	}

	if IsAuthCancel(line) {
		return nil, errAuthCancel
	}

	return line, nil
}

// decode decodes one base64 response; "=" is the empty response (RFC 4954
// §4).
func decode(b []byte) ([]byte, error) {
	if string(b) == "=" {
		return []byte{}, nil
	}

	if len(b) == 0 {
		return nil, errAuthEncoding
	}

	out, err := base64.StdEncoding.Strict().DecodeString(string(b))
	if err != nil {
		return nil, errAuthEncoding
	}

	return out, nil
}

// response returns the initial response if the client sent one, or
// challenges with prompt.
func (s *session) response(initial string, hasInitial bool, prompt string) ([]byte, error) {
	if hasInitial {
		if initial == "*" {
			return nil, errAuthCancel
		}

		return decode([]byte(initial))
	}

	line, err := s.challenge(prompt)
	if err != nil {
		return nil, err
	}

	return decode(line)
}

func (s *session) saslExchange(mech, initial string, hasInitial bool) (Credentials, error) {
	switch mech {
	case MechPlain:
		b, err := s.response(initial, hasInitial, "")
		if err != nil {
			return Credentials{}, err
		}

		return parsePlain(b)
	case MechLogin:
		user, err := s.response(initial, hasInitial, base64.StdEncoding.EncodeToString([]byte("Username:")))
		if err != nil {
			return Credentials{}, err
		}

		pass, err := s.response("", false, base64.StdEncoding.EncodeToString([]byte("Password:")))
		if err != nil {
			return Credentials{}, err
		}

		return checkCredentials(Credentials{Mechanism: MechLogin, Username: string(user), Secret: string(pass)})
	case MechXOAUTH2:
		b, err := s.response(initial, hasInitial, "")
		if err != nil {
			return Credentials{}, err
		}

		return parseXOAUTH2(b)
	default: // MechOAuthBearer
		b, err := s.response(initial, hasInitial, "")
		if err != nil {
			return Credentials{}, err
		}

		return parseOAuthBearer(b)
	}
}

// oauthFailure sends the error challenge and reads the client's answer:
// %x01 for OAUTHBEARER, an empty response for XOAUTH2. Any answer ends the
// exchange with the verdict's reply, except a cancellation, which gets
// 501 (RFC 4954 §4).
func (s *session) oauthFailure() error {
	_, err := s.challenge(oauthError)
	if err != nil && !errors.Is(err, errAuthTooLong) {
		return err
	}

	return nil
}

// parsePlain splits [authzid] NUL authcid NUL passwd (RFC 4616 §2).
func parsePlain(b []byte) (Credentials, error) {
	parts := bytes.Split(b, []byte{0})
	if len(parts) != 3 {
		return Credentials{}, errAuthSyntax
	}

	// An authorization identity for another user goes to the handler,
	// which refuses it unless the listener permits the service to act
	// for others (M4.2 WP-2).
	return checkCredentials(Credentials{Mechanism: MechPlain, AuthzID: string(parts[0]), Username: string(parts[1]), Secret: string(parts[2])})
}

// parseXOAUTH2 reads "user=" user ^A "auth=Bearer " token ^A ^A.
func parseXOAUTH2(b []byte) (Credentials, error) {
	kv, ok := kvPairs(string(b))
	if !ok {
		return Credentials{}, errAuthSyntax
	}

	token, ok := bearer(kv["auth"])
	if !ok || kv["user"] == "" {
		return Credentials{}, errAuthSyntax
	}

	return checkCredentials(Credentials{Mechanism: MechXOAUTH2, Username: kv["user"], AuthzID: kv["user"], Secret: token})
}

// parseOAuthBearer reads gs2-header ^A kvpairs ^A ^A (RFC 7628 §3.1). The
// channel binding flag must be "n" or "y"; "p=" requests a binding the
// server does not offer.
func parseOAuthBearer(b []byte) (Credentials, error) {
	s := string(b)

	gs2, rest, ok := strings.Cut(s, "\x01")
	if !ok {
		return Credentials{}, errAuthSyntax
	}

	flag, authz, ok := strings.Cut(gs2, ",")
	if !ok || (flag != "n" && flag != "y") || !strings.HasSuffix(authz, ",") {
		return Credentials{}, errAuthSyntax
	}

	authz = strings.TrimSuffix(authz, ",")

	var authzid string

	if authz != "" {
		v, ok := strings.CutPrefix(authz, "a=")
		if !ok || strings.Contains(v, ",") {
			return Credentials{}, errAuthSyntax
		}

		authzid = unescapeSASLName(v)
	}

	kv, ok := kvPairs("\x01" + rest)
	if !ok {
		return Credentials{}, errAuthSyntax
	}

	token, ok := bearer(kv["auth"])
	if !ok {
		return Credentials{}, errAuthSyntax
	}

	return checkCredentials(Credentials{Mechanism: MechOAuthBearer, AuthzID: authzid, Secret: token})
}

// kvPairs parses ^A-separated key=value pairs that end with ^A^A; a leading
// ^A is part of the grammar of both OAuth mechanisms after their prefix.
func kvPairs(s string) (map[string]string, bool) {
	body, ok := strings.CutSuffix(s, "\x01\x01")
	if !ok {
		return nil, false
	}

	body = strings.TrimPrefix(body, "\x01")
	kv := map[string]string{}

	for p := range strings.SplitSeq(body, "\x01") {
		k, v, ok := strings.Cut(p, "=")
		if !ok || k == "" {
			return nil, false
		}

		if _, dup := kv[k]; dup {
			return nil, false
		}

		kv[k] = v
	}

	return kv, true
}

// bearer extracts the token of "Bearer <token>" (RFC 6750 §2.1).
func bearer(v string) (string, bool) {
	scheme, token, ok := strings.Cut(v, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t") {
		return "", false
	}

	return token, true
}

// unescapeSASLName undoes RFC 5801's "=2C" and "=3D" escapes.
func unescapeSASLName(v string) string {
	return strings.NewReplacer("=2C", ",", "=3D", "=").Replace(v)
}

// checkCredentials bounds the values and refuses empty secrets, NUL and
// control characters and invalid UTF-8 before any verifier sees them.
func checkCredentials(c Credentials) (Credentials, error) {
	if c.Secret == "" || len(c.Secret) > maxAuthSecret || len(c.Username) > maxAuthName || len(c.AuthzID) > maxAuthName {
		return Credentials{}, errAuthSyntax
	}

	if (c.Mechanism == MechPlain || c.Mechanism == MechLogin) && c.Username == "" {
		return Credentials{}, errAuthSyntax
	}

	for _, v := range []string{c.Username, c.AuthzID, c.Secret} {
		if !utf8.ValidString(v) || strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return Credentials{}, errAuthSyntax
		}
	}

	return c, nil
}

// LoginWaiver is an optional Handler extension for AuthRequired:
// LoginWaived reports whether this session may start a transaction
// without AUTH, because the client authenticated another way, such as
// with a TLS client certificate (RFC 6409 §4.3 leaves the means to the
// MSA). The recipients are still decided by the Handler.
type LoginWaiver interface {
	LoginWaived(ctx context.Context) bool
}

// requireAuth reports whether MAIL must wait for authentication. A
// panic in LoginWaived is reported and keeps the requirement.
func (s *session) requireAuth() bool {
	if !s.cfg.AuthRequired || s.authenticated {
		return false
	}

	w, ok := s.h.(LoginWaiver)
	if !ok {
		return true
	}

	waived := false

	func() {
		defer func() {
			if v := recover(); v != nil {
				s.panicked(v)
			}
		}()

		waived = w.LoginWaived(s.ctx)
	}()

	return !waived
}

// validXtext checks an xtext value (RFC 3461 §4): printable ASCII except
// "+" and "=", with "+" followed by two upper-case hex digits.
func validXtext(v string) bool {
	if v == "" || len(v) > maxAuthName {
		return false
	}

	for i := 0; i < len(v); i++ {
		c := v[i]

		switch {
		case c == '+':
			if i+2 >= len(v) || !upperHex(v[i+1]) || !upperHex(v[i+2]) {
				return false
			}

			i += 2
		case c < 33 || c > 126 || c == '=':
			return false
		}
	}

	return true
}

func upperHex(c byte) bool { return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') }

// validAuthParam checks MAIL's AUTH= parameter (RFC 4954 §5); its value is
// ignored and never passed on.
func validAuthParam(p Param) bool {
	return p.HasValue && (p.Value == "<>" || validXtext(p.Value))
}

// cmdSecurity runs STARTTLS or AUTH.
func (s *session) cmdSecurity(cmd Command) error {
	switch cmd.Verb {
	case "STARTTLS":
		return s.cmdStartTLS(cmd)
	case "XCLIENT":
		return s.cmdXClient(cmd)
	case "XFORWARD":
		return s.cmdXForward(cmd)
	}

	return s.cmdAuth(cmd)
}
