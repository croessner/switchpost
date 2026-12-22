package smtp

import (
	"bytes"
	"io"
	"net/netip"
	"strings"
	"unicode/utf8"
)

// Command is one parsed command line.
type Command struct {
	// Verb is the upper-cased command verb.
	Verb string
	// Arg is everything after the single SP that follows the verb. Only
	// MAIL and RCPT arguments may contain 8-bit octets; the address parsers
	// decide whether they are allowed. RFC 6531 §3.7.4 also allows UTF-8 in
	// VRFY and EXPN; add them here if those verbs are ever supported.
	Arg string
	// HasArg distinguishes "NOOP" from "NOOP " (the latter is refused).
	HasArg bool
}

// ParseCommand splits a command line (without CRLF) into verb and argument.
// The verb consists of ASCII letters and is matched case-insensitively. All
// C0 controls and DEL are refused anywhere in the line; trailing SP and an
// empty argument are syntax errors. 8-bit octets are refused (KindNonASCII)
// except in MAIL and RCPT arguments, whose SMTPUTF8 rules the address
// parsers apply.
func ParseCommand(line []byte) (Command, error) {
	for i, c := range line {
		if c < 0x20 || c == 0x7f {
			return Command{}, recoverable(KindSyntax, int64(i))
		}
	}

	i := 0
	for i < len(line) && isAlpha(line[i]) {
		i++
	}

	if i == 0 || (i < len(line) && line[i] != ' ') {
		return Command{}, recoverable(KindSyntax, int64(i))
	}

	cmd := Command{Verb: strings.ToUpper(string(line[:i]))}
	if i == len(line) {
		return cmd, nil
	}

	arg := line[i+1:]
	if len(arg) == 0 || arg[len(arg)-1] == ' ' {
		return Command{}, recoverable(KindSyntax, int64(len(line)-1))
	}

	if cmd.Verb != "MAIL" && cmd.Verb != "RCPT" {
		if j := firstNonASCII(arg); j >= 0 {
			return Command{}, recoverable(KindNonASCII, int64(i+1+j))
		}
	}

	cmd.Arg, cmd.HasArg = string(arg), true

	return cmd, nil
}

// NoArgument refuses an argument for commands that take none, such as
// DATA, RSET and QUIT (RFC 5321 §4.3.2: 501).
func NoArgument(cmd Command) error {
	if cmd.HasArg {
		return recoverable(KindUnexpectedArgument, int64(len(cmd.Verb)))
	}

	return nil
}

// Extensions lists the negotiated extensions that change command limits.
type Extensions struct {
	Size     bool
	SMTPUTF8 bool
	// Auth allows AUTH command lines of MaxAuthLine octets (RFC 4954 §4).
	Auth bool
	// DSN adds 100 octets to MAIL and 530 to RCPT (RFC 3461 §3, §5.4).
	DSN bool
	// PrivateMail adds privateMailExtra octets to MAIL for a private
	// parameter (ServerConfig.PrivateMailParam).
	PrivateMail bool
	// XClient allows XCLIENT lines of MaxXClientLine octets: a host name
	// and a hello name alone may each use 255.
	XClient bool
	// XForward does the same for XFORWARD.
	XForward bool
}

// MaxXClientLine is the longest XCLIENT command line, CRLF included.
const MaxXClientLine = 1024

// CheckCommandLength checks n, the length of a command line including CRLF,
// against the limit for verb: 512 octets (RFC 5321 §4.5.3.1.4), plus 26 for
// MAIL with SIZE (RFC 1870 §3), 10 for MAIL with SMTPUTF8 (RFC 6531
// §3.2), and with DSN 100 for MAIL and 530 for RCPT (RFC 3461 §3,
// §5.4: at least 1036 octets).
func CheckCommandLength(verb string, n int, ext Extensions) error {
	limit := MaxCommandLine

	if verb == "AUTH" && ext.Auth {
		limit = MaxAuthLine
	}

	if verb == "XCLIENT" && ext.XClient || verb == "XFORWARD" && ext.XForward {
		limit = MaxXClientLine
	}

	if ext.DSN {
		switch verb {
		case "MAIL":
			limit += dsnMailExtra
		case "RCPT":
			limit += dsnRcptExtra
		}
	}

	if verb == "MAIL" {
		if ext.Size {
			limit += 26
		}

		if ext.SMTPUTF8 {
			limit += 10
		}

		if ext.PrivateMail {
			limit += privateMailExtra
		}
	}

	if n > limit {
		return recoverable(KindLineTooLong, int64(limit))
	}

	return nil
}

// privateMailExtra is the MAIL line allowance of a private parameter.
const privateMailExtra = 256

// Command line allowances of the DSN extension (RFC 3461 §3).
const (
	dsnMailExtra = 100
	dsnRcptExtra = 530
)

// Path is a reverse-path or forward-path. Local and Domain keep the wire
// form (a quoted local part keeps its quotes, an address literal its
// brackets) so that relaying never rewrites an address. A source route is
// accepted and dropped (RFC 5321 §4.1.2, §3.3).
type Path struct {
	Local  string
	Domain string
	// Null marks the null reverse-path "<>".
	Null bool
	// Postmaster marks a RCPT path whose local part is "Postmaster" in any
	// case: the bare "<Postmaster>" form (empty Domain) and
	// "<postmaster@domain>" (RFC 5321 §4.5.1).
	Postmaster bool
}

// String renders the path with angle brackets.
func (p Path) String() string {
	switch {
	case p.Null:
		return "<>"
	case p.Postmaster && p.Domain == "":
		return "<" + p.Local + ">"
	}

	return "<" + p.Local + "@" + p.Domain + ">"
}

// NonASCII reports whether the path contains 8-bit octets.
func (p Path) NonASCII() bool { return hasNonASCII(p.Local) || hasNonASCII(p.Domain) }

// Param is one ESMTP parameter. Keyword is upper-cased.
type Param struct {
	Keyword  string
	Value    string
	HasValue bool
}

func (p Param) String() string {
	if p.HasValue {
		return p.Keyword + "=" + p.Value
	}

	return p.Keyword
}

// Lookup returns the parameter with the given upper-case keyword.
func Lookup(params []Param, keyword string) (Param, bool) {
	for _, p := range params {
		if p.Keyword == keyword {
			return p, true
		}
	}

	return Param{}, false
}

// MailOptions controls ParseMailFrom.
type MailOptions struct {
	// SMTPUTF8Offered reports that the server advertised SMTPUTF8 in this
	// session's EHLO reply.
	SMTPUTF8Offered bool
}

// MailFrom is a parsed MAIL argument.
type MailFrom struct {
	Path   Path
	Params []Param
	// SMTPUTF8 reports the SMTPUTF8 parameter; RCPT parsing of the same
	// transaction depends on it.
	SMTPUTF8 bool
	// Forwarded are the XFORWARD attributes an authorized peer sent for
	// this transaction, by name after xtext decoding; nil without the
	// command. One not sent is unknown, never the peer's own.
	Forwarded map[string]string
}

// ParseMailFrom parses the argument of MAIL: "FROM:" Reverse-path
// [SP Mail-parameters] (RFC 5321 §4.1.1.2, §4.1.2). No space is allowed
// after the colon (RFC 5321 §3.3); SwitchPost is strict here, unlike
// Postfix's default.
//
// With SMTPUTF8 offered, UTF-8 is accepted in the path and in parameter
// values (RFC 6531 §3.3); any non-ASCII then requires the valueless
// SMTPUTF8 parameter (RFC 6531 §3.4). Invalid UTF-8 is a syntax error.
// Without the offer, the SMTPUTF8 parameter is KindSMTPUTF8NotOffered
// (555, RFC 5321 §4.1.1.11) and non-ASCII is KindNonASCII.
func ParseMailFrom(arg string, o MailOptions) (MailFrom, error) {
	rest, ok := cutPrefixFold(arg, "FROM:")
	if !ok {
		return MailFrom{}, recoverable(KindSyntax, 0)
	}

	off := len(arg) - len(rest)

	var (
		path Path
		n    int
		err  error
	)

	if strings.HasPrefix(rest, "<>") {
		path, n = Path{Null: true}, 2
	} else {
		path, n, err = parsePath(rest, off)
		if err != nil {
			return MailFrom{}, err
		}
	}

	params, err := parseParams(rest[n:], off+n)
	if err != nil {
		return MailFrom{}, err
	}

	m := MailFrom{Path: path, Params: params}

	if p, ok := Lookup(params, "SMTPUTF8"); ok {
		switch {
		case !o.SMTPUTF8Offered:
			return MailFrom{}, recoverable(KindSMTPUTF8NotOffered, int64(off))
		case p.HasValue:
			return MailFrom{}, recoverable(KindSyntax, int64(off))
		}

		m.SMTPUTF8 = true
	}

	if !m.SMTPUTF8 && (path.NonASCII() || paramsNonASCII(params)) {
		if o.SMTPUTF8Offered {
			return MailFrom{}, recoverable(KindSMTPUTF8Required, int64(off))
		}

		return MailFrom{}, recoverable(KindNonASCII, int64(off))
	}

	return m, nil
}

// RcptOptions controls ParseRcptTo.
type RcptOptions struct {
	// SMTPUTF8 reports that this transaction's MAIL carried the SMTPUTF8
	// parameter.
	SMTPUTF8 bool
}

// RcptTo is a parsed RCPT argument.
type RcptTo struct {
	Path   Path
	Params []Param
}

// ParseRcptTo parses the argument of RCPT: "TO:" ("<Postmaster>" /
// Forward-path) [SP Rcpt-parameters] (RFC 5321 §4.1.1.3). The null path is
// refused. UTF-8 is accepted only when the transaction's MAIL carried
// SMTPUTF8.
func ParseRcptTo(arg string, o RcptOptions) (RcptTo, error) {
	rest, ok := cutPrefixFold(arg, "TO:")
	if !ok {
		return RcptTo{}, recoverable(KindSyntax, 0)
	}

	off := len(arg) - len(rest)

	if strings.HasPrefix(rest, "<>") {
		return RcptTo{}, recoverable(KindNullPathNotAllowed, int64(off))
	}

	var (
		path Path
		n    int
		err  error
	)

	if p, ok := cutPrefixFold(rest, "<Postmaster>"); ok {
		path, n = Path{Local: rest[1:11], Postmaster: true}, len(rest)-len(p)
	} else {
		path, n, err = parsePath(rest, off)
		if err != nil {
			return RcptTo{}, err
		}

		path.Postmaster = strings.EqualFold(path.Local, "Postmaster")
	}

	params, err := parseParams(rest[n:], off+n)
	if err != nil {
		return RcptTo{}, err
	}

	if !o.SMTPUTF8 && (path.NonASCII() || paramsNonASCII(params)) {
		return RcptTo{}, recoverable(KindNonASCII, int64(off))
	}

	return RcptTo{Path: path, Params: params}, nil
}

// ParseSize parses a SIZE value: 1*20DIGIT (RFC 1870 §3) without
// overflowing.
func ParseSize(v string) (uint64, error) {
	if v == "" || len(v) > 20 {
		return 0, recoverable(KindSyntax, 0)
	}

	var n uint64

	for i := range len(v) {
		c := v[i]
		if c < '0' || c > '9' {
			return 0, recoverable(KindSyntax, int64(i))
		}

		d := uint64(c - '0')
		if n > (^uint64(0)-d)/10 {
			return 0, recoverable(KindSyntax, int64(i))
		}

		n = n*10 + d
	}

	return n, nil
}

// parsePath parses "<" [A-d-l ":"] Mailbox ">" at the start of s and
// returns the path and the number of octets consumed.
func parsePath(s string, off int) (Path, int, error) {
	if !strings.HasPrefix(s, "<") {
		return Path{}, 0, recoverable(KindSyntax, int64(off))
	}

	i := 1

	if strings.HasPrefix(s[i:], "@") {
		n, err := parseSourceRoute(s[i:], off+i)
		if err != nil {
			return Path{}, 0, err
		}

		i += n
	}

	local, n, err := parseLocalPart(s[i:], off+i)
	if err != nil {
		return Path{}, 0, err
	}

	if len(local) > MaxLocalPart {
		return Path{}, 0, recoverable(KindLocalPartTooLong, int64(off+i))
	}

	i += n

	if i >= len(s) || s[i] != '@' {
		return Path{}, 0, recoverable(KindSyntax, int64(off+i))
	}

	i++

	domain, n, err := parseDomainOrLiteral(s[i:], off+i)
	if err != nil {
		return Path{}, 0, err
	}

	if len(domain) > MaxDomain {
		return Path{}, 0, recoverable(KindDomainTooLong, int64(off+i))
	}

	i += n

	if i >= len(s) || s[i] != '>' {
		return Path{}, 0, recoverable(KindSyntax, int64(off+i))
	}

	i++

	if i > MaxPath {
		return Path{}, 0, recoverable(KindPathTooLong, int64(off))
	}

	return Path{Local: local, Domain: domain}, i, nil
}

// parseSourceRoute consumes At-domain *("," At-domain) ":".
func parseSourceRoute(s string, off int) (int, error) {
	i := 0

	for {
		if i >= len(s) || s[i] != '@' {
			return 0, recoverable(KindSyntax, int64(off+i))
		}

		i++

		n, err := parseDomain(s[i:], off+i)
		if err != nil {
			return 0, err
		}

		i += n

		if i < len(s) && s[i] == ',' {
			i++

			continue
		}

		if i < len(s) && s[i] == ':' {
			return i + 1, nil
		}

		return 0, recoverable(KindSyntax, int64(off+i))
	}
}

// parseLocalPart parses Dot-string or Quoted-string.
func parseLocalPart(s string, off int) (string, int, error) {
	if strings.HasPrefix(s, `"`) {
		return parseQuoted(s, off)
	}

	i := 0
	atomStart := true

	for i < len(s) {
		c := s[i]

		switch {
		case c == '.':
			if atomStart {
				return "", 0, recoverable(KindSyntax, int64(off+i))
			}

			atomStart = true
			i++

			continue
		case isAtext(c):
			i++
		case c >= 0x80:
			n, err := utf8Run(s[i:], off+i)
			if err != nil {
				return "", 0, err
			}

			i += n
		default:
			if atomStart {
				return "", 0, recoverable(KindSyntax, int64(off+i))
			}

			return s[:i], i, nil
		}

		atomStart = false
	}

	return "", 0, recoverable(KindSyntax, int64(off+i))
}

func parseQuoted(s string, off int) (string, int, error) {
	i := 1

	for i < len(s) {
		c := s[i]

		switch {
		case c == '"':
			return s[:i+1], i + 1, nil
		case c == '\\':
			if i+1 >= len(s) || s[i+1] < 32 || s[i+1] > 126 {
				return "", 0, recoverable(KindSyntax, int64(off+i))
			}

			i += 2
		case c >= 32 && c <= 126:
			i++
		case c >= 0x80:
			n, err := utf8Run(s[i:], off+i)
			if err != nil {
				return "", 0, err
			}

			i += n
		default:
			return "", 0, recoverable(KindSyntax, int64(off+i))
		}
	}

	return "", 0, recoverable(KindSyntax, int64(off+i))
}

func parseDomainOrLiteral(s string, off int) (string, int, error) {
	if !strings.HasPrefix(s, "[") {
		n, err := parseDomain(s, off)

		return s[:n], n, err
	}

	end := strings.IndexByte(s, ']')
	if end < 0 {
		return "", 0, recoverable(KindSyntax, int64(off))
	}

	if !validAddressLiteral(s[1:end]) {
		return "", 0, recoverable(KindSyntax, int64(off))
	}

	return s[:end+1], end + 1, nil
}

// parseDomain parses sub-domain *("." sub-domain) with LDH labels, or
// U-labels when UTF-8 is allowed. U-labels are checked as valid UTF-8 only;
// IDNA validation is not part of this library.
func parseDomain(s string, off int) (int, error) {
	i := 0

	for {
		n, err := parseLabel(s[i:], off+i)
		if err != nil {
			return 0, err
		}

		i += n

		if i < len(s) && s[i] == '.' {
			i++

			continue
		}

		return i, nil
	}
}

// maxLabel is the DNS label limit (RFC 1035 §2.3.4). RFC 5321 only limits
// the whole domain, but a longer ASCII label can never resolve.
const maxLabel = 63

// parseLabel parses one sub-domain: Let-dig [Ldh-str], or a U-label.
func parseLabel(s string, off int) (n int, err error) {
	// The limit applies to ASCII labels only: a U-label may exceed 63
	// octets while its A-label fits (RFC 5890 §2.3.2.1), and IDNA
	// conversion is not part of this library.
	defer func() {
		if err == nil && n > maxLabel && !hasNonASCII(s[:n]) {
			n, err = 0, recoverable(KindSyntax, int64(off+maxLabel))
		}
	}()

	i := 0
	lastHyphen := false

	for i < len(s) {
		c := s[i]

		switch {
		case isAlpha(c) || isDigit(c):
			lastHyphen = false
			i++
		case c == '-' && i > 0:
			lastHyphen = true
			i++
		case c >= 0x80:
			n, err := utf8Run(s[i:], off+i)
			if err != nil {
				return 0, err
			}

			lastHyphen = false
			i += n
		default:
			if i == 0 || lastHyphen {
				return 0, recoverable(KindSyntax, int64(off+i))
			}

			return i, nil
		}
	}

	if i == 0 || lastHyphen {
		return 0, recoverable(KindSyntax, int64(off+i))
	}

	return i, nil
}

func validAddressLiteral(lit string) bool {
	tag, rest, ok := strings.Cut(lit, ":")
	if !ok {
		return validIPv4Literal(lit)
	}

	if strings.EqualFold(tag, "IPv6") {
		a, err := netip.ParseAddr(rest)

		return err == nil && a.Is6() && a.Zone() == ""
	}

	return isLdh(tag) && validDcontent(rest)
}

// validDcontent checks 1*dcontent of a General-address-literal.
func validDcontent(s string) bool {
	if s == "" {
		return false
	}

	for i := range len(s) {
		if c := s[i]; c < 33 || c > 126 || (c >= 91 && c <= 93) {
			return false
		}
	}

	return true
}

// validIPv4Literal checks Snum 3("." Snum) with Snum 0-255.
func validIPv4Literal(lit string) bool {
	parts := strings.Split(lit, ".")
	if len(parts) != 4 {
		return false
	}

	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}

		v := 0

		for i := range len(p) {
			if !isDigit(p[i]) {
				return false
			}

			v = v*10 + int(p[i]-'0')
		}

		if v > 255 {
			return false
		}
	}

	return true
}

// parseParams parses [SP esmtp-param *(SP esmtp-param)] covering the rest
// of the argument.
func parseParams(s string, off int) ([]Param, error) {
	if s == "" {
		return nil, nil
	}

	if s[0] != ' ' {
		return nil, recoverable(KindSyntax, int64(off))
	}

	var params []Param

	pos := off + 1

	for _, field := range strings.Split(s[1:], " ") {
		kw, val, hasVal := strings.Cut(field, "=")
		if !isKeyword(kw) {
			return nil, recoverable(KindSyntax, int64(pos))
		}

		if hasVal && !validESMTPValue(val) {
			return nil, recoverable(KindSyntax, int64(pos+len(kw)+1))
		}

		kw = strings.ToUpper(kw)
		if _, dup := Lookup(params, kw); dup {
			return nil, recoverable(KindDuplicateParameter, int64(pos))
		}

		params = append(params, Param{Keyword: kw, Value: val, HasValue: hasVal})
		pos += len(field) + 1
	}

	return params, nil
}

func validESMTPValue(v string) bool {
	if v == "" {
		return false
	}

	for i := 0; i < len(v); i++ {
		c := v[i]

		switch {
		case c >= 33 && c <= 126 && c != '=':
		case c >= 0x80:
			n, err := utf8Run(v[i:], 0)
			if err != nil {
				return false
			}

			i += n - 1
		default:
			return false
		}
	}

	return true
}

// utf8Run validates the run of non-ASCII octets at the start of s and
// returns its length.
func utf8Run(s string, off int) (int, error) {
	i := 0
	for i < len(s) && s[i] >= 0x80 {
		i++
	}

	if !utf8.ValidString(s[:i]) {
		return 0, recoverable(KindSyntax, int64(off))
	}

	return i, nil
}

func paramsNonASCII(params []Param) bool {
	for _, p := range params {
		if hasNonASCII(p.Value) {
			return true
		}
	}

	return false
}

func firstNonASCII(b []byte) int {
	for i, c := range b {
		if c >= 0x80 {
			return i
		}
	}

	return -1
}

func hasNonASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return true
		}
	}

	return false
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return s, false
	}

	return s[len(prefix):], true
}

func isAlpha(c byte) bool   { return c|0x20 >= 'a' && c|0x20 <= 'z' }
func isDigit(c byte) bool   { return c >= '0' && c <= '9' }
func isLetDig(c byte) bool  { return isAlpha(c) || isDigit(c) }
func isLdhChar(c byte) bool { return isLetDig(c) || c == '-' }

func isAtext(c byte) bool {
	return isAlpha(c) || isDigit(c) || strings.IndexByte("!#$%&'*+-/=?^_`{|}~", c) >= 0
}

func isKeyword(s string) bool {
	if s == "" || !isLetDig(s[0]) {
		return false
	}

	for i := 1; i < len(s); i++ {
		if !isLdhChar(s[i]) {
			return false
		}
	}

	return true
}

func isLdh(s string) bool {
	if s == "" || s[len(s)-1] == '-' || !isLetDig(s[0]) {
		return false
	}

	for i := range len(s) {
		if !isLdhChar(s[i]) {
			return false
		}
	}

	return true
}

// EncodeCommand writes "VERB[ SP arg]" CRLF after checking that neither part
// can inject a second command (the verb must be letters, the argument free
// of C0 controls and DEL) and that the line fits the limit for the verb and
// the extensions the server offered (CheckCommandLength). Nothing is
// written on error; a write failure loses synchronization.
func EncodeCommand(w io.Writer, verb, arg string, ext Extensions) error {
	line := verb
	if arg != "" {
		line += " " + arg
	}

	cmd, err := ParseCommand([]byte(line))
	if err != nil || cmd.Verb != strings.ToUpper(verb) {
		return recoverable(KindSyntax, 0)
	}

	if err := CheckCommandLength(cmd.Verb, len(line)+2, ext); err != nil {
		return err
	}

	if _, err := io.WriteString(w, line+"\r\n"); err != nil {
		return writeFailure(err)
	}

	return nil
}

// EncodeMail writes a MAIL command. The rendered argument is parsed back
// with the same grammar (SMTPUTF8 allowed only with the SMTPUTF8
// parameter) and must round-trip exactly, parameter by parameter
// (keywords upper-case); nothing is written otherwise.
// A quoted local part containing ">" is refused deliberately, although the
// grammar allows it.
func EncodeMail(w io.Writer, from Path, params []Param, ext Extensions) error {
	arg := "FROM:" + from.String() + renderParams(params)

	_, utf8Param := Lookup(params, "SMTPUTF8")

	m, err := ParseMailFrom(arg, MailOptions{SMTPUTF8Offered: utf8Param})
	if err != nil || strings.Contains(from.Local, ">") || m.Path.String() != from.String() || !sameParams(m.Params, params) {
		return recoverable(KindSyntax, 0)
	}

	return EncodeCommand(w, "MAIL", arg, ext)
}

// EncodeRcpt writes a RCPT command with the same checks as EncodeMail.
// smtputf8 reports that the transaction's MAIL carried SMTPUTF8.
func EncodeRcpt(w io.Writer, to Path, params []Param, smtputf8 bool, ext Extensions) error {
	arg := "TO:" + to.String() + renderParams(params)

	r, err := ParseRcptTo(arg, RcptOptions{SMTPUTF8: smtputf8})
	if err != nil || strings.Contains(to.Local, ">") || r.Path.String() != to.String() || !sameParams(r.Params, params) {
		return recoverable(KindSyntax, 0)
	}

	return EncodeCommand(w, "RCPT", arg, ext)
}

// sameParams reports whether parsed equals the caller's parameters one by
// one, so a keyword or value with an embedded SP cannot split into two.
func sameParams(parsed, want []Param) bool {
	if len(parsed) != len(want) {
		return false
	}

	for i := range parsed {
		if parsed[i] != want[i] {
			return false
		}
	}

	return true
}

func renderParams(params []Param) string {
	var b bytes.Buffer

	for _, p := range params {
		b.WriteByte(' ')
		b.WriteString(p.String())
	}

	return b.String()
}

// ParseMailbox parses a bare mailbox local@domain with the RCPT path
// grammar (RFC 5321 §4.1.2): no angle brackets, no source route, no
// null path and no bare Postmaster. It serves addresses that a policy
// script or an adapter introduces.
func ParseMailbox(s string) (Path, error) {
	if s == "" || strings.HasPrefix(s, "@") || strings.ContainsAny(s, "<>") {
		return Path{}, recoverable(KindSyntax, 0)
	}

	p, n, err := parsePath("<"+s+">", 0)
	if err != nil {
		return Path{}, err
	}

	if n != len(s)+2 || p.Null || p.Domain == "" {
		return Path{}, recoverable(KindSyntax, 0)
	}

	return p, nil
}

// CanonicalLocal is the canonical spelling of a parsed local part: a
// quoted string whose content is a dot-string loses its quotes and
// escapes, and any other keeps only the escapes it needs, so that
// equivalent spellings compare equal (RFC 5321 §4.1.2: "a" and "\a" in a
// quoted string are the same). A dot-string is returned unchanged.
func CanonicalLocal(local string) string {
	if len(local) < 2 || local[0] != '"' || local[len(local)-1] != '"' {
		return local
	}

	var b strings.Builder

	inner := local[1 : len(local)-1]
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) {
			i++
		}

		b.WriteByte(inner[i])
	}

	plain := b.String()
	if dotString(plain) {
		return plain
	}

	b.Reset()
	b.WriteByte('"')

	for i := range len(plain) {
		if plain[i] == '"' || plain[i] == '\\' {
			b.WriteByte('\\')
		}

		b.WriteByte(plain[i])
	}

	b.WriteByte('"')

	return b.String()
}

// dotString reports a Dot-string: atoms of atext or UTF-8 octets
// separated by single dots (RFC 5321 §4.1.2, RFC 6531 §3.3).
func dotString(s string) bool {
	if s == "" || s[0] == '.' || s[len(s)-1] == '.' || strings.Contains(s, "..") {
		return false
	}

	for i := range len(s) {
		if c := s[i]; c != '.' && !isAtext(c) && c < 0x80 {
			return false
		}
	}

	return true
}
