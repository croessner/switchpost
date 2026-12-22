package config

import (
	"math"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// queryParams returns the positional parameters of a PostgreSQL query
// outside string literals, quoted identifiers, dollar-quoted strings and
// comments.
func queryParams(q string) []string {
	var out []string

	for i := 0; i < len(q); {
		next, param := scanToken(q, i)
		if param {
			out = append(out, q[i:next])
		}

		i = next
	}

	return out
}

// scanToken returns the index after the token at i and whether it is a
// positional parameter.
func scanToken(q string, i int) (int, bool) {
	switch c := q[i]; {
	case escapeString(q, i):
		return skipEscaped(q, i+1), false
	case c == '\'' || c == '"':
		return skipQuoted(q, i, c), false
	case strings.HasPrefix(q[i:], "--"):
		return lineEnd(q, i), false
	case strings.HasPrefix(q[i:], "/*"):
		return skipComment(q, i), false
	case c == '$':
		j := i + 1
		for j < len(q) && q[j] >= '0' && q[j] <= '9' {
			j++
		}

		if j > i+1 {
			return j, true
		}

		return skipDollar(q, i), false
	default:
		return i + 1, false
	}
}

// escapeString reports an E'...' string starting at i.
func escapeString(q string, i int) bool {
	c := q[i]

	return (c == 'E' || c == 'e') && i+1 < len(q) && q[i+1] == '\'' && (i == 0 || !identByte(q[i-1]))
}

// lineEnd returns the index after the line comment at i.
func lineEnd(q string, i int) int {
	if j := strings.IndexByte(q[i:], '\n'); j >= 0 {
		return i + j + 1
	}

	return len(q)
}

// identByte reports a byte that may continue an identifier.
func identByte(b byte) bool {
	return b == '_' || b == '$' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b >= 0x80
}

// skipEscaped returns the index after an E'...' string, where a backslash
// escapes the next byte and a doubled quote continues it.
func skipEscaped(q string, i int) int {
	for j := i + 1; j < len(q); j++ {
		switch {
		case q[j] == '\\':
			j++
		case q[j] == '\'' && j+1 < len(q) && q[j+1] == '\'':
			j++
		case q[j] == '\'':
			return j + 1
		}
	}

	return len(q)
}

// skipComment returns the index after a block comment; PostgreSQL block
// comments nest.
func skipComment(q string, i int) int {
	depth := 0

	for j := i; j+1 < len(q); j++ {
		switch {
		case q[j] == '/' && q[j+1] == '*':
			depth++
			j++
		case q[j] == '*' && q[j+1] == '/':
			depth--
			j++

			if depth == 0 {
				return j + 1
			}
		}
	}

	return len(q)
}

// skipQuoted returns the index after a quoted run; a doubled quote
// continues it.
func skipQuoted(q string, i int, quote byte) int {
	for j := i + 1; j < len(q); j++ {
		if q[j] == quote {
			if j+1 < len(q) && q[j+1] == quote {
				j++

				continue
			}

			return j + 1
		}
	}

	return len(q)
}

// skipDollar returns the index after a dollar-quoted string $tag$...$tag$,
// or after the dollar sign alone.
func skipDollar(q string, i int) int {
	j := i + 1
	for j < len(q) && (q[j] == '_' || q[j] >= 'a' && q[j] <= 'z' || q[j] >= 'A' && q[j] <= 'Z' || q[j] >= '0' && q[j] <= '9') {
		j++
	}

	if j >= len(q) || q[j] != '$' {
		return i + 1
	}

	tag := q[i : j+1]
	if k := strings.Index(q[j+1:], tag); k >= 0 {
		return j + 1 + k + len(tag)
	}

	return len(q)
}

// validateLookupHelper checks the optional lookup program (M4.4 WP-1): a
// socket, peers in range and maps whose query takes the key as its one
// parameter, through a PostgreSQL profile.
func validateLookupHelper(c *Config, fail func(Code, Path, string, ...Source)) {
	h, hp := c.LookupHelper, Path{"lookup.helper"}

	if h.Socket == "" {
		if len(h.Providers) > 0 {
			fail(CodeRequired, hp.Child("lookup.socket"), "the helper's socket path")
		}

		return
	}

	if len(h.Providers) == 0 {
		fail(CodeRequired, hp.Child("lookup.providers"), "at least one map")
	}

	// The length prefix of the largest request and reply must fit the
	// digits.
	if d := int64(len(strconv.FormatInt(max(h.MaxQueryBytes, h.MaxReplyBytes), 10))); d > h.MaxLengthDigits {
		fail(CodeConflict, hp.Child("lookup.max_length_digits"), "at least the digits of the largest request or reply")
	}

	queues := queueProfiles(c)

	for i, u := range h.PeerUIDs {
		if u < 0 || u > math.MaxUint32 {
			fail(CodeInvalidValue, hp.Child("lookup.peer_uids").Index(i), "a user ID")
		}
	}

	for _, name := range sortedKeys(h.Providers) {
		p, pp := h.Providers[name], hp.Child("lookup.providers").Child(name)

		if name == "" || strings.ContainsAny(name, " \t\r\n,:") {
			fail(CodeInvalidValue, pp, "a map name without spaces, commas or colons")
		}

		validateProvider(c, p, pp, queues, fail)
	}

	validateDirectories(c, fail)
}

// providerCheck is what a map's type asks of its profile and query.
type providerCheck struct {
	module  string // whose profiles it names
	known   bool
	query   bool
	allowed string
}

func checkProvider(c *Config, p LookupProvider) providerCheck {
	out := providerCheck{module: p.Type}

	switch p.Type {
	case "postgresql":
		_, out.known = c.PostgreSQL[p.ProfileRef]
		out.query, out.allowed = onlyKeyParam(p.Query), "a query whose only parameter is $1, the key"
	case "mysql", "mariadb":
		_, out.known = c.MySQL[p.ProfileRef]
		out.module, out.query, out.allowed = "mysql", MySQLParams(p.Query) > 0, "a query with ? where the key goes"
	case "ldap":
		_, out.known = c.LDAP[p.ProfileRef]
		out.query = validTemplate(p.Query) && strings.HasPrefix(p.Query, "(") && strings.HasSuffix(p.Query, ")")
		out.allowed = "a filter in parentheses with {key}, or with {local} and {domain} of an address"
	case "redis":
		_, out.known = c.Redis[p.ProfileRef]
		out.query = validTemplate(p.Query) && validRedisCommand(p.Query)
		out.allowed = "GET key, HGET key field, SMEMBERS key or LRANGE key start stop with {key}, or with {local} and {domain} of an address"
	}

	return out
}

// validateProvider checks one map against its type.
func validateProvider(c *Config, p LookupProvider, pp Path, queues map[string]bool, fail func(Code, Path, string, ...Source)) {
	check := checkProvider(c, p)

	switch {
	case !check.known:
		fail(CodeUnknownReference, pp.Child("lookup.profile_ref"), "the name of a "+check.module+".profiles entry")
	case p.Type == "postgresql" && queues[dbIdentity(c.PostgreSQL[p.ProfileRef])]:
		// The queue's role could read every message.
		fail(CodeConflict, pp.Child("lookup.profile_ref"), "a database role of its own, not that of a queue store")
	}

	if !check.query {
		fail(CodeInvalidValue, pp.Child("lookup.query"), check.allowed)
	}

	switch ldap := p.Type == "ldap"; {
	case ldap && p.BaseDN == "":
		fail(CodeRequired, pp.Child("lookup.base_dn"), "the search base of an LDAP map")
	case ldap && len(p.Attributes) == 0:
		fail(CodeRequired, pp.Child("lookup.attributes"), "the attributes whose values are the result")
	case !ldap && (p.BaseDN != "" || p.Scope != "" || len(p.Attributes) > 0):
		fail(CodeConflict, pp.Child("lookup.base_dn"), "lookup.base_dn, lookup.scope and lookup.attributes for lookup.type ldap only")
	}
}

// validTemplate allows the placeholders of a filter or command, at least one
// of them, and no other brace.
func validTemplate(q string) bool {
	rest := strings.NewReplacer("{key}", "", "{local}", "", "{domain}", "").Replace(q)

	return rest != q && !strings.ContainsAny(rest, "{}")
}

// validRedisCommand allows the reading commands with their exact number of
// arguments, separated by single spaces.
func validRedisCommand(q string) bool {
	f := strings.Split(q, " ")
	want := map[string]int{"GET": 2, "HGET": 3, "SMEMBERS": 2, "LRANGE": 4}[f[0]]

	return len(f) == want && !slices.Contains(f, "")
}

// MySQLParams counts the placeholders of a MySQL or MariaDB query outside
// strings, quoted identifiers and comments; each takes the key.
func MySQLParams(q string) int {
	n := 0

	for i := 0; i < len(q); {
		switch c := q[i]; {
		case c == '\'' || c == '"':
			i = skipEscapedQuote(q, i, c)
		case c == '`':
			i = skipQuoted(q, i, c)
		case c == '#', strings.HasPrefix(q[i:], "-- "), strings.HasPrefix(q[i:], "--\t"), strings.HasPrefix(q[i:], "--\n"):
			i = lineEnd(q, i)
		case strings.HasPrefix(q[i:], "/*"):
			end := strings.Index(q[i+2:], "*/")
			if end < 0 {
				return n
			}

			i += end + 4
		default:
			if c == '?' {
				n++
			}

			i++
		}
	}

	return n
}

// skipEscapedQuote returns the index after a string in which a backslash or
// a doubled quote escapes the quote.
func skipEscapedQuote(q string, i int, quote byte) int {
	for j := i + 1; j < len(q); j++ {
		switch {
		case q[j] == '\\':
			j++
		case q[j] == quote && j+1 < len(q) && q[j+1] == quote:
			j++
		case q[j] == quote:
			return j + 1
		}
	}

	return len(q)
}

// LocalEndpoint reports a socket path or a loopback address: the only
// places a directory may be reached without TLS.
func LocalEndpoint(e string) bool {
	if strings.HasPrefix(e, "/") {
		return true
	}

	host, _, err := net.SplitHostPort(e)
	if err != nil {
		return false
	}

	a, err := netip.ParseAddr(host)

	return host == "localhost" || err == nil && a.Unmap().IsLoopback()
}

// validDirectory is a socket path or host:port.
func validDirectory(e string) bool {
	if strings.HasPrefix(e, "/") {
		return filepath.Clean(e) == e && len(e) <= 100
	}

	return !strings.HasPrefix(e, "unix:") && validNextHop(e)
}

const directoryForm = "host:port or an absolute socket path"

// validateDirectories checks the LDAP, MySQL and Redis profiles: a
// credential never crosses a network without verified TLS.
func validateDirectories(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.LDAP) {
		validateLDAP(c.LDAP[name], Path{"ldap.profiles", name}, c.TLS, fail)
	}

	for _, name := range sortedKeys(c.MySQL) {
		p, pp := c.MySQL[name], Path{"mysql.profiles", name}
		if !validDirectory(p.Endpoint) {
			fail(CodeInvalidValue, pp.Child("mysql.endpoint"), directoryForm)
		}

		validateDirectoryTLS([]string{p.Endpoint}, p.TLSProfile, pp.Child("mysql.tls_profile_ref"), c.TLS, fail)

		if !p.Password.IsSet() && !strings.HasPrefix(p.Endpoint, "/") {
			fail(CodeRequired, pp.Child("mysql.password"), "a password file; only a socket may identify the user by itself")
		}
	}

	for _, name := range sortedKeys(c.Redis) {
		p, pp := c.Redis[name], Path{"redis.profiles", name}
		for i, a := range p.Addresses {
			if !validDirectory(a) {
				fail(CodeInvalidValue, pp.Child("redis.addresses").Index(i), directoryForm)
			}
		}

		validateDirectoryTLS(p.Addresses, p.TLSProfile, pp.Child("redis.tls_profile_ref"), c.TLS, fail)

		if p.Username != "" && !p.Password.IsSet() {
			fail(CodeRequired, pp.Child("redis.password"), "a password file with redis.username")
		}
	}
}

func validateDirectoryTLS(endpoints []string, ref Ref, p Path, tls map[string]TLSProfile, fail func(Code, Path, string, ...Source)) {
	if ref == "" {
		if slices.ContainsFunc(endpoints, func(e string) bool { return !LocalEndpoint(e) }) {
			fail(CodeRequired, p, "a tls.profiles entry; only a socket or a loopback address may go without TLS")
		}

		return
	}

	if _, ok := tls[string(ref)]; !ok {
		fail(CodeUnknownReference, p, "the name of a tls.profiles entry")
	}
}

func validateLDAP(p LDAPProfile, pp Path, tls map[string]TLSProfile, fail func(Code, Path, string, ...Source)) {
	sockets := 0

	for i, e := range p.Endpoints {
		if !validDirectory(e) {
			fail(CodeInvalidValue, pp.Child("ldap.endpoints").Index(i), directoryForm)
		}

		if strings.HasPrefix(e, "/") {
			sockets++
		}
	}

	switch {
	case p.TLSMode == "none" && p.TLSProfile != "":
		fail(CodeConflict, pp.Child("ldap.tls_mode"), "implicit or starttls with ldap.tls_profile_ref")
	case p.TLSMode != "none" && p.TLSProfile == "":
		fail(CodeRequired, pp.Child("ldap.tls_profile_ref"), "a tls.profiles entry with this ldap.tls_mode")
	case p.TLSMode != "none" && sockets > 0:
		fail(CodeConflict, pp.Child("ldap.tls_mode"), "none for a socket")
	default:
		validateDirectoryTLS(p.Endpoints, p.TLSProfile, pp.Child("ldap.tls_profile_ref"), tls, fail)
	}

	validateLDAPBind(p, pp, sockets == len(p.Endpoints), tls, fail)
}

// validateLDAPBind checks the login; sockets tells that every endpoint is
// one, which identifies the helper by its user.
func validateLDAPBind(p LDAPProfile, pp Path, sockets bool, tls map[string]TLSProfile, fail func(Code, Path, string, ...Source)) {
	simple := p.BindDN != "" && p.BindPassword.IsSet()

	switch {
	case p.Bind == "simple" && !simple:
		fail(CodeRequired, pp.Child("ldap.bind_dn"), "ldap.bind_dn and ldap.bind_password with ldap.bind simple")
	case p.Bind != "simple" && (p.BindDN != "" || p.BindPassword.IsSet()):
		fail(CodeConflict, pp.Child("ldap.bind_dn"), "no ldap.bind_dn or ldap.bind_password with ldap.bind "+p.Bind)
	case p.Bind == "external" && !sockets && len(tls[string(p.TLSProfile)].Certificates) == 0:
		fail(CodeConflict, pp.Child("ldap.bind"), "sockets, or a TLS profile with a client certificate, for ldap.bind external")
	}
}

// onlyKeyParam reports whether $1 is the query's only parameter.
func onlyKeyParam(q string) bool {
	params := queryParams(q)
	ok := len(params) > 0

	for _, p := range params {
		ok = ok && p == "$1"
	}

	return ok
}

// dbIdentity is what makes two profiles the same database role: roles
// are cluster-wide, so the database does not count.
// The endpoint is compared as the socket it names.
func dbIdentity(p PostgreSQLProfile) string {
	if host, port, err := PostgreSQLEndpoint(p.Endpoint); err == nil {
		return strings.ToLower(host) + "\x00" + strconv.Itoa(int(port)) + "\x00" + p.Username
	}

	return p.Endpoint + "\x00" + p.Username
}

// queueProfiles are the database identities of every PostgreSQL queue
// store.
func queueProfiles(c *Config) map[string]bool {
	out := map[string]bool{}

	for _, in := range c.Instances {
		if p, ok := c.PostgreSQL[string(in.Store.ProfileRef)]; ok && in.Store.Type == "postgresql" {
			out[dbIdentity(p)] = true
		}
	}

	return out
}
