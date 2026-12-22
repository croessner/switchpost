package receive

import (
	"bytes"
	"context"
	"errors"
	"net/mail"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/smtp"
)

// Canonical rewriting of visible addresses (canonical.classes header_sender
// and header_recipient, M10.5; ARCHITECTURE "Canonical rewriting and
// automatic blind copies"): on submission listeners only, one to one with
// the maps of the envelope classes. Only the address itself changes: display
// names, comments, groups and folding stay byte for byte.

var headerClasses = map[string][]string{
	"header_sender":    {"From", "Sender", "Reply-To"},
	"header_recipient": {"To", "Cc"},
}

// signatureFields name a signature the change would break: a message that
// carries one was signed by its sender and stays as it is.
var signatureFields = []string{"DKIM-Signature", "DKIM2-Signature", "ARC-Message-Signature"}

// maxCanonicalLookups bounds the different addresses of one message.
const maxCanonicalLookups = 1000

// rewritesHeaders reports whether the session's messages take part: mail a
// client submits, not copies srsmail prepared or redirects a mailbox server
// passes on, which are other people's messages.
func (s *session) rewritesHeaders() bool {
	return s.p.Rules != nil && s.p.Rules.canonical != nil && len(s.p.Rules.canonical.headers) > 0 &&
		s.ingress == "submission" && !s.prepared && !s.redirectInput()
}

// canonicalHeaders rewrites the visible addresses of the spooled message. The
// end_of_headers rules see both forms: scan holds the received one and is
// checked before anything changes. It reports whether it changed the header.
func (s *session) canonicalHeaders(ctx context.Context, scan *headerScan, sp *spool) (bool, smtp.Reply) {
	if !s.rewritesHeaders() {
		return false, smtp.Reply{}
	}

	if sp == nil {
		return false, replyDataDefer
	}

	fields, bodyAt, err := parseHeader(sp.f, sp.n)
	if errors.Is(err, errHeaderTooLarge) {
		return false, replyHeaderTooBig
	} else if err != nil {
		return false, replyDataDefer
	}

	if !headerEnded(sp, bodyAt) || slices.ContainsFunc(fields, func(f headerField) bool { return named(f.name, signatureFields) }) {
		return false, smtp.Reply{}
	}

	out, changed, ok := s.p.Rules.rewriteFields(ctx, fields)
	if !ok {
		return false, replyLookup
	}

	if !changed {
		return false, smtp.Reply{}
	}

	if scan != nil {
		if rp := s.headerCheck(ctx, scan); rp.Code != 0 {
			return false, rp
		}
	}

	if err := sp.applyEdits([]milterEdits{{filter: "canonical", replace: true, header: out}}); err != nil {
		s.logger().Warn("rewriting header addresses failed", "error", err)

		return false, replyDataDefer
	}

	return true, smtp.Reply{}
}

func named(name string, list []string) bool {
	return slices.ContainsFunc(list, func(n string) bool { return strings.EqualFold(n, name) })
}

// rewriteFields returns the fields with their canonical addresses; ok is
// false after a failed lookup.
func (r *rules) rewriteFields(ctx context.Context, fields []headerField) (out []headerField, changed, ok bool) {
	ctx, cancel := newBudget(r.limit("end_of_headers")).within(ctx)
	defer cancel()

	out = slices.Clone(fields)

	for class, names := range r.canonical.headers {
		done := map[string]string{}

		for i, f := range fields {
			if !named(f.name, names) {
				continue
			}

			colon := bytes.IndexByte(f.raw, ':') + 1
			value := string(f.raw[colon:])

			list, err := parseAddresses(value)
			if err != nil {
				// Not an address list: the header rules judge it.
				r.log.Info("canonical header field left unchanged", "class", class, "field", f.name, "reason", "not an address list")

				continue
			}

			if !r.resolveAddresses(ctx, r.canonical.headerMaps(class), list, done) {
				return nil, false, false
			}

			next := replaceAddresses(value, done)
			if next == value {
				continue
			}

			if !sameList(list, next, done) {
				r.log.Warn("canonical header field left unchanged", "class", class, "field", f.name, "reason", "the address cannot be replaced safely")

				continue
			}

			out[i].raw, changed = append(slices.Clone(f.raw[:colon]), next...), true
		}
	}

	return out, changed, true
}

// resolveAddresses looks up each address once; done maps the received
// address, its domain folded, to its canonical form.
func (r *rules) resolveAddresses(ctx context.Context, maps []namedMap, list []*mail.Address, done map[string]string) bool {
	for _, a := range list {
		key := config.CanonicalKey(a.Address)
		if _, ok := done[key]; ok {
			continue
		}

		if len(done) >= maxCanonicalLookups {
			r.log.Warn("canonical header rewriting stopped", "reason", "too many addresses")

			return false
		}

		to, ok := r.rewrite(ctx, maps, a.Address)
		if !ok {
			return false
		}

		done[key] = to
	}

	return true
}

func parseAddresses(value string) ([]*mail.Address, error) {
	p := mail.AddressParser{WordDecoder: &lenientWords}

	return p.ParseList(strings.TrimSpace(strings.NewReplacer("\r\n", "").Replace(value)))
}

// sameList checks a rewritten field by reading it again: the same people in
// the same order, each with the canonical address.
func sameList(before []*mail.Address, value string, done map[string]string) bool {
	after, err := parseAddresses(value)
	if err != nil || len(after) != len(before) {
		return false
	}

	for i, a := range after {
		if a.Name != before[i].Name || !sameAddress(a.Address, done[config.CanonicalKey(before[i].Address)]) {
			return false
		}
	}

	return !longLine(value)
}

// longLine reports a line that with its field name could exceed the 998 octets
// of RFC 5322 §2.1.1.
func longLine(value string) bool {
	return slices.ContainsFunc(strings.Split(value, "\r\n"), func(l string) bool { return len(l) > 980 })
}

// replaceAddresses replaces each address of a raw field value that done maps
// to another one. It walks over quoted strings and comments, so an address
// in a display name stays.
func replaceAddresses(value string, done map[string]string) string {
	var b strings.Builder

	for i := 0; i < len(value); {
		end := i + 1

		switch c := value[i]; {
		case c == '(':
			end = commentEnd(value, i)
		case c == '"' || atext(c):
			local := i

			if c == '"' {
				local = quotedEnd(value, i)
			} else {
				for local < len(value) && (atext(value[local]) || value[local] == '.') {
					local++
				}
			}

			end = local

			if local < len(value) && value[local] == '@' {
				end = local + 1
				for end < len(value) && (atext(value[end]) || value[end] == '.') {
					end++
				}

				b.WriteString(canonicalSpec(value[i:local], value[local+1:end], done))

				i = end

				continue
			}
		}

		b.WriteString(value[i:end])

		i = end
	}

	return b.String()
}

// canonicalSpec is local@domain or its canonical form. Where only the domain
// changes, the local part keeps its spelling, quotes included.
func canonicalSpec(local, domain string, done map[string]string) string {
	plain := unquoteLocal(local)

	to, ok := done[config.CanonicalKey(plain+"@"+domain)]
	if !ok || sameAddress(to, plain+"@"+domain) {
		return local + "@" + domain
	}

	if at := strings.LastIndexByte(to, '@'); to[:at] == plain {
		return local + to[at:]
	}

	return to
}

func unquoteLocal(l string) string {
	if len(l) < 2 || l[0] != '"' {
		return l
	}

	var b strings.Builder

	for i := 1; i < len(l)-1; i++ {
		if l[i] == '\\' && i+1 < len(l)-1 {
			i++
		}

		b.WriteByte(l[i])
	}

	return b.String()
}

// atext is a character of an atom (RFC 5322 §3.2.3), UTF-8 included (RFC
// 6532 §3.2).
func atext(c byte) bool {
	return c >= 0x80 || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-/=?^_`{|}~", c) >= 0
}

func quotedEnd(v string, i int) int {
	for j := i + 1; j < len(v); j++ {
		switch v[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}

	return len(v)
}

func commentEnd(v string, i int) int {
	depth := 0

	for j := i; j < len(v); j++ {
		switch v[j] {
		case '\\':
			j++
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return j + 1
			}
		}
	}

	return len(v)
}
