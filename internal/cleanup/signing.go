package cleanup

import (
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/dkimsign"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/luahost"
)

// Cleanup signs when it seals a message for the queue (M17.4): nothing changes
// the stored copy afterwards, and a change at delivery never touches a signed
// field. It signs with DKIM what the instance's own users, hosts and report
// generator send, for the domain of the From field, and seals with ARC what is
// passed on from outside. A message is one or the other, never both.

// signing holds the keys of one generation; nil signs nothing.
type signing struct {
	domains map[string][]*dkimsign.Signer
	clients []netip.Prefix
	arc     *dkimsign.Signer
}

// newSigning reads the keys. An unreadable one refuses the generation.
func newSigning(c config.Signing) (*signing, error) {
	if len(c.Domains) == 0 {
		return nil, nil //nolint:nilnil // nothing to sign is no error
	}

	s := &signing{domains: map[string][]*dkimsign.Signer{}}

	for name, d := range c.Domains {
		for _, k := range d.Keys {
			pem, err := credfile.ReadPEM(k.PrivateKey.FilePath())
			if err != nil {
				return nil, fmt.Errorf("cleanup.signing: key %s of %s: %w", k.Selector, name, err)
			}

			signer, err := dkimsign.New(name, k.Selector, pem)
			if err != nil {
				return nil, fmt.Errorf("cleanup.signing: key %s of %s: %w", k.Selector, name, err)
			}

			s.domains[name] = append(s.domains[name], signer)
		}
	}

	for _, p := range c.ClientIPs {
		s.clients = append(s.clients, netip.MustParsePrefix(p)) // validated at load
	}

	if c.ARCDomain != "" {
		s.arc = s.domains[c.ARCDomain][0]
	}

	return s, nil
}

// own reports mail of the instance's own users, hosts or report generator. A
// message srsmail prepared or a mailbox server redirects is somebody else's.
func (s *signing) own(b cleanupwire.Begin, system bool) bool {
	switch {
	case s == nil || b.Prepared || b.RedirectInput:
		return false
	case system || b.Account != "":
		return true
	default:
		a, err := netip.ParseAddr(b.ClientAddress)

		return err == nil && slices.ContainsFunc(s.clients, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
	}
}

// signs reports a message whose content must be staged, because its signature
// goes above it.
func (m *msg) signs() bool {
	s := m.g.signing

	return s.own(m.b, m.system) || s != nil && s.arc != nil && m.b.AuthResults != ""
}

// signatures returns the fields for the staged message as it will be stored
// below them: fields is its header section, preceded by what cleanup adds.
func (m *msg) signatures(st *staged, fields []luahost.Field) ([]byte, error) {
	if !st.sectionOK || !m.signs() {
		return nil, nil
	}

	header := make([]string, 0, len(m.b.Prepend)+len(fields))
	header = append(header, m.b.Prepend...)

	for _, f := range fields {
		header = append(header, dkimsign.Unfold(f.Raw))
	}

	s := m.g.signing
	now := m.s.cfg.Clock.Now()

	if !s.own(m.b, m.system) {
		return m.arcSet(st, header, now)
	}

	domain := authorDomain(header)

	signers := s.domains[domain]
	if len(signers) == 0 || dkimsign.Signed(header, domain) {
		return nil, nil
	}

	hash, err := st.bodyHash()
	if err != nil {
		return nil, err
	}

	var out []byte

	for _, signer := range signers {
		f, err := signer.Field(header, hash, dkimsign.Fields, now)
		if err != nil {
			return nil, err
		}

		out = append(out, f...)
	}

	return out, nil
}

// arcSet seals a message that is passed on, after the before_queue rules, which may
// have removed the last recipient elsewhere. A chain that cannot go on leaves the
// message as it is, and so does a DKIM2 message, which names its hops itself.
func (m *msg) arcSet(st *staged, header []string, now time.Time) ([]byte, error) {
	leaves := slices.ContainsFunc(m.b.Recipients, func(r cleanupwire.Recipient) bool {
		return r.Removed == nil && slices.Contains(m.b.SealRoutes, r.Route)
	})

	if m.dkim2 || !leaves {
		return nil, nil
	}

	hash, err := st.bodyHash()
	if err != nil {
		return nil, err
	}

	set, err := m.g.signing.arc.Seal(header, hash, m.b.AuthResults, arcPassed(m.b.Findings), now)
	if errors.Is(err, dkimsign.ErrChain) {
		m.s.cfg.OnUnsealed(m.qid)

		return nil, nil
	}

	return set, err
}

// arcPassed: a trusted filter found the chain valid.
func arcPassed(findings []cleanupwire.Finding) bool {
	return slices.ContainsFunc(findings, func(f cleanupwire.Finding) bool { return f.Check == "arc" && f.Result == "pass" })
}

// bodyHash hashes the staged body, which follows the empty line at st.end.
func (st *staged) bodyHash() ([]byte, error) {
	h := dkimsign.NewBodyHash()

	if !st.copyFrom(st.end+2, func(p []byte) bool { _, _ = h.Write(p); return true }) {
		return nil, errStaged
	}

	return h.Sum(), nil
}

var errStaged = errors.New("cleanup: staged message unreadable")

// authorDomain is the domain of the one mailbox in the one From field, as DNS
// writes it; empty without exactly one.
func authorDomain(header []string) string {
	value, found := "", false

	for _, f := range header {
		if name, v, _ := strings.Cut(f, ":"); strings.EqualFold(strings.TrimRight(name, " \t"), "From") {
			if found {
				return ""
			}

			value, found = v, true
		}
	}

	list, err := (&mail.AddressParser{}).ParseList(value)
	if err != nil || len(list) != 1 {
		return ""
	}

	return config.DomainKey(list[0].Address[strings.LastIndexByte(list[0].Address, '@')+1:])
}
