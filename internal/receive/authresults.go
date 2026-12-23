package receive

import (
	"cmp"
	"errors"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/authres"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/receive/milter"
	"github.com/croessner/switchpost/smtp"
)

// SwitchPost evaluates neither SPF nor DKIM, DMARC or ARC. A filter the instance
// names in smtpd.finding_sources does, and says so in an Authentication-Results
// field it adds under the instance's own authserv-id (M17.4). Only that field of
// that filter in that transaction is a finding: what the message brought along
// under the same name was removed before any filter saw it.

const arField = "Authentication-Results"

// findingPolicy names the instance's authserv-id and the checks taken from each
// trusted filter.
type findingPolicy struct {
	id      string
	sources map[string][]string
}

func newFindingPolicy(ic config.Instance) *findingPolicy {
	if len(ic.FindingSources) == 0 {
		return nil
	}

	p := &findingPolicy{id: cmp.Or(ic.AuthservID, ic.DKIM2.AuthservID, ic.Hostname), sources: map[string][]string{}}

	for _, s := range ic.FindingSources {
		p.sources[s.MilterRef] = s.Checks
	}

	return p
}

// authChecks are the findings of one transaction, in the order they came.
type authChecks struct{ list []authCheck }

type authCheck struct {
	source string
	authres.Result
}

// unknownResult is what a rule sees of a check without a finding.
const unknownResult = "unknown"

// result is the finding of a check a rule decides on. A check may have several:
// one passing signature is enough for DKIM, and for SPF the envelope sender's
// identity counts before the HELO name's.
func (c *authChecks) result(check string) string {
	if c == nil {
		return unknownResult
	}

	var of []authCheck

	for _, x := range c.list {
		if x.Method == check {
			of = append(of, x)
		}
	}

	if check == "spf" {
		if sender := slices.DeleteFunc(slices.Clone(of), func(x authCheck) bool { return x.Prop("smtp", "mailfrom") == "" }); len(sender) > 0 {
			of = sender
		}
	}

	if len(of) == 0 {
		return unknownResult
	}

	if check == "dkim" && slices.ContainsFunc(of, func(x authCheck) bool { return x.Value == "pass" }) {
		return "pass"
	}

	return of[0].Value
}

// takeResults keeps what a trusted filter added. A field of the instance's own
// authserv-id that does not parse is no finding.
func (s *session) takeResults(filter string, mods []milter.Modification) {
	p := s.p.Findings
	if p == nil || s.checked == nil {
		return
	}

	checks, trusted := p.sources[filter]
	if !trusted {
		return
	}

	for _, m := range mods {
		if m.Kind != milter.ModAddHeader && m.Kind != milter.ModInsHeader || !strings.EqualFold(m.Name, arField) || !authres.SameAuthserv(authres.AuthservID(m.Value), p.id) {
			continue
		}

		_, results, err := authres.Parse(m.Value)
		if err != nil {
			s.logger().Warn("results of a trusted filter not read", "milter", filter, "session", s.sid, "error", err)

			continue
		}

		for _, r := range results {
			if len(s.checked.list) < cleanupwire.MaxFindings && (len(checks) == 0 || slices.Contains(checks, r.Method)) {
				s.checked.list = append(s.checked.list, authCheck{source: "milter:" + filter, Result: r})
			}
		}
	}
}

// ownAuthservIDs are the names under which only this instance, its daemon and its
// trusted filters may report.
func (s *session) ownAuthservIDs() []string {
	var ids []string

	if s.verifies() {
		ids = append(ids, s.p.DKIM2.AuthservID)
	}

	if s.p.Findings != nil && !s.prepared {
		ids = append(ids, s.p.Findings.id)
	}

	return ids
}

// stripForged removes every received Authentication-Results field that claims one
// of the instance's authserv-ids (RFC 8601 §5), so no rule, filter or hook trusts
// one. It reports whether a field was removed.
func (s *session) stripForged(sp *spool) (bool, smtp.Reply) {
	ids := s.ownAuthservIDs()
	if len(ids) == 0 {
		return false, smtp.Reply{}
	}

	if sp == nil {
		return false, replyDataDefer
	}

	removed, err := sp.dropFields(func(f headerField) bool {
		return strings.EqualFold(f.name, arField) && slices.ContainsFunc(ids, func(id string) bool { return authres.SameAuthserv(authres.AuthservID(f.milterValue(false)), id) })
	})
	if err != nil {
		s.logger().Warn("forged results not removed", "session", s.sid, "error", err)

		return false, replyDataDefer
	}

	return removed, smtp.Reply{}
}

// dropFields rewrites the header section without the fields drop names, in one
// pass however many there are.
func (sp *spool) dropFields(drop func(headerField) bool) (bool, error) {
	fields, _, err := parseHeader(sp.f, sp.n)
	if err != nil {
		return false, err
	}

	kept := slices.DeleteFunc(slices.Clone(fields), drop)
	if len(kept) == len(fields) {
		return false, nil
	}

	return true, sp.applyEdits([]milterEdits{{filter: "switchpost", replace: true, header: kept}})
}

// maxAuthResults bounds the results that go to cleanup.
const maxAuthResults = 8 << 10

// authResults are the findings for an ARC set (RFC 8617 §4.1.1): for a message
// from outside of which a copy leaves for another host. Nothing is sealed without
// a finding, or on mail one of our own submitted.
func (s *session) authResults() (string, []string) {
	if s.p.Findings == nil || s.checked == nil || len(s.checked.list) == 0 || s.account() != "" || s.prepared {
		return "", nil
	}

	var routes []string

	for _, r := range s.rcpts {
		if r.Removed == nil && s.p.Onward[r.Route] && !slices.Contains(routes, r.Route) {
			routes = append(routes, r.Route)
		}
	}

	if len(routes) == 0 {
		return "", nil
	}

	out := []string{s.p.Findings.id}
	for _, r := range s.checked.list {
		out = append(out, r.String())
	}

	v := strings.Join(out, "; ")
	if len(v) > maxAuthResults {
		return "", nil
	}

	return v, routes
}

// arcFields are the ARC fields of the spooled message, for a comparison.
func (sp *spool) arcFields() (string, error) {
	fields, _, err := parseHeader(sp.f, sp.n)
	if err != nil {
		return "", err
	}

	var b strings.Builder

	for _, f := range fields {
		if len(f.name) >= 4 && strings.EqualFold(f.name[:4], "ARC-") {
			b.Write(f.raw)
		}
	}

	return b.String(), nil
}

// arcChain are the message's ARC fields before any filter ran, for keepARC.
func (s *session) arcChain(sp *spool) (string, smtp.Reply) {
	if s.p.Findings == nil || sp == nil {
		return "", smtp.Reply{}
	}

	chain, err := sp.arcFields()
	if err != nil {
		return "", replyDataDefer
	}

	return chain, smtp.Reply{}
}

// orReply is first, or what next says when first lets the message through.
func orReply(first smtp.Reply, next func() smtp.Reply) smtp.Reply {
	if first.Code != 0 {
		return first
	}

	return next()
}

// keepARC gives up what a filter found about the ARC chain when the chain is no
// longer the one it saw: another filter, a hook or the filter itself changed it.
func (s *session) keepARC(sp *spool, before string) smtp.Reply {
	if s.p.Findings == nil || sp == nil || s.checked.result("arc") == unknownResult {
		return smtp.Reply{}
	}

	now, err := sp.arcFields()
	if err != nil {
		return replyDataDefer
	}

	if now != before {
		s.checked.list = slices.DeleteFunc(s.checked.list, func(c authCheck) bool { return c.Method == "arc" })
	}

	return smtp.Reply{}
}

// onward names the routes that lead to another host's mail system.
func onward(routes map[string]config.Route) map[string]bool {
	out := map[string]bool{}

	for name, r := range routes {
		if r.Transport == "smtp" || r.Transport == "grpc" {
			out[name] = true
		}
	}

	return out
}

var errDKIM2Field = errors.New("dkim2: invalid field name")

// addOnTop writes fields above the header section.
func (sp *spool) addOnTop(top []headerField) error {
	fields, _, err := parseHeader(sp.f, sp.n)
	if err != nil {
		return err
	}

	return sp.applyEdits([]milterEdits{{filter: "dkim2", replace: true, header: append(top, fields...)}})
}
