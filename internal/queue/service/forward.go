package service

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// revision marks a forwarded copy for DKIM2 transit revision in deliver
// (dkim2.forward, M3.5 WP-7c4b, WP-7c4c) and narrows c to it. A copy is
// forwarded when nobody submitted the mail and it is no generated report
// (submitted mail is signed, reports have their own route), the
// reverse-path is not null (the daemon never revises <>), the route is
// no final delivery, and the recipient has one visible path whose
// address it replaced.
//
//   - A message with one such copy, whose received RCPT led to it alone,
//     is revised through the revise route.
//   - Any other is a fan-out: with dkim2.batch_revise_capability, each
//     forwarded copy carries the message's complete copy set, local ones
//     included, for the batch route, which marks the copies as exploded.
//     Two copies revised alone would read downstream as a replay (draft -11 §12.5). A set the batch route cannot take
//     (an automatic copy, an onward copy that is no forward, more than
//     32 copies) leaves every copy unrevised.
//
// A copy leaves with the forwarder-owned reverse-path at its received
// recipient's domain, signed under that domain, so d= and mf= align and
// custody follows the received rt= (draft -11 §§10, 11; dkim2d
// "Complete fanout revision"). Bounces from later hops come back to that
// address, never to the originator.
func (s *Service) revision(live *Live, j queue.Job, c *queue.Candidate) *queuewire.Revision {
	// A prepared copy leaves as srsmail prepared it (M6.1).
	if s.cfg.ForwardReturn == "" || j.Env.Account != "" || j.Env.Report != nil || j.Env.From == "" || j.Env.Prepared || c.Hidden || live.Routes.FinalRoutes[c.Route] {
		return nil
	}

	ones, onward := s.forwards(live, j.Env)

	for k, i := range c.Rcpts {
		if !slices.Contains(onward, i) {
			continue
		}

		var rev *queuewire.Revision

		switch {
		case len(onward) == 1 && len(ones) == 1:
			rev = s.single(j.Env, i)
		case s.cfg.ForwardBatch:
			rev = s.batch(live, j.Env, i)
		}

		if rev == nil {
			return nil
		}

		keepOnly(c, k)

		return rev
	}

	return nil
}

// nullReturn is aliasReturn of a message with the null reverse-path, which
// stays: nobody gets a bounce to it.
const nullReturn = "<>"

// aliasReturn is the reverse-path of a copy an alias forwards, whose
// destination the originator must not learn (RFC 3461 §5.2.7.4), and narrows c
// to that copy; "" keeps the envelope as received. Only an alias hides
// something: a canonical rewrite or the postmaster's does not forward, and a
// recipient the originator also addressed directly is known.
func (s *Service) aliasReturn(live *Live, j queue.Job, c *queue.Candidate) string {
	if s.cfg.AliasReturn == "" || j.Env.Report != nil || j.Env.Prepared || c.Hidden || live.Routes.FinalRoutes[c.Route] || live.Routes.SRSModes[c.Route] != "" {
		return ""
	}

	for k, i := range c.Rcpts {
		vias := visible(j.Env.Recipients[i])
		if !aliasOnly(queue.Recipient{Via: vias}) {
			continue
		}

		keepOnly(c, k)

		if j.Env.From == "" {
			return nullReturn
		}

		// The last alias of the path sent the copy on, at a domain of ours.
		alias := vias[0].Address
		if p := vias[0].Path; len(p) > 0 {
			alias = p[len(p)-1]
		}

		return s.cfg.AliasReturn + "@" + domainOf(alias)
	}

	return ""
}

// forwards lists the onward forwards: one-to-one, and all. One pass
// counts the recipients each received RCPT leads to.
func (s *Service) forwards(live *Live, env queue.Envelope) (ones, onward []int) {
	leads := map[int]int{}

	for _, r := range env.Recipients {
		seen := map[int]bool{}

		for _, v := range r.Via {
			if !seen[v.Origin] {
				seen[v.Origin] = true
				leads[v.Origin]++
			}
		}
	}

	for i, r := range env.Recipients {
		if live.Routes.FinalRoutes[r.Route] {
			continue
		}

		if _, ok := replaced(r); ok {
			onward = append(onward, i)

			// The received RCPT leads to this recipient alone.
			if leads[visible(r)[0].Origin] == 1 {
				ones = append(ones, i)
			}
		}
	}

	return ones, onward
}

// single is the revision of the one-to-one forward i. The received
// envelope names its received address alone: the daemon checks it
// against rt= as a subset.
func (s *Service) single(env queue.Envelope, i int) *queuewire.Revision {
	via, _ := replaced(env.Recipients[i])
	domain := domainOf(via)
	rev := &queuewire.Revision{MailFrom: s.forwardPath(domain), Domain: domain, InFrom: env.From, InRcpts: []string{via}}

	if !revisable(rev) {
		return nil
	}

	return rev
}

// batch is the revision of forward self in the message's complete copy
// set, or nil when the batch route cannot take the set.
func (s *Service) batch(live *Live, env queue.Envelope, self int) *queuewire.Revision {
	if len(env.Recipients) > dkim2.MaxBatchCopies || !pathOK(env.From) {
		return nil
	}

	// The received envelope lists the received addresses in RCPT order.
	rev := &queuewire.Revision{InFrom: env.From, Self: planID(self), InRcpts: receivedRcpts(env)}

	for i, r := range env.Recipients {
		// A local copy may merge several received paths; it needs one known received address per path.
		vias := visible(r)
		if len(vias) == 0 || !pathOK(r.Effective) || slices.ContainsFunc(vias, func(v queue.Via) bool { return v.Origin < 0 || !pathOK(v.Address) }) {
			return nil
		}

		// A local copy leaves with the received reverse-path, InFrom; the
		// plan does not repeat it.
		p := queuewire.PlanCopy{ID: planID(i), Local: true, Rcpt: r.Effective}

		if !live.Routes.FinalRoutes[r.Route] {
			// An onward copy that is no forward has no signing context.
			via, ok := replaced(r)
			if !ok {
				return nil
			}

			p.Local, p.Domain = false, domainOf(via)
			p.MailFrom = s.forwardPath(p.Domain)

			if !revisable(&queuewire.Revision{MailFrom: p.MailFrom, Domain: p.Domain, InFrom: env.From, InRcpts: []string{via}}) {
				return nil
			}
		}

		if i == self {
			rev.MailFrom, rev.Domain = p.MailFrom, p.Domain
		}

		rev.Plan = append(rev.Plan, p)
	}

	// The plan rides in the lease's control frame beside one recipient.
	if !fitsFrame(rev) {
		return nil
	}

	return rev
}

// maxRevisionBytes bounds a revision's encoding: the lease frame holds
// it beside one recipient and the lease's own fields (fitFrame keeps
// those within leaseOverhead of ipc.MaxControl).
const maxRevisionBytes = 48 << 10

// fitsFrame reports a revision whose encoding, as ipc writes it without
// HTML escaping, stays within maxRevisionBytes.
func fitsFrame(rev *queuewire.Revision) bool {
	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	return enc.Encode(rev) == nil && buf.Len() <= maxRevisionBytes
}

// planID is a copy's opaque ID in a batch: its recipient index.
func planID(i int) string { return "r" + strconv.Itoa(i) }

// forwardPath is the forwarder-owned reverse-path at domain.
func (s *Service) forwardPath(domain string) string { return s.cfg.ForwardReturn + "@" + domain }

// visible is a recipient's visible paths.
func visible(r queue.Recipient) []queue.Via {
	var vias []queue.Via

	for _, v := range r.Via {
		if !v.Hidden {
			vias = append(vias, v)
		}
	}

	return vias
}

// replaced reports a recipient with one visible received path whose
// address it replaced, and that received address.
func replaced(r queue.Recipient) (string, bool) {
	vias := visible(r)
	if len(vias) != 1 || vias[0].Origin < 0 || sameMailbox(vias[0].Address, r.Effective) {
		return "", false
	}

	return vias[0].Address, true
}

// domainOf is an address's domain in the spelling domains compare in.
func domainOf(addr string) string {
	return config.DomainKey(addr[strings.LastIndexByte(addr, '@')+1:])
}

// maxRevisionPath bounds a path without its brackets (RFC 5321
// §4.5.3.1.3).
const maxRevisionPath = 254

// revisable reports a revision the daemon can take: ASCII paths within
// the length limit and a domain name, not an address literal. A copy it cannot take leaves unrevised
// instead of deferring every attempt.
func revisable(rev *queuewire.Revision) bool {
	at := strings.LastIndexByte(rev.InRcpts[0], '@')
	if at <= 0 || rev.Domain == "" || strings.HasPrefix(rev.Domain, "[") {
		return false
	}

	return pathOK(rev.MailFrom) && pathOK(rev.InFrom) && pathOK(rev.InRcpts[0])
}

// pathOK reports a path of printable ASCII within the length limit.
func pathOK(p string) bool {
	return len(p) <= maxRevisionPath && ascii(p)
}

// ascii reports a string of printable ASCII.
func ascii(s string) bool {
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}

	return true
}

// sameMailbox compares two addresses as one mailbox: the local part
// exactly, the domain without regard to case (RFC 5321 §2.3.11).
func sameMailbox(a, b string) bool {
	i, k := strings.LastIndexByte(a, '@'), strings.LastIndexByte(b, '@')
	if i < 0 || k < 0 {
		return a == b
	}

	return a[:i] == b[:k] && strings.EqualFold(a[i+1:], b[k+1:])
}

// receivedRcpts is the received RCPT list in order, each address once
// per origin, from the recipients' visible paths.
func receivedRcpts(env queue.Envelope) []string {
	byOrigin := map[int]string{}
	high := -1

	for _, r := range env.Recipients {
		// Automatic copies (NoOrigin) fall below the range read.
		for _, v := range visible(r) {
			byOrigin[v.Origin] = v.Address
			high = max(high, v.Origin)
		}
	}

	var out []string

	for o := 0; o <= high; o++ {
		if a, ok := byOrigin[o]; ok {
			out = append(out, a)
		}
	}

	return out
}

// keepOnly narrows the candidate to its recipient at position k.
func keepOnly(c *queue.Candidate, k int) {
	c.Rcpts, c.Addrs = []int{c.Rcpts[k]}, []string{c.Addrs[k]}

	if len(c.Selected) > k {
		c.Selected = []bool{c.Selected[k]}
	}

	if len(c.Bound) > k {
		c.Bound = []string{c.Bound[k]}
	}
}
