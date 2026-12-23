package receive

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/croessner/switchpost/internal/hooks"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/receive/milter"
	"github.com/croessner/switchpost/smtp"
)

// Removing an accepted recipient (M13.2; ARCHITECTURE "Return types"). RCPT
// was answered with 250, so the recipient does not vanish: it is published
// with a final state, who removed it, and the sender's failure report as
// NOTIFY asks for it. No report is owed where the same result names another
// recipient instead, which then carries the obligation, or where the
// configuration lets the source discard unseen (smtpd.discard_sources, a
// hook's discarded status). Without any recipient left nothing is published.

// The forms a removal takes, by what a filter knows a recipient as.
const (
	opRemove        = "remove_recipient" // Lua: the ID of a listed final recipient
	opRemoveAddress = "remove_address"   // Milter: the RCPT's or the final address
	opRemoveOrigin  = "remove_origin"    // MTA hook: the number of the accepted RCPT
)

// gone is the removal of one recipient of the view.
type gone struct {
	by     string
	report bool
}

// position is the index a recipient ID names, or -1.
func position(id, prefix string, n int) int {
	rest, ok := strings.CutPrefix(id, prefix)
	if !ok {
		return -1
	}

	i, err := strconv.Atoi(rest)
	if err != nil || i < 1 || i > n || strconv.Itoa(i) != rest {
		return -1
	}

	return i - 1
}

// remove takes one removal. An unknown or already removed ID is invalid; a
// Milter's address that names nobody is counted, as sendmail ignores it.
func (v *envView) remove(c luaapi.Change) error {
	switch c.Op {
	case opRemove:
		i := position(c.ID, "r", len(v.accepted)+len(v.added))
		if _, dup := v.gone[i]; i < 0 || dup {
			return errEnvelope
		}

		v.mark(i)
	case opRemoveOrigin:
		i := position(c.ID, "o", v.origins)
		if i < 0 || v.originGone(i) {
			return errEnvelope
		}

		v.removeOrigin(i)
	case opRemoveAddress:
		if !v.removeAddress(c.Address) {
			v.ignored++
		}
	}

	return nil
}

func (v *envView) mark(i int) {
	if v.gone == nil {
		v.gone = map[int]gone{}
	}

	if _, ok := v.gone[i]; !ok {
		v.gone[i] = gone{}
	}
}

// removeOrigin takes out one accepted RCPT: every recipient that no other
// RCPT still reaches is gone.
func (v *envView) removeOrigin(o int) {
	if v.goneOrigins == nil {
		v.goneOrigins = map[int]bool{}
	}

	v.goneOrigins[o] = true

	for i, r := range v.final {
		if !slices.ContainsFunc(r.Via, func(via queuewire.Via) bool { return !v.goneOrigins[via.Origin] }) {
			v.mark(i)
		}
	}
}

// removeAddress matches the address of an RCPT, then that of a final or an
// added recipient.
func (v *envView) removeAddress(addr string) bool {
	found := false

	for o := range v.origins {
		if !v.goneOrigins[o] && slices.ContainsFunc(v.final, func(r cleanupwire.Recipient) bool {
			return slices.ContainsFunc(r.Via, func(via queuewire.Via) bool { return via.Origin == o && sameAddress(via.Address, addr) })
		}) {
			v.removeOrigin(o)

			found = true
		}
	}

	if found {
		return true
	}

	for i, a := range append(slices.Clip(v.accepted), v.added...) {
		if _, dup := v.gone[i]; !dup && sameAddress(a, addr) {
			v.mark(i)

			found = true
		}
	}

	return found
}

// originGone reports an accepted RCPT that reaches nobody any more.
func (v envView) originGone(o int) bool {
	reached := false

	for i, r := range v.final {
		if slices.ContainsFunc(r.Via, func(via queuewire.Via) bool { return via.Origin == o }) {
			if _, ok := v.gone[i]; !ok {
				return v.goneOrigins[o]
			}

			reached = true
		}
	}

	return reached || v.goneOrigins[o]
}

// settle records who removed what in one entry's changes.
func (v *envView) settle(before map[int]gone, e milterEdits) {
	replaced := slices.ContainsFunc(e.envelope, func(c luaapi.Change) bool { return c.Op == "add_recipient" })

	for i := range v.gone {
		if _, old := before[i]; !old {
			v.gone[i] = gone{by: e.filter, report: !e.silent && !replaced}
		}
	}
}

// left counts the recipients of the view that stay.
func (v envView) left() int { return len(v.accepted) + len(v.added) - len(v.gone) }

// staying are the added addresses that no later entry removed.
func (v envView) staying() []string {
	var out []string

	for i, a := range v.added {
		if _, ok := v.gone[len(v.accepted)+i]; !ok {
			out = append(out, a)
		}
	}

	return out
}

// silently names the last source when nobody asked for a report.
func (v envView) silently() (string, bool) {
	by := ""

	for _, i := range slices.Sorted(maps.Keys(v.gone)) {
		if v.gone[i].report {
			return "", false
		}

		by = v.gone[i].by
	}

	return by, true
}

// emptied decides a message whose every recipient was removed: dropped where
// all sources may discard, otherwise deferred.
func (s *session) emptied(v envView) smtp.Reply {
	if by, ok := v.silently(); ok {
		if p := s.facts().prepend; p != nil {
			p.discardMessage(by)

			return smtp.Reply{}
		}
	}

	s.envelopeRefused(v, "no recipient left")

	return replyDataDefer
}

// unchanged reports a view without any change.
func (v envView) unchanged() bool {
	return !v.senderChanged && len(v.added) == 0 && len(v.gone) == 0
}

// markRemoved gives the removed recipients their disposition; it returns the
// sources of the copy rules with the removed RCPTs marked.
func (s *session) markRemoved(v envView) []origin {
	for i := range s.rcpts {
		if g, ok := v.gone[i]; ok && i < len(v.accepted) {
			s.rcpts[i].Removed = &queuewire.Removal{Source: queuewire.HoldText(g.by), Report: g.report}
		}
	}

	sources := slices.Clone(s.sources)
	for i := range sources {
		sources[i].gone = v.originGone(i)
	}

	return sources
}

// removalAddress is the address of a DELRCPT, with or without its brackets.
func removalAddress(m milter.Modification) (string, bool) {
	addr := strings.TrimSuffix(strings.TrimPrefix(m.Value, "<"), ">")

	return addr, m.Args == "" && addr != "" && (len(addr) == len(m.Value)-2 || addr == m.Value)
}

// hookRecipients is the recipient list a scanner sees at data: the RCPT
// commands with their outcome, then the added addresses, each removed one
// with the status discarded (draft-03 §6.5: recipients never disappear).
func hookRecipients(rcpts []any, v envView) []any {
	to, _ := hooks.Clone(rcpts).([]any)
	if to == nil {
		to = []any{}
	}

	origin := 0

	for _, r := range to {
		m, _ := r.(map[string]any)
		if m["status"] != "accepted" {
			continue
		}

		if v.originGone(origin) {
			m["status"] = "discarded"
		}

		origin++
	}

	for i, a := range v.added {
		status := "accepted"
		if _, ok := v.gone[len(v.accepted)+i]; ok {
			status = "discarded"
		}

		to = append(to, map[string]any{"address": a, "parameters": map[string]any{}, "status": status, "decidedBy": v.addedBy[i], "response": nil})
	}

	return to
}

// hookRemoval is the change that discards recipient i of the list a scanner
// saw; nothing else about an existing recipient may change.
func hookRemoval(to []any, i, added int, after any, v envView) (luaapi.Change, bool) {
	before, _ := to[i].(map[string]any)
	m, _ := hooks.Clone(after).(map[string]any)

	if before["status"] != "accepted" || m["status"] != "discarded" {
		return luaapi.Change{}, false
	}

	m["status"], m["decidedBy"] = before["status"], before["decidedBy"]
	if !hooks.Equal(before, m) {
		return luaapi.Change{}, false
	}

	if i >= added {
		return luaapi.Change{Op: opRemove, ID: "r" + strconv.Itoa(len(v.accepted)+i-added+1)}, true
	}

	origin := 0

	for _, r := range to[:i+1] {
		if st := hooks.Get2(r, "status"); st == "accepted" || st == "discarded" {
			origin++
		}
	}

	return luaapi.Change{Op: opRemoveOrigin, ID: "o" + strconv.Itoa(origin)}, true
}

// mayDiscard reports the exact grant that lets a scanner discard recipients:
// a wider grant alone does not, since no report follows.
func mayDiscard(sub hooks.Subscription) bool {
	return slices.ContainsFunc(sub.Grants, func(g hooks.Grant) bool {
		return slices.Equal(g.Path, hooks.Pointer{"envelope", "to", "*", "status"}) && slices.Contains(g.Values, "discarded")
	})
}
