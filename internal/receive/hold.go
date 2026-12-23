package receive

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/smtp"
)

// Holding a message at its acceptance and discarding it (M13.1, ARCHITECTURE
// "Local quarantine decisions"). Both concern the whole message and neither
// ends a rule list: a later refusal still refuses, and a later permit keeps
// the hold. A message to be held and discarded is held, which loses nothing.

// holdAction is a rule's or an access map's HOLD; holdText follows it in the
// map's result.
const (
	holdAction = "hold"
	holdText   = "hold:"
	// holdMark marks a hold among the staged PREPEND fields, which contain
	// no NUL.
	holdMark = "\x00hold\x00"
	// dropMark marks the discard of the RCPT under way (M14).
	dropMark = "\x00drop\x00"
	// mapMark marks a new address for the RCPT under way.
	mapMark = "\x00map\x00"
	// labelMark stands before the label of a scanner that holds.
	labelMark = "\x00label\x00"
)

// isHold reports a HOLD result and its text.
func isHold(action string) (text string, ok bool) {
	if action == holdAction {
		return "", true
	}

	return strings.CutPrefix(action, holdText)
}

// goesOn reports a result that changes the message, not the list's course.
func goesOn(action string) bool {
	_, hold := isHold(action)

	return hold || strings.HasPrefix(action, prependAction)
}

// hold keeps the message's first hold. What a source says is cut to the
// bounds the queue takes.
func (p *prependSet) hold(source, reason string) {
	if p == nil || p.held != nil {
		return
	}

	p.held = &queuewire.Hold{Source: queuewire.HoldText(source), Reason: queuewire.HoldText(reason)}
}

// holdFor is hold for the scanner with a label.
func (p *prependSet) holdFor(source, label string) {
	if p != nil && p.held == nil {
		p.hold(source, "")
		p.heldLabel = label
	}
}

// holder is the label of who holds the message: the scanner's, else "mta".
func (p *prependSet) holder() (label string, held bool) {
	if p == nil || p.held == nil {
		return "", false
	}

	return cmp.Or(p.heldLabel, "mta"), true
}

// lift ends the message's hold.
func (p *prependSet) lift() {
	if p != nil {
		p.held, p.heldLabel = nil, ""
	}
}

// heldBy is the message's hold for cleanup; nil without one.
func (p *prependSet) heldBy() *queuewire.Hold {
	if p == nil {
		return nil
	}

	return p.held
}

// discardMessage has the message accepted and dropped.
func (p *prependSet) discardMessage(source string) {
	if p != nil && p.dropped == "" {
		p.dropped = source
	}
}

// keep puts a staged hold of an accepted command into force.
func (p *prependSet) keep(staged string) bool {
	if change, ok := strings.CutPrefix(staged, mapMark); ok {
		p.mapRcpt = change

		return true
	}

	if source, ok := strings.CutPrefix(staged, dropMark); ok {
		p.dropRcpt = source

		return true
	}

	rest, ok := strings.CutPrefix(staged, holdMark)
	if ok {
		source, reason, _ := strings.Cut(rest, "\x00")
		if label, ok := strings.CutPrefix(reason, labelMark); ok {
			p.holdFor(source, label)
		} else {
			p.hold(source, reason)
		}
	}

	return ok
}

// mapped is the address an earlier scanner gave the RCPT under way, and that
// scanner's label.
func (p *prependSet) mapped() (label, addr string, ok bool) {
	if p == nil {
		return "", "", false
	}

	for _, f := range slices.Backward(p.pending) {
		if change, ok := strings.CutPrefix(f, mapMark); ok {
			_, rest, _ := strings.Cut(change, "\x00")
			label, addr, _ = strings.Cut(rest, "\x00")

			return label, addr, true
		}
	}

	return "", "", false
}

// changeAccepted carries out what a scanner decided about the RCPT just
// accepted: another address in its place, or its end, with its recorded end and
// without a report (draft-03 §§6.4, 6.5).
func (s *session) changeAccepted() (dropped bool) {
	if s.prepend == nil || s.milters == nil {
		return false
	}

	id := "o" + strconv.Itoa(s.origins)

	if p := s.prepend.mapRcpt; p != "" {
		filter, rest, _ := strings.Cut(p, "\x00")
		label, addr, _ := strings.Cut(rest, "\x00")

		s.milters.edits = append(s.milters.edits, milterEdits{filter: filter, silent: true, decider: label, envelope: []luaapi.Change{{Op: opReplaceOrigin, ID: id, Address: addr}}})
	}

	if source := s.prepend.dropRcpt; source != "" {
		s.milters.edits = append(s.milters.edits, milterEdits{filter: source, silent: true, envelope: []luaapi.Change{{Op: opRemoveOrigin, ID: id}}})
		dropped = true
	}

	s.prepend.mapRcpt, s.prepend.dropRcpt = "", ""

	return dropped
}

// held records a HOLD result of a rule of the later stages, whose message is
// published or refused as a whole; an observed one is only logged.
func (r *rules) held(f sessionFacts, id, mode, action string) bool {
	text, ok := isHold(action)
	if !ok {
		return false
	}

	if mode == "observe" {
		r.log.Info("rule observed", "rule", id, "intended", "hold")
	} else {
		f.prepend.hold("rule:"+id, text)
	}

	return true
}

// discarded ends a message a filter discards: cleanup publishes nothing, and
// the client is told that it was accepted, as for the filter's own MTA.
func (s *session) discarded() (smtp.DataResult, bool) {
	p := s.prepend
	if p == nil || p.dropped == "" || p.held != nil {
		return smtp.DataResult{}, false
	}

	s.logger().Warn("message discarded", "source", p.dropped, "sender", s.sender, "recipients", len(s.rcpts))
	s.cancel()

	// Its producer waits for outcomes, and nothing would ever have one.
	if s.submission != nil {
		return s.result(replyMessageDenied), true
	}

	return s.result(replyDiscarded), true
}
