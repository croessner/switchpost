package receive

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/hooks"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/receive/milter"
	"github.com/croessner/switchpost/smtp"
)

// Envelope changes at the end of the message (M3.4 WP-9b; ARCHITECTURE
// "Return types", cleanup step 3). An entry's changes are checked
// against the envelope it saw, staged like content changes, and shown
// to the next entry; after the stage permits, receive resolves the
// changed envelope again before cleanup sees any of it: the new
// outbound sender against the static MAIL rules, sender authorization
// included; an added address through the static relay rules,
// canonical rewriting, the alias map and the directory; the bcc rules
// for the resulting envelope and the final recipient count. RCPT rules,
// external entries and filter events are not repeated.
//
// The received reverse-path stays the report target (queue Envelope
// From): set_sender changes the outbound MAIL FROM only (Envelope
// Sender), so it needs a non-null received sender and a mailbox.
// A removed recipient keeps a recorded end (removal.go, M13.2).

// errEnvelope is an envelope change the view cannot take: the whole
// result is invalid, and the binding's error policy applies.
var errEnvelope = errors.New("lua: invalid envelope change")

// envView is the envelope as the next entry sees it.
type envView struct {
	received      string // the reverse-path as received, empty for null
	sender        string // the outbound sender the entries see
	senderChanged bool
	accepted      []string // the accepted recipients, effective form
	added         []string // addresses the changes added, in order
	addedBy       []string // per added address: the hook label, or "mta"
	by            []string // the entries whose changes the view holds
	// Removals (M13.2): positions in accepted followed by added stay, so IDs
	// are stable; final are the accepted recipients with their RCPTs.
	final       []cleanupwire.Recipient
	origins     int
	gone        map[int]gone
	goneOrigins map[int]gone
	ignored     int
	stands      map[int]int // origin: the added address in its place
	placed      []int       // the added addresses that stand or stood so
	entries     int         // entries applied so far
	addedIn     []int       // per added address: the entry
}

// addresses are the visible recipients of the view, in order.
func (v envView) addresses() []string {
	var out []string

	for i, a := range append(slices.Clip(v.accepted), v.added...) {
		if _, ok := v.gone[i]; !ok {
			out = append(out, a)
		}
	}

	return out
}

// envelopeView is the transaction's envelope with the staged envelope
// changes applied in order.
func envelopeView(f stageFacts) envView {
	v := envView{received: f.sender, sender: f.effSender, accepted: f.recipients, final: f.final, origins: f.rcpts}
	if v.sender == "" {
		v.sender = f.sender
	}

	for _, e := range f.edits() {
		if len(e.envelope) > 0 {
			v, _ = v.apply(e.envelope)
			v.settle(e)
			v.by = append(v.by, e.filter)

			for len(v.addedBy) < len(v.added) {
				v.addedBy = append(v.addedBy, cmp.Or(e.decider, "mta"))
			}
		}
	}

	return v
}

// apply takes one result's envelope changes; any unusable change makes
// the whole result invalid (ARCHITECTURE "Return types").
func (v envView) apply(changes []luaapi.Change) (envView, error) {
	out := v
	out.added = slices.Clone(v.added)
	out.addedBy = slices.Clone(v.addedBy)
	out.by = slices.Clone(v.by)
	out.gone, out.goneOrigins, out.ignored = maps.Clone(v.gone), maps.Clone(v.goneOrigins), 0

	for _, c := range changes {
		if c.Op == opReplaceOrigin {
			if _, err := smtp.ParseMailbox(c.Address); err != nil {
				return v, errEnvelope
			}
		}

		if c.Op == opRemove || c.Op == opRemoveAddress || c.Op == opRemoveOrigin || c.Op == opReplaceOrigin {
			if err := out.remove(c); err != nil {
				return v, err
			}

			continue
		}

		if _, err := smtp.ParseMailbox(c.Address); err != nil {
			return v, errEnvelope
		}

		switch c.Op {
		case "set_sender":
			// The null reverse-path keeps reports suppressed; it gets no
			// outbound sender of its own.
			if v.received == "" {
				return v, errEnvelope
			}

			out.sender, out.senderChanged = c.Address, true
		case "add_recipient":
			out.added = append(out.added, c.Address)
		default:
			return v, errEnvelope
		}
	}

	return out, nil
}

// milterEnvelope splits a filter's modifications into content changes
// and envelope operations (M3.4 WP-9c): CHGFROM sets the outbound
// sender, ADDRCPT adds a recipient, DELRCPT removes one (M13.2). ESMTP
// arguments, the null reverse-path and ADDRCPT_PAR are contract errors:
// SwitchPost carries out no parameters.
func milterEnvelope(mods []milter.Modification) ([]milter.Modification, []luaapi.Change, error) {
	var (
		content  []milter.Modification
		envelope []luaapi.Change
	)

	for _, m := range mods {
		switch m.Kind {
		case milter.ModChgFrom, milter.ModAddRcpt:
			addr := strings.TrimSuffix(strings.TrimPrefix(m.Value, "<"), ">")
			if m.Args != "" || addr == "" || len(addr) != len(m.Value)-2 && addr != m.Value {
				return nil, nil, errEnvelope
			}

			op := "add_recipient"
			if m.Kind == milter.ModChgFrom {
				op = "set_sender"
			}

			envelope = append(envelope, luaapi.Change{Op: op, Address: addr})
		case milter.ModDelRcpt:
			addr, ok := removalAddress(m)
			if !ok {
				return nil, nil, errEnvelope
			}

			envelope = append(envelope, luaapi.Change{Op: opRemoveAddress, Address: addr})
		case milter.ModAddRcptPar:
			return nil, nil, errEnvelope
		default:
			content = append(content, m)
		}
	}

	return content, envelope, nil
}

// hookEnvelope turns an MTA hook's resulting envelope into envelope operations
// (M3.4 WP-9c, M13.2, M14): a changed sender address sets the outbound sender,
// an accepted recipient is discarded where the grant names that status or gets
// another address, and at data recipients appended with status accepted, an
// address and no parameters are added. Anything else is not carried out and
// makes the result invalid. pending is the new address of the RCPT under way,
// which counts once it is accepted; rcpts are the RCPT commands in the list.
func hookEnvelope(before, after any, v envView, rcpts int, discard bool) (out []luaapi.Change, pending string, err error) {
	if hooks.Equal(before, after) {
		return nil, "", nil
	}

	b, _ := before.(map[string]any)
	a, _ := after.(map[string]any)

	if out, err = hookSender(b["from"], a["from"]); err != nil {
		return nil, "", err
	}

	bt, _ := b["to"].([]any)
	at, _ := a["to"].([]any)

	if len(at) < len(bt) {
		return nil, "", errEnvelope
	}

	for i, r := range at {
		switch {
		case i >= len(bt):
			addr, ok := addedRecipient(r)
			if !ok {
				return nil, "", errEnvelope
			}

			out = append(out, luaapi.Change{Op: "add_recipient", Address: addr})
		case hooks.Equal(bt[i], r):
		case hooks.Get2(bt[i], "status") == "pending":
			if pending, err = pendingAddress(bt[i], r); err != nil {
				return nil, "", err
			}
		default:
			c, ok := hookChange(bt, i, rcpts, r, v)
			if !ok || c.Op != opReplaceOrigin && !discard {
				return nil, "", errEnvelope
			}

			out = append(out, c)
		}
	}

	return out, pending, nil
}

func hookSender(before, after any) ([]luaapi.Change, error) {
	b, _ := before.(map[string]any)
	a, _ := after.(map[string]any)

	if !hooks.Equal(b["parameters"], a["parameters"]) || len(a) != len(b) {
		return nil, errEnvelope
	}

	if hooks.Equal(b["address"], a["address"]) {
		return nil, nil
	}

	addr, ok := a["address"].(string)
	if !ok {
		return nil, errEnvelope
	}

	return []luaapi.Change{{Op: "set_sender", Address: addr}}, nil
}

// pendingAddress is the new address of the RCPT under way; nothing else of it
// is the scanner's to change.
func pendingAddress(before, after any) (string, error) {
	b, _ := before.(map[string]any)
	m, _ := hooks.Clone(after).(map[string]any)
	addr, _ := m["address"].(string)

	m["address"], m["decidedBy"] = b["address"], b["decidedBy"]
	if _, err := smtp.ParseMailbox(addr); err != nil || !hooks.Equal(b, m) {
		return "", errEnvelope
	}

	return addr, nil
}

// addedRecipient is the address of an appended recipient: status
// accepted, no parameters, nothing a scanner may not decide.
func addedRecipient(r any) (string, bool) {
	m, ok := r.(map[string]any)
	if !ok {
		return "", false
	}

	addr, ok := m["address"].(string)
	if !ok || m["status"] != "accepted" {
		return "", false
	}

	for k, v := range m {
		switch k {
		case "address", "status", "decidedBy": // the MTA sets decidedBy
		case "parameters":
			if p, ok := v.(map[string]any); !ok || len(p) > 0 {
				return "", false
			}
		case "response":
			if v != nil {
				return "", false
			}
		default:
			return "", false
		}
	}

	return addr, true
}

// envelopeChanges splits a result's changes into header and envelope
// operations.
func envelopeChanges(changes []luaapi.Change) (header, envelope []luaapi.Change) {
	for _, c := range changes {
		switch c.Op {
		case "set_sender", "add_recipient", opRemove:
			envelope = append(envelope, c)
		default:
			header = append(header, c)
		}
	}

	return header, envelope
}

// applyEnvelope resolves the changed envelope again and replaces the
// pending transaction with it; a failed check defers the message, since
// a script cannot force a permanent refusal (ARCHITECTURE "Return
// types").
func (s *session) applyEnvelope(ctx context.Context, v envView) smtp.Reply {
	if v.unchanged() {
		return smtp.Reply{}
	}

	if s.pending == nil || len(s.pending) < len(s.rcpts) {
		// Only spool mode stages the transaction before Begin.
		return replyDataDefer
	}

	if v.left() == 0 {
		return s.emptied(v)
	}

	// sender is what the bcc sender rules see as the canonical form;
	// queued is the outbound sender for the queue.
	sender, queued := s.sender, s.sender
	if v.senderChanged {
		effective, rp := s.changeSender(ctx, v.sender)
		if rp.Code != 0 {
			s.envelopeRefused(v, "sender")

			return rp
		}

		sender, queued = effective, effective
		if sameAddress(effective, s.from) {
			queued = ""
		}
	}

	saved := s.rcpts
	s.rcpts = slices.Clone(s.rcpts)

	sources := s.markRemoved(v)

	for i, addr := range v.added {
		if _, removed := v.gone[len(v.accepted)+i]; removed {
			continue
		}

		o, check, rp := s.addEdited(ctx, addr, v.pathOf(i, addr))
		if rp.Code != 0 {
			s.rcpts = saved
			s.envelopeRefused(v, check)

			return rp
		}

		sources = append(sources, o)
	}

	// The copies follow the resulting envelope: a sender rule keyed on
	// the canonical form sees the new outbound sender, one keyed on the
	// original the received reverse-path, which stays the report target;
	// recipient rules see every accepted and added
	// address.
	copies, ok := s.p.Rules.copies(ctx, s.from, sender, sources)
	if !ok {
		s.rcpts = saved
		s.envelopeRefused(v, "bcc")

		return replyLookup
	}

	all := append(slices.Clip(s.rcpts), copies...)
	if s.p.MaxFinal > 0 && len(all) > s.p.MaxFinal {
		s.rcpts = saved
		s.envelopeRefused(v, "limit")

		return replyTooMany
	}

	s.sender, s.pending = queued, all

	s.p.Rules.log.Info("envelope changed", "by", v.by, "sender_changed", v.senderChanged, "added", len(v.added), "removed", len(v.gone), "recipients", len(s.rcpts))

	return smtp.Reply{}
}

// envelopeRefused logs which check refused a changed envelope, with the
// entries that changed it and the session, never an address.
func (s *session) envelopeRefused(v envView, check string) {
	s.p.Rules.log.Warn("envelope change refused", "by", v.by, "check", check, "session", s.sid, "transaction", s.txn)
}

// changeSender checks a new outbound sender as MAIL FROM checks one,
// without its external entries: the static MAIL rules, sender
// authorization included, for the address and its canonical form. It
// returns the effective (canonical) sender.
func (s *session) changeSender(ctx context.Context, sender string) (string, smtp.Reply) {
	effective := sender

	if rp := s.p.Rules.mailStatic(ctx, s.facts(), sender); rp.Code != 0 {
		return "", replyDataDefer
	}

	c, ok := s.p.Rules.canonicalSender(ctx, sender)
	if !ok {
		return "", replyDataDefer
	}

	if !sameAddress(c, sender) {
		f := s.facts()
		f.form = "canonical"

		if rp := s.p.Rules.mailStatic(ctx, f, c); rp.Code != 0 {
			return "", replyDataDefer
		}

		effective = c
	}

	return effective, smtp.Reply{}
}

// addEdited resolves an added address as RCPT resolves one, without the
// RCPT rules and external entries: the static relay rules decide the
// destination, then canonical rewriting, the alias map and the
// directory. A refusal defers, and so does a transaction past the final
// recipient limit, checked as the recipients grow. v is its path: its own, or
// that of the RCPT it stands for. It returns the address's origin for the
// recipient copy rules, or the refusing check.
func (s *session) addEdited(ctx context.Context, addr string, v queuewire.Via) (origin, string, smtp.Reply) {
	o := origin{received: addr, canonical: addr, added: true}

	route, final, rp := s.routeBy(ctx, addr, true)
	if rp.Code != 0 {
		return o, "relay", replyDataDefer
	}

	target, ok := s.p.Rules.canonicalRecipient(ctx, addr)
	if !ok {
		return o, "canonical", replyLookup
	}

	if !sameAddress(target, addr) {
		// The canonical destination needs its own permission.
		if route, final, rp = s.routeBy(ctx, target, true); rp.Code != 0 {
			return o, "relay", replyDataDefer
		}

		o.canonical = target
	}

	leaves, rp := s.p.Rules.resolveAdded(ctx, s.facts(), o.canonical, final, s.p.Domains)
	if rp.Code != 0 {
		return o, "directory", replyDataDefer
	}

	// The static RCPT rules bind a script as they bind a client, for
	// the address as added (original admission).
	if rp := s.p.Rules.rcptStatic(ctx, s.facts(), addr, o.canonical, final); rp.Code != 0 {
		return o, "rcpt_rules", replyDataDefer
	}

	// The path lists the aliases after the added address; a canonical
	// target is the first of them, as at RCPT.
	skip := 1
	if o.canonical != addr {
		skip = 0
	}

	stands := v.Origin != queuewire.NoOrigin

	for _, l := range leaves {
		lv := v
		lv.Path = slices.Clone(l.path[min(skip, len(l.path)):])

		if stands {
			// As the expansion of a canonical address at RCPT.
			lv.Rule, lv.Path = "alias", append([]string{addr}, lv.Path...)
			lv.Path = lv.Path[:min(len(lv.Path), queuewire.MaxPath)]
		} else {
			// Leaves exist only for an alias: each is an alias target (M6.1).
			lv.Expanded = true
		}

		s.mergeEdited(cleanupwire.Recipient{Original: v.Address, Effective: l.address, Route: l.route}, lv)
	}

	if leaves == nil {
		s.mergeEdited(cleanupwire.Recipient{Original: v.Address, Effective: o.canonical, Route: route}, v)
	}

	targets := []string{o.canonical}
	if leaves != nil {
		targets = targets[:0]
		for _, l := range leaves {
			targets = append(targets, l.address)
		}
	}

	o.returns = s.p.Rules.returnsOnly(targets)

	// Checked after each address, once merges and duplicates are known.
	if s.p.MaxFinal > 0 && len(s.rcpts) > s.p.MaxFinal {
		return o, "limit", replyTooMany
	}

	return o, "", smtp.Reply{}
}

// mergeEdited is merge for an added recipient: a mailbox that another
// added address already reaches on the same route gets no second
// handoff, unless their senders asked to be told of different ends. One in the
// place of an RCPT merges as that does.
func (s *session) mergeEdited(r cleanupwire.Recipient, v queuewire.Via) {
	if v.Origin != queuewire.NoOrigin {
		s.merge(r, v)

		return
	}

	i := slices.IndexFunc(s.rcpts, func(e cleanupwire.Recipient) bool {
		return sameAddress(e.Effective, r.Effective) && e.Route == r.Route && slices.ContainsFunc(e.Via, func(o queuewire.Via) bool { return o.Rule == "edit" && o.Notify == v.Notify && o.ORCPT == v.ORCPT })
	})
	if i < 0 {
		s.merge(r, v)

		return
	}

	// An edit that names the mailbox directly makes it no pure alias
	// target, whatever the order of the edits (M6.1).
	if !v.Expanded {
		for k := range s.rcpts[i].Via {
			if s.rcpts[i].Via[k].Rule == "edit" {
				s.rcpts[i].Via[k].Expanded = false
			}
		}
	}
}
