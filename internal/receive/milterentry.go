package receive

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/receive/milter"
)

// milterFilter is a compiled milter.filters entry of a generation.
type milterFilter struct {
	name string
	cfg  milter.Config
	// discard lets the filter's DISCARD drop the message (M13.1); without it
	// a DISCARD refuses.
	discard bool
	macros  [milter.StageEOH + 1]map[string]config.MilterMacro // additions per macro stage, canonical names
}

// compileMilters builds the filters of an instance; dialogues open per
// session when a list first reaches an entry.
func compileMilters(ic config.Instance) map[string]*milterFilter {
	out := map[string]*milterFilter{}

	for name, m := range ic.MilterFilters {
		network, address := "unix", strings.TrimPrefix(m.Endpoint, "unix:")
		if !strings.HasPrefix(m.Endpoint, "unix:") {
			network, address = "tcp", m.Endpoint
		}

		var actions, withheld uint32
		if m.Permissions.AddHeaders {
			actions |= milter.ActAddHeaders
		}

		if m.Permissions.ChangeHeaders {
			actions |= milter.ActChgHeaders | milter.ActAddHeaders

			if !m.Permissions.AddHeaders {
				withheld = milter.ActAddHeaders
			}
		}

		if m.Permissions.ChangeBody {
			actions |= milter.ActChgBody
		}

		// Envelope changes (M3.4 WP-9c): a new outbound sender and added
		// recipients. Deleting is offered because filters negotiate
		// adding and deleting together, but a deletion is a contract
		// error when sent (the RCPT's reporting obligation).
		if m.Permissions.ChangeSender {
			actions |= milter.ActChgFrom
		}

		if m.Permissions.ChangeRecipients {
			actions |= milter.ActAddRcpt | milter.ActDelRcpt
		}

		hold, discard := grantsMilter(ic.HoldSources, name), grantsMilter(ic.DiscardSources, name)
		if hold {
			actions |= milter.ActQuarantine
		}

		f := &milterFilter{name: name, discard: discard, cfg: milter.Config{
			Network: network, Address: address, Actions: actions, Withheld: withheld, Control: dialGuard(m.Network),
			ConnectTimeout: time.Duration(m.Timeouts.Connect), CommandTimeout: time.Duration(m.Timeouts.Command),
			EOMTimeout: time.Duration(m.Timeouts.EndOfMessage), MaxBody: ic.Limits.MaxMessageBytes,
		}}

		mm := m.Macros
		for stage, set := range map[int]map[string]config.MilterMacro{
			milter.StageConnect: mm.Connect, milter.StageHelo: mm.Helo, milter.StageMail: mm.Mail, milter.StageRcpt: mm.Rcpt,
			milter.StageData: mm.Data, milter.StageEOH: mm.EndOfHeaders, milter.StageEOM: mm.EndOfMessage,
		} {
			f.macros[stage] = map[string]config.MilterMacro{}
			for k, v := range set {
				f.macros[stage][config.MilterMacroName(k)] = v
			}
		}

		out[name] = f
	}

	return out
}

// milterEntry is a Milter list entry. Its dialogue belongs to the
// session, so it runs inline even when observed.
type milterEntry struct{ f *milterFilter }

func (m *milterEntry) kind() string       { return "milter" }
func (m *milterEntry) ref() string        { return m.f.name }
func (m *milterEntry) needsContent() bool { return true }
func (m *milterEntry) inline() bool       { return true }

func (m *milterEntry) call(ctx context.Context, req extRequest) (extResult, error) {
	d := req.facts.milters
	if d == nil {
		return extResult{}, errors.New("milter: no session")
	}

	return d.decide(ctx, m.f, req)
}

// milterExt is the entry for smtpd.milter_ref, or nil. A Milter entry
// has no overrides: CONTINUE continues, REJECT rejects, TEMPFAIL defers.
func milterExt(ref, onError string, lk *lookups) *extEntry {
	if ref == "" {
		return nil
	}

	return lk.sim.entry("milter", ref, true, &extEntry{ext: &milterEntry{f: lk.milters[ref]}, onError: onError})
}

// dialogues are the Milter dialogues of one session, one per filter and
// generation, opened when a list first reaches the filter.
type dialogues struct {
	s     *session
	open  map[*milterFilter]*dialogue
	edits []milterEdits // granted changes of enforced end-of-message entries
}

// milterEdits are one entry's changes, applied after the stage permits:
// a Milter filter's modifications, or an MTA hook's resulting header
// section, which replaces the section it saw.
type milterEdits struct {
	filter  string
	mods    []milter.Modification
	header  []headerField
	replace bool
	// body replaces the message's, octet for octet; nil keeps it.
	body []byte
	// envelope are a result's envelope operations against the view the
	// entry saw (M3.4 WP-9b, WP-9c).
	envelope []luaapi.Change
	// decider is the hook label a later scanner sees as decidedBy of the
	// recipients added here; empty means the MTA (Lua, Milter).
	decider string
	// silent: the source may discard, so its removals owe no report (M13.2).
	silent bool
}

// dialogue is the state of one filter's dialogue. Every event is sent
// at most once, in protocol order; events the filter missed are sent
// as context when it is first reached, except RCPTs its entry skipped
// (ARCHITECTURE "Milter").
type dialogue struct {
	ms        *milter.Session
	connected bool
	helo      string       // the hello name last sent
	heloTLS   string       // the TLS version sent with it
	mail      bool         // MAIL sent in this transaction
	data      bool         // DATA sent in this transaction
	offered   map[int]bool // RCPT origins sent or skipped in this transaction
	// sessionResult and messageResult keep a filter's ACCEPT ("accept"),
	// REJECT or TEMPFAIL for the rest of the session or message.
	sessionResult, messageResult string
	// discard is the filter's milterFilter.discard.
	discard   bool
	failedTxn int // a failed dialogue stays failed in its transaction
}

func newDialogues(s *session) *dialogues {
	return &dialogues{s: s, open: map[*milterFilter]*dialogue{}}
}

// messageStage reports whether a stage belongs to a message.
func messageStage(stage string) bool { return stage != "connect" && stage != "helo" }

// decide runs one entry: required context first, then the stage's event.
func (d *dialogues) decide(ctx context.Context, f *milterFilter, req extRequest) (extResult, error) {
	dl := d.open[f]
	if dl == nil {
		dl = &dialogue{failedTxn: -1}
		d.open[f] = dl
	}

	// The grant names the end of the message (smtpd.stage).
	mayDiscard := f.discard && req.stage == "end_of_message"
	dl.discard = mayDiscard

	if action, ok := dl.kept(req.stage); ok {
		return extResult{action: action}, nil
	}

	if dl.ms == nil {
		if dl.failedTxn == d.s.txn {
			return extResult{}, errors.New("milter: dialogue failed in this transaction")
		}

		ms, err := milter.Open(ctx, f.cfg)
		if err != nil {
			dl.failedTxn = d.s.txn

			return extResult{}, err
		}

		*dl = dialogue{ms: ms, failedTxn: -1, offered: dl.offered, discard: mayDiscard}
	}

	action, mods, err := d.events(ctx, f, dl, req)
	if err != nil {
		dl.ms.Close()
		*dl = dialogue{failedTxn: d.s.txn}

		return extResult{}, err
	}

	action, mods = wholeMessage(f, req, action, mods)

	if req.stage == "end_of_message" && !req.observe && action == "continue" && len(mods) > 0 {
		if err := d.stageEdits(f, req, mods); err != nil {
			return extResult{}, fmt.Errorf("milter %s: %w", f.name, err)
		}
	}

	return extResult{action: action}, nil
}

// stageEdits keeps a filter's changes for the end of the stage. Its envelope
// changes are checked against the envelope the stage shows so far, like a Lua
// result, and resolved again after the stage.
func (d *dialogues) stageEdits(f *milterFilter, req extRequest, mods []milter.Modification) error {
	d.s.takeResults(f.name, mods)

	mods, envelope, err := milterEnvelope(mods)
	if err != nil {
		return err
	}

	if len(envelope) > 0 {
		v, err := envelopeView(req.facts).apply(envelope)
		if err != nil {
			return err
		}

		if v.ignored > 0 {
			d.s.logger().Warn("milter removed a recipient the message does not have", "milter", f.name, "count", v.ignored)
		}
	}

	d.edits = append(d.edits, milterEdits{filter: f.name, mods: mods, envelope: envelope, silent: f.discard})

	return nil
}

// dropAction is a filter's DISCARD where the configuration allows it.
const dropAction = "discard"

// wholeMessage takes out what concerns the message as a whole, a DISCARD and
// a quarantine, and records it unless the entry only observes (M13.1).
func wholeMessage(f *milterFilter, req extRequest, action string, mods []milter.Modification) (string, []milter.Modification) {
	source := "milter:" + f.name

	if action == dropAction {
		if !req.observe {
			req.facts.prepend.discardMessage(source)
		}

		return "continue", nil
	}

	if !req.observe && action == "continue" {
		mods = quarantined(mods, func(reason string) { req.facts.prepend.hold(source, reason) })
	}

	return action, mods
}

// quarantined takes the filter's quarantine out of its changes.
func quarantined(mods []milter.Modification, hold func(reason string)) []milter.Modification {
	return slices.DeleteFunc(mods, func(m milter.Modification) bool {
		if m.Kind == milter.ModQuarantine {
			hold(m.Value)
		}

		return m.Kind == milter.ModQuarantine
	})
}

// grantsMilter reports a filter among the sources of an instance.
func grantsMilter(sources []config.FilterSource, name string) bool {
	return slices.ContainsFunc(sources, func(s config.FilterSource) bool { return s.MilterRef == name })
}

// kept is an answer that still holds for the stage: an ACCEPT ends the
// filter's part, a REJECT or TEMPFAIL repeats for the session or message.
func (dl *dialogue) kept(stage string) (string, bool) {
	r := dl.sessionResult
	if r == "" && messageStage(stage) {
		r = dl.messageResult
	}

	switch r {
	case "":
		return "", false
	case "accept":
		return "continue", true
	default:
		return r, true
	}
}

// level scopes a filter's answer: the session, the message, or one RCPT.
type level int

const (
	levelSession level = iota
	levelMessage
	levelRcpt
)

// answer maps a reply; done reports that the entry has its result.
func (dl *dialogue) answer(rp milter.Response, lv level) (string, bool) {
	var action string

	switch rp.Action {
	case milter.RespContinue:
		return "", false
	case milter.RespAccept:
		action = "accept"
	case milter.RespTempfail:
		action = "defer"
	case milter.RespDiscard:
		if dl.discard && lv != levelSession {
			dl.messageResult = "accept" // the filter has decided the message

			return dropAction, true
		}

		action = "reject" // no discard without a local rule
	default: // REJECT, a 5xx code
		action = "reject"
	}

	// ACCEPT at RCPT accepts the whole message for this filter, as at
	// any envelope event (libmilter smfi_setreply, SMFIR_ACCEPT); a
	// REJECT or TEMPFAIL there concerns this RCPT only.
	switch {
	case lv == levelSession:
		dl.sessionResult = action
	case lv == levelMessage, action == "accept":
		dl.messageResult = action
	}

	if action == "accept" {
		return "continue", true
	}

	return action, true
}

// events sends the context the filter missed and the stage's event.
func (d *dialogues) events(ctx context.Context, f *milterFilter, dl *dialogue, req extRequest) (string, []milter.Modification, error) {
	steps := d.contextSteps(f, dl, req)

	for _, st := range steps {
		rp, err := st.send(ctx)
		if err != nil {
			return "", nil, err
		}

		if action, done := dl.answer(rp, st.lv); done {
			return action, nil, nil
		}
	}

	switch req.stage {
	case "before_data":
		return d.final(ctx, dl, levelMessage, func(ctx context.Context) (milter.Response, error) {
			dl.data = true

			return dl.ms.Data(ctx, d.macros(f, milter.StageData, req))
		})
	case "end_of_message":
		return d.content(ctx, f, dl, req)
	}

	return "continue", nil, nil
}

func (d *dialogues) final(ctx context.Context, dl *dialogue, lv level, send func(context.Context) (milter.Response, error)) (string, []milter.Modification, error) {
	rp, err := send(ctx)
	if err != nil {
		return "", nil, err
	}

	if action, done := dl.answer(rp, lv); done {
		return action, nil, nil
	}

	return "continue", nil, nil
}

// step is one event with the scope of its answer.
type step struct {
	lv   level
	send func(context.Context) (milter.Response, error)
}

// contextSteps lists the events up to and including the stage's own
// event for the envelope stages; DATA and content follow in events.
func (d *dialogues) contextSteps(f *milterFilter, dl *dialogue, req extRequest) []step {
	fa := req.facts
	ms := dl.ms

	var out []step

	if !dl.connected {
		dl.connected = true

		out = append(out, step{levelSession, func(ctx context.Context) (milter.Response, error) {
			family := byte('4')
			if fa.client.Is6() && !fa.client.Is4In6() {
				family = '6'
			}

			return ms.Connect(ctx, d.macros(f, milter.StageConnect, req), "unknown", family, 0, addrString(fa))
		}})
	}

	// HELO goes again after a new name or after STARTTLS, which the
	// filter learns only from the HELO macros.
	if fa.helo != "" && (fa.helo != dl.helo || fa.tlsVersion != dl.heloTLS) && req.stage != "connect" {
		dl.helo, dl.heloTLS = fa.helo, fa.tlsVersion

		out = append(out, step{levelSession, func(ctx context.Context) (milter.Response, error) {
			return ms.Helo(ctx, d.macros(f, milter.StageHelo, req), fa.helo)
		}})
	}

	if !messageStage(req.stage) || !fa.inMail {
		return out
	}

	if !dl.mail {
		dl.mail = true
		if dl.offered == nil {
			dl.offered = map[int]bool{}
		}

		out = append(out, step{levelMessage, func(ctx context.Context) (milter.Response, error) {
			return ms.Mail(ctx, d.macros(f, milter.StageMail, req), "<"+fa.sender+">", nil)
		}})
	}

	if req.stage == "rcpt" {
		dl.offered[fa.rcpts] = true

		out = append(out, step{levelRcpt, func(ctx context.Context) (milter.Response, error) {
			return ms.Rcpt(ctx, d.rcptMacros(f, req, req.rcpt), "<"+req.rcpt+">", nil)
		}})

		return out
	}

	// Accepted RCPTs the filter never saw are context; a context RCPT
	// answer decides the stage, as no per-recipient result is left, but
	// like any RCPT answer it does not end the filter's message, so a
	// reset still sends ABORT.
	for i, o := range d.s.sources {
		if dl.offered[i] {
			continue
		}

		dl.offered[i] = true
		addr := o.received

		out = append(out, step{levelRcpt, func(ctx context.Context) (milter.Response, error) {
			return ms.Rcpt(ctx, d.rcptMacros(f, req, addr), "<"+addr+">", nil)
		}})
	}

	return out
}

// skipRcpt marks the current RCPT as offered to a filter whose entry
// the list did not reach, so it is never replayed later.
func (d *dialogues) skipRcpt(f *milterFilter, origin int) {
	dl := d.open[f]
	if dl == nil {
		dl = &dialogue{failedTxn: -1}
		d.open[f] = dl
	}

	if dl.offered == nil {
		dl.offered = map[int]bool{}
	}

	dl.offered[origin] = true
}

// content sends DATA if missed, the header fields, the end of headers,
// the body and the end of message.
func (d *dialogues) content(ctx context.Context, f *milterFilter, dl *dialogue, req extRequest) (string, []milter.Modification, error) {
	ms := dl.ms

	if !dl.data {
		dl.data = true

		if rp, err := ms.Data(ctx, d.macros(f, milter.StageData, req)); err != nil {
			return "", nil, err
		} else if action, done := dl.answer(rp, levelMessage); done {
			return action, nil, nil
		}
	}

	if req.content == nil {
		return "", nil, errors.New("milter: no content")
	}

	// The filter sees the header section with the changes of earlier
	// entries, so its index-based changes address the fields it saw.
	fields, bodyAt, err := currentFields(req.content, req.size, req.facts.edits())
	if errors.Is(err, errHeaderTooLarge) {
		// The client chose the size: refusing it keeps a sender from
		// skipping a filter with on_error continue.
		return "reject", nil, nil
	} else if err != nil {
		return "", nil, err
	}

	if action, done, err := d.headers(ctx, dl, fields); err != nil || done {
		return action, nil, err
	}

	if rp, err := ms.EOH(ctx, d.macros(f, milter.StageEOH, req)); err != nil {
		return "", nil, err
	} else if action, done := dl.answer(rp, levelMessage); done {
		return action, nil, nil
	}

	if action, done, err := d.body(ctx, dl, pendingBody(req.content, req.size, bodyAt, req.facts.edits())); err != nil || done {
		return action, nil, err
	}

	rp, mods, err := ms.EOM(ctx, d.macros(f, milter.StageEOM, req))
	if err != nil {
		return "", nil, err
	}

	action, done := dl.answer(rp, levelMessage)
	if !done {
		action = "continue"
	}

	dl.messageResult = "accept" // the message ended for this filter

	return action, mods, nil
}

// headers sends the header fields unless the filter declined them.
func (d *dialogues) headers(ctx context.Context, dl *dialogue, fields []headerField) (string, bool, error) {
	if !dl.ms.WantsHeaders() {
		return "", false, nil
	}

	for _, h := range fields {
		rp, err := dl.ms.Header(ctx, h.name, h.milterValue(dl.ms.LeadingSpace()))
		if err != nil {
			return "", false, err
		}

		if action, done := dl.answer(rp, levelMessage); done {
			return action, true, nil
		}
	}

	return "", false, nil
}

// body sends the body in chunks until the filter skips the rest.
func (d *dialogues) body(ctx context.Context, dl *dialogue, r io.Reader) (string, bool, error) {
	if !dl.ms.WantsBody() {
		return "", false, nil
	}

	buf := make([]byte, milter.ChunkSize)

	for {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			rp, serr := dl.ms.Body(ctx, buf[:n])
			if serr != nil {
				return "", false, serr
			}

			if rp.Action == milter.RespSkip {
				return "", false, nil
			}

			if action, done := dl.answer(rp, levelMessage); done {
				return action, true, nil
			}
		}

		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return "", false, nil
		}

		if err != nil {
			return "", false, fmt.Errorf("milter: spool: %w", err)
		}
	}
}

// reset ends a transaction: a filter that saw MAIL and no end of message
// gets ABORT; message state and edits are dropped.
func (d *dialogues) reset(ctx context.Context) {
	if d == nil {
		return
	}

	for _, dl := range d.open {
		if dl.ms != nil && dl.mail && dl.messageResult == "" {
			_ = dl.ms.Abort(ctx)
		}

		dl.mail, dl.data, dl.offered, dl.messageResult = false, false, nil, ""
	}

	d.edits = nil
}

// close ends every dialogue at the end of the session.
func (d *dialogues) close() {
	if d == nil {
		return
	}

	for _, dl := range d.open {
		if dl.ms != nil {
			dl.ms.Close()
		}
	}

	d.open = map[*milterFilter]*dialogue{}
}

// macros are the standard macros of a stage and the filter's additions.
func (d *dialogues) macros(f *milterFilter, stage int, req extRequest) milter.Macros {
	s, fa := d.s, req.facts
	m := milter.Macros{}

	switch stage {
	case milter.StageConnect:
		service := s.milterService
		if service == "" {
			service = s.p.Hostname
		}

		m["j"], m["{daemon_name}"] = s.p.Hostname, service
		m["{client_addr}"], m["{client_name}"], m["{client_ptr}"] = addrString(fa), clientName(fa.sessionFacts), "unknown"
		m["_"] = clientName(fa.sessionFacts) + " [" + addrString(fa) + "]"
	case milter.StageHelo:
		if fa.tlsVersion != "" {
			// Postfix spells the version TLSv1.3.
			m["{tls_version}"], m["{cipher}"] = strings.Replace(fa.tlsVersion, "TLS ", "TLSv", 1), fa.tlsCipher
		}
	case milter.StageMail:
		m["{mail_addr}"] = fa.sender
	}

	if stage != milter.StageConnect && stage != milter.StageHelo && fa.qid != "" {
		m["i"] = fa.qid
	}

	for name, v := range f.macros[stage] {
		if val, ok := d.field(v, fa); ok {
			m[name] = val
		}
	}

	return m
}

func (d *dialogues) rcptMacros(f *milterFilter, req extRequest, rcpt string) milter.Macros {
	m := d.macros(f, milter.StageRcpt, req)
	m["{rcpt_addr}"] = rcpt

	return m
}

// field is an approved context field or a fixed value; an absent field
// is not sent.
func (d *dialogues) field(v config.MilterMacro, fa stageFacts) (string, bool) {
	if v.Value != "" {
		return v.Value, true
	}

	var val string

	switch v.From {
	case "session.id":
		val = d.s.sid
	case "listener.name":
		val = fa.listener
	case "instance.name":
		val = d.s.p.Instance
	case "client.address":
		val = addrString(fa)
	case "helo.name":
		val = fa.helo
	case "auth.account":
		val = fa.account
	case "auth.mechanism":
		if fa.account != "" && d.s.auth != nil {
			val = d.s.auth.mech
		}
	case "message.id":
		val = fa.qid
	}

	return val, val != ""
}
