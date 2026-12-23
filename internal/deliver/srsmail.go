package deliver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/smtp"
)

// SRSMail is the forwarding service of a route with routing.transport
// srsmail (M6.1, ARCHITECTURE "Forwarding without shared queue
// access"). Deliver registers each target of a relayed redirect as its
// own version-3 relayed_redirect context, commits it with the queue ID
// and asks srsmail to deliver it; srsmail applies SRS and DKIM2 and
// reports when its egress accepted the copy.
type SRSMail struct {
	// Socket is the Unix socket of the private API, Token the producer's
	// bearer token.
	Socket string
	Token  string
	// Instance, Route and SigningDomain name the producer instance, the
	// egress route and the signing domain of the copies; RequireTLS asks
	// the egress route to enforce TLS.
	Instance      string
	Route         string
	SigningDomain string
	RequireTLS    bool
	// MarkerField is the field the mailbox server prepends to a redirect;
	// Unmarked is the route of a message without it ("" fails such a
	// message).
	MarkerField string
	Unmarked    string
	// Timeout bounds one API call.
	Timeout time.Duration
	// Return hands bounces to srsmail's return addresses back through
	// srsmail; ClassicLocal is its route for a target in Local (lower
	// case) when neither message carries DKIM2 fields.
	Return       bool
	ClassicLocal string
	Local        map[string]bool
	// MaxBytes is the largest message handed over; Budget bounds what
	// the route's attempts hold for requests at once.
	MaxBytes int64
	Budget   *dkim2.Budget
}

// redirect reports a route that forwards redirects, whose marker must be
// read before a result binds a recipient.
func (s *SRSMail) redirect() bool { return s != nil && !s.Return }

// srsmail reasons: fixed diagnostic keys, never srsmail's codes.
const (
	reasonSRSUnavailable = "srsmail.unavailable"
	// reasonSRSSkipped marks a recipient the attempt's time ran out
	// before, without a call to srsmail: no attempt (queue.NoAttempt).
	reasonSRSSkipped       = "srsmail.skipped"
	reasonSRSTemporary     = "srsmail.temporary"
	reasonSRSPolicy        = "srsmail.policy"
	reasonSRSInvalid       = "srsmail.invalid"
	reasonSRSConflict      = "srsmail.conflict"
	reasonSRSRejected      = "srsmail.rejected"
	reasonSRSRefused       = "srsmail.refused"
	reasonSRSRetired       = "srsmail.retired"
	reasonSRSUnmarked      = "srsmail.unmarked"
	reasonSRSMarker        = "srsmail.marker"
	reasonSRSMarkerChanged = "srsmail.marker_changed"
	reasonSRSRouteChanged  = "srsmail.route_changed"
	reasonSRSORCPT         = "srsmail.orcpt"
	reasonSRSSize          = "srsmail.size"
	reasonSRSBusy          = "srsmail.busy"
	reasonSRSUnconfirmed   = "srsmail.unconfirmed"
)

// maxSRSReply bounds a reply body of the API.
const maxSRSReply = 64 << 10

// srsReply is the API's Result: a status and, for a refusal, its code.
// Kind is the refusal class the HTTP status gives; "" is success.
type srsReply struct {
	// HTTP is the reply's HTTP status, not part of the body.
	HTTP   int    `json:"-"`
	Status string `json:"status"`
	Code   string `json:"code,omitempty"`
	// Recipient is a validated return's issued target.
	Recipient string `json:"recipient,omitempty"`
	Kind      string `json:"-"`
}

// srsCall posts body to path and reads the Result. A transport failure
// or an unreadable reply is an error: srsmail may have acted, and every
// call is idempotent, so the attempt is simply repeated.
func (s *SRSMail) call(ctx context.Context, path string, body any) (srsReply, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return srsReply{}, fmt.Errorf("%w: %w", errSRSNotSent, err)
	}

	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://srsmail"+path, bytes.NewReader(raw))
	if err != nil {
		return srsReply{}, fmt.Errorf("%w: %w", errSRSNotSent, err)
	}

	// Only a request that reached a connection may have been taken: one
	// refused before the dial succeeded, a cancellation while the body
	// was built included, was never sent.
	var dialed atomic.Bool

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.Token)

	// A redirection is never followed: it could repeat the request or
	// let another endpoint decide; it fails the call.
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("deliver: srsmail redirection refused")
	}, Transport: &http.Transport{
		Proxy: nil, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer

			c, err := d.DialContext(ctx, "unix", s.Socket)
			if err == nil {
				dialed.Store(true)
			}

			return c, err
		},
	}}

	resp, err := client.Do(req)
	if err != nil && !dialed.Load() {
		return srsReply{}, fmt.Errorf("%w: %w", errSRSNotSent, err)
	}

	if err != nil {
		return srsReply{}, err
	}

	defer resp.Body.Close()

	return readSRSReply(resp)
}

// readSRSReply reads the whole reply within the limit as one JSON
// object and classes it by HTTP status: a cut, trailing or
// contradictory reply is an error, never a success, so after the
// handoff it leaves the recipient uncertain.
func readSRSReply(resp *http.Response) (srsReply, error) {
	var r srsReply

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSRSReply+1))
	if err != nil {
		return srsReply{}, fmt.Errorf("deliver: srsmail reply: %w", err)
	}

	if len(data) > maxSRSReply {
		return srsReply{}, errors.New("deliver: srsmail reply over its limit")
	}

	// Invalid UTF-8 or an unpaired surrogate escape would decode as
	// U+FFFD (RFC 8259 §8.1, §8.2).
	if !lookup.StrictText(data) {
		return srsReply{}, errors.New("deliver: srsmail reply is no UTF-8")
	}

	if err := json.Unmarshal(data, &r); err != nil {
		return srsReply{}, fmt.Errorf("deliver: srsmail reply: %w", err)
	}

	if !lookup.UniqueObject(data) {
		// A field named twice could be read either way.
		return srsReply{}, errors.New("deliver: srsmail reply names a field twice")
	}

	switch {
	case resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated:
		if !srsSuccess(r, data) {
			return srsReply{}, errors.New("deliver: srsmail success with a refusal")
		}

		r.HTTP = resp.StatusCode

		return r, nil
	case resp.StatusCode < 400 || r.Status != "error" || r.Code == "" || r.Recipient != "":
		// Only an error Result with its code is a refusal; any other
		// answer, a redirection included, proves nothing either way.
		return srsReply{}, fmt.Errorf("deliver: srsmail reply with status %d is no refusal", resp.StatusCode)
	}

	r.Kind = srsRefusalKind(resp.StatusCode)

	return r, nil
}

// srsSuccess reports a success reply that names its state, or for a
// validated return only its target with no status or code field at
// all, and carries no refusal code.
func srsSuccess(r srsReply, data []byte) bool {
	if r.Recipient != "" {
		return r.Status == "" && r.Code == "" && !lookup.StatusFields(data)
	}

	return r.Status != "" && r.Status != "error" && r.Code == ""
}

// srsRefusalKind is the refusal class of an HTTP status.
func srsRefusalKind(status int) string {
	switch status {
	case http.StatusConflict:
		return "conflict"
	case http.StatusUnprocessableEntity:
		return "permanent"
	case http.StatusBadRequest:
		return "invalid"
	case http.StatusForbidden:
		return "policy"
	case http.StatusUnauthorized:
		// The service credential, never the recipient: a deferral
		// keeps the message while the operator renews the token.
		return "auth"
	}

	return "temporary"
}

// viaSRSMail hands each recipient of the lease to srsmail. The message
// must carry the marker field first after the trace fields; a message
// without it, such as a vacation reply of the same mailbox server, waits
// for the unmarked route instead. Until the content was read the
// recipients stay unbound, so that such a move remains possible.
func (a *run) viaSRSMail(ctx context.Context, route Route, env *smtp.Envelope, sendIdx []int, results []queuewire.Result) []queuewire.Result {
	s := route.SRSMail

	// A message over the limit is never read; the budget covers the
	// message and the request built from it.
	if a.l.Length > s.MaxBytes {
		for _, k := range sendIdx {
			results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 554, "5.3.4", reasonSRSSize
		}

		return results
	}

	charge := config.SRSMailCharge * a.l.Length
	if reason := acquireSRS(ctx, s.Budget, charge); reason != "" {
		return a.fill(results, sendIdx, queuewire.OutcomeDeferred, reason)
	}
	defer s.Budget.Release(charge)

	content, ok := a.readContent(ctx)
	if !ok {
		return a.fill(results, sendIdx, queuewire.OutcomeDeferred, "queue.unavailable")
	}

	if s.Return {
		// The return carries the bounce as queued and as edited; an
		// edited copy's growth is reserved before it is built.
		queued := content

		content, sendIdx = a.hookMessage(ctx, content, nil, sendIdx)
		a.envTo(env, sendIdx)

		content, sendIdx, release := a.luaReserved(ctx, s, route, env, content, srsSize(queued), sendIdx, results)
		if len(sendIdx) == 0 {
			return results
		}

		return a.viaSRSReturn(ctx, s, queued, content, sendIdx, results, release)
	}

	// The marker is read from the message as queued, before a script
	// could remove it, and counts only for a message from a redirect
	// input: anywhere else it is a client's text (srsmail's contract:
	// the mailbox server's assertion on its authenticated input).
	from, sendIdx, aliasPlan := a.srsTargets(s, content, sendIdx, results)
	if len(sendIdx) == 0 {
		return results
	}

	// Only the recipients srsmail takes are classified; one a hook held
	// back stays unbound for its retry.
	a.srsTaken = map[int]bool{}
	for _, k := range sendIdx {
		a.srsTaken[k] = true
	}

	// outbound.transmit sees only the recipients of this copy.
	a.envTo(env, sendIdx)

	queued := content

	content, sendIdx = a.hookMessage(ctx, content, nil, sendIdx)
	a.envTo(env, sendIdx)

	content, sendIdx, release := a.luaReserved(ctx, s, route, env, content, 0, sendIdx, results)
	if len(sendIdx) == 0 {
		return results
	}

	if release == nil {
		if release, ok = a.srsFits(ctx, s, content, nil, sendIdx, results); !ok {
			return results
		}
	}

	defer release()

	// srsmail sees only this copy: it may forward it without DKIM2 only on
	// the statement that no such field arrived.
	plan := a.srsPlan(content, from)
	plan.received = receivedDKIM2(a.l.DKIM2 || dkim2Fields(queued))

	if aliasPlan {
		plan.operation = srsProducerAlias
	}

	a.srsForward(ctx, s, plan, sendIdx, results)

	return results
}

// srsForward hands plan to srsmail for each recipient. An alias expansion
// names the hosted address the recipient came from.
func (a *run) srsForward(ctx context.Context, s *SRSMail, plan srsPlan, sendIdx []int, results []queuewire.Result) {
	for _, k := range sendIdx {
		if ctx.Err() != nil {
			results[k].Outcome, results[k].Reason = queuewire.OutcomeDeferred, reasonSRSSkipped

			continue
		}

		p := plan
		if p.operation == srsProducerAlias {
			p.from = a.l.Recipients[k].Original
		}

		a.srsDeliver(ctx, s, p, k, &results[k])
	}
}

// srsTargets classifies the message by its marker and returns the
// redirecting address and the recipients srsmail takes; the others are
// settled in results. The bool reports the producer's own alias
// forwards of an unmarked message.
func (a *run) srsTargets(s *SRSMail, content []byte, sendIdx []int, results []queuewire.Result) (string, []int, bool) {
	from, marker := redirectedFrom(content, s.MarkerField)
	if a.l.RedirectInput && !strings.EqualFold(a.l.RedirectMarker, s.MarkerField) {
		// The route names another marker field than the one read at
		// admission: a redirect could pass as unmarked, so it waits.
		a.s.cfg.Log.Warn("redirect marker field changed since admission", "queue_id", a.l.QueueID, "route", a.l.Route)

		for _, k := range sendIdx {
			results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeDeferred, 451, "4.3.5", reasonSRSMarkerChanged
		}

		return from, nil, false
	}

	if !a.l.RedirectInput {
		marker = markerAbsent
	}

	switch marker {
	case markerAbsent:
		// A target only alias expansion reached is the producer's own
		// forward of the hosted alias address; anything else unmarked
		// takes the unmarked route.
		var aliased []int
		if aliased, sendIdx = a.srsAliased(sendIdx); len(sendIdx) > 0 {
			a.unmarked(s, sendIdx, results)
		}

		return from, aliased, true
	case markerInvalid:
		// A redirect whose marker names no address srsmail can take:
		// never the unmarked route, which would send it without SRS.
		a.s.cfg.Log.Warn("redirect marker without a usable address on an srsmail route", "queue_id", a.l.QueueID, "route", a.l.Route)

		for _, k := range sendIdx {
			results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 554, "5.3.0", reasonSRSMarker
		}

		return from, nil, false
	}

	return from, sendIdx, false
}

// srsFits checks the copy srsmail gets as srsPlan builds it, after a
// script's edits and the empty body line of a message of header fields
// only: over the route's limit it fails as an oversized queued message
// does, and its growth past the queued length takes its own share of
// the working set, released by the returned function. A return passes
// the queued original too, which srsmail gets beside the copy.
func (a *run) srsFits(ctx context.Context, s *SRSMail, content, original []byte, sendIdx []int, results []queuewire.Result) (func(), bool) {
	o := int64(0)
	if original != nil {
		o = srsSize(original)
	}

	return a.srsFitsSize(ctx, s, srsSize(content), o, 0, sendIdx, results)
}

// srsFitsSize is srsFits for the sizes n of the copy and o of the
// original (0 for none), known before the copy is built.
// held counts a copy kept beside the queued message, such as a return's
// edited copy.
func (a *run) srsFitsSize(_ context.Context, s *SRSMail, n, o, held int64, sendIdx []int, results []queuewire.Result) (func(), bool) {
	if n > s.MaxBytes || o > s.MaxBytes {
		for _, k := range sendIdx {
			results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 554, "5.3.4", reasonSRSSize
		}

		return nil, false
	}

	// A return also carries the original as queued, which may grow by
	// its empty body line: the larger copy's growth counts once.
	extra := config.SRSMailCharge*max(max(n, o)-a.l.Length, 0) + held
	if extra <= 0 {
		return func() {}, true
	}

	// The attempt already holds the queued length: growth never waits
	// while holding it, so two attempts cannot stall each other; one
	// that finds no room now defers and frees its share.
	if !s.Budget.TryAcquire(extra) {
		a.fill(results, sendIdx, queuewire.OutcomeDeferred, reasonSRSBusy)

		return nil, false
	}

	return func() { s.Budget.Release(extra) }, true
}

// luaReserved runs luaContent and reserves an edited copy's growth, with
// the original's size o (0 for none), before the copy is built. The
// returned release is nil when no copy was edited or none is sent.
func (a *run) luaReserved(ctx context.Context, s *SRSMail, route Route, env *smtp.Envelope, content []byte, o int64, sendIdx []int, results []queuewire.Result) ([]byte, []int, func()) {
	var release func()

	reserve := func(n int64) bool {
		var ok bool

		// A return keeps its edited copy beside the queued original.
		held := int64(0)
		if o > 0 {
			held = n
		}

		release, ok = a.srsFitsSize(ctx, s, n, o, held, sendIdx, results)

		return ok
	}

	content, sendIdx = a.luaContent(ctx, route, env, content, sendIdx, results, reserve)
	if len(sendIdx) == 0 && release != nil {
		release()
		release = nil
	}

	return content, sendIdx, release
}

// srsSize is the length of content as srsmail gets it: a message of
// header fields only gains its empty body line.
func srsSize(content []byte) int64 {
	n := int64(len(content))
	if headerOnly(content) {
		n += 2
	}

	return n
}

// headerOnly reports a message of header fields only: no empty line and
// no line that neither starts nor continues a field, where cleanup
// would see a body (RFC 5322 §3.5).
func headerOnly(m []byte) bool {
	if bytes.Contains(m, []byte("\r\n\r\n")) {
		return false
	}

	for rest := m; len(rest) > 0; {
		line := rest
		if i := bytes.Index(rest, []byte("\r\n")); i >= 0 {
			line, rest = rest[:i], rest[i+2:]
		} else {
			rest = nil
		}

		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			continue
		}

		if name, _, ok := bytes.Cut(line, []byte(":")); !ok || !fieldName(bytes.TrimRight(name, " \t")) {
			return false
		}
	}

	return true
}

// acquireSRS waits a short time for the route's working set; a busy
// route defers.
func acquireSRS(ctx context.Context, b *dkim2.Budget, n int64) string {
	wctx, cancel := context.WithTimeout(ctx, signWait)
	defer cancel()

	switch {
	case b.Acquire(wctx, n) == nil:
		return ""
	case ctx.Err() != nil:
		return queuewire.ReasonCancelled
	}

	return reasonSRSBusy
}

// unmarked moves the recipients of a message without the marker to the
// unmarked route while they are unbound; a bound one, or one without
// such a route, fails: srsmail cannot forward it, and sending it
// without SRS from a forwarding route is not this route's choice.
func (a *run) unmarked(s *SRSMail, sendIdx []int, results []queuewire.Result) []queuewire.Result {
	to, known := a.g.routes[s.Unmarked]

	for _, k := range sendIdx {
		r := a.l.Recipients[k]

		if s.Unmarked != "" && known && !to.Archive && to.SRSMail == nil && !r.Selected {
			results[k] = queuewire.Result{Recipient: r.Index, Outcome: queuewire.OutcomeDeferred, Reason: reasonRouteSelected, Route: s.Unmarked}

			continue
		}

		results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 554, "5.3.0", reasonSRSUnmarked
	}

	a.s.cfg.Log.Warn("message without the redirect marker on an srsmail route", "queue_id", a.l.QueueID, "route", a.l.Route, "moved", s.Unmarked != "" && known)

	return results
}

// readContent reads the whole message of the lease, checked against its
// length and digest.
func (a *run) readContent(ctx context.Context) ([]byte, bool) {
	data, err := a.s.dialQueue(ctx)
	if err != nil {
		return nil, false
	}
	defer data.close()

	stop := context.AfterFunc(ctx, func() { _ = data.c.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	if err := data.c.WriteMessage(queuewire.OpFetch, queuewire.Fetch{Token: a.l.Token}); err != nil || data.c.Flush() != nil {
		return nil, false
	}

	content, err := io.ReadAll(&contentReader{cr: data.c.Content(queuewire.OpEnd), length: a.l.Length, sum: a.l.SHA256})
	if err != nil {
		return nil, false
	}

	return content, true
}

// Marker states of a message on an srsmail route.
type markerState int

const (
	markerAbsent markerState = iota
	markerValid
	markerInvalid
)

// maxMarker bounds the marker field's unfolded value.
const maxMarker = 1024

// redirectedFrom returns the redirecting address the mailbox server put
// in field: the first field of the header section after the Received
// fields this MTA and its inputs added. A field further down came from
// the message itself, from a notification a user composed or from a
// PREPEND action, and names nobody; but it makes the message invalid,
// never unmarked, so a redirect behind a field an input inserted never
// leaves without SRS. The scan copies only the marker's value, so a
// long header costs one pass.
func redirectedFrom(content []byte, field string) (string, markerState) {
	var (
		value []byte
		in    bool // inside the marker field
	)

	for rest := content; len(rest) > 0; {
		line := rest
		if i := bytes.Index(rest, []byte("\r\n")); i >= 0 {
			line, rest = rest[:i], rest[i+2:]
		} else {
			rest = nil
		}

		folded := len(line) > 0 && (line[0] == ' ' || line[0] == '\t')

		switch {
		case in && folded:
			if len(value)+len(line) > maxMarker {
				return "", markerInvalid
			}

			value = append(value, line...)

			continue
		case in, len(line) == 0:
			// The marker field ended, or the header section without one.
			return markerAddress(value, in)
		case folded:
			continue // a Received field's continuation
		}

		name, v, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			return "", markerAbsent
		}

		name = bytes.TrimRight(name, " \t")

		switch {
		case bytes.EqualFold(name, []byte("Received")):
		case bytes.EqualFold(name, []byte(field)):
			if len(v) > maxMarker {
				return "", markerInvalid
			}

			value, in = append(value, v...), true
		default:
			return markerBelow(rest, field)
		}
	}

	return markerAddress(value, in)
}

// markerBelow reports a marker field anywhere in the rest of the header
// section as invalid, its absence as absent. The section ends at the
// first line that neither starts a field nor continues one, as cleanup
// and headerEnd end it.
func markerBelow(rest []byte, field string) (string, markerState) {
	for name := range fieldNames(rest) {
		if bytes.EqualFold(name, []byte(field)) {
			return "", markerInvalid
		}
	}

	return "", markerAbsent
}

// fieldNames yields the names of the header fields at the start of
// text, up to where cleanup ends the header section: the empty line or
// the first line that neither starts nor continues a field. A name may
// end in white space before the colon (RFC 5322 §4.5.3, obsolete
// syntax).
func fieldNames(text []byte) iter.Seq[[]byte] {
	return func(yield func([]byte) bool) {
		for rest := text; len(rest) > 0; {
			line := rest
			if i := bytes.Index(rest, []byte("\r\n")); i >= 0 {
				line, rest = rest[:i], rest[i+2:]
			} else {
				rest = nil
			}

			if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
				continue
			}

			name, _, ok := bytes.Cut(line, []byte(":"))
			if name = bytes.TrimRight(name, " \t"); !ok || !fieldName(name) || !yield(name) {
				return
			}
		}
	}
}

// fieldName reports a header field name: printable characters other
// than the colon (RFC 5322 §2.2).
func fieldName(name []byte) bool {
	if len(name) == 0 {
		return false
	}

	for _, c := range name {
		if c < 33 || c > 126 || c == ':' {
			return false
		}
	}

	return true
}

// markerAddress is the address of a marker value: one mailbox (RFC 5321
// §4.1.2), in matching angle brackets or bare, without a quoted local
// part or a list.
func markerAddress(value []byte, in bool) (string, markerState) {
	if !in {
		return "", markerAbsent
	}

	addr := strings.TrimSpace(strings.ReplaceAll(string(value), "\t", " "))
	if inner, ok := strings.CutPrefix(addr, "<"); ok {
		if addr, ok = strings.CutSuffix(inner, ">"); !ok {
			return "", markerInvalid
		}
	}

	if _, err := smtp.ParseMailbox(addr); err != nil || strings.ContainsAny(addr, " <>\",;()") {
		return "", markerInvalid
	}

	return addr, markerValid
}

// srsPlan is what every context of one lease shares.
type srsPlan struct {
	message []byte
	// original is a return's bounce as queued, before a script's edits.
	original []byte
	digest   string
	from     string
	attrs    srsAttributes
	// operation is the srsmail context operation: a relayed redirect
	// unless the producer expanded an alias.
	operation string
	// received states whether a message to forward arrived with DKIM2
	// fields; a return states nothing.
	received string
}

// receivedDKIM2 is the value of received_dkim2.
func receivedDKIM2(present bool) string {
	if present {
		return "present"
	}

	return "absent"
}

// The srsmail context operations SwitchPost registers.
const (
	srsRelayedRedirect = "relayed_redirect"
	srsProducerAlias   = "producer_alias_expansion"
)

// srsAliased splits sendIdx into the recipients only alias expansion
// reached, with their hosted address, and the rest. No served domain
// takes a redirect route, so an alias target here is external.
func (a *run) srsAliased(sendIdx []int) (aliased, rest []int) {
	for _, k := range sendIdx {
		if a.l.Recipients[k].Alias {
			aliased = append(aliased, k)
		} else {
			rest = append(rest, k)
		}
	}

	return aliased, rest
}

func (a *run) srsPlan(content []byte, from string) srsPlan {
	if headerOnly(content) {
		// A message of header fields only gets its empty body line, the
		// form srsmail takes (RFC 5322 §3.5 allows both).
		content = append(content, "\r\n"...)
	}

	sum := sha256.Sum256(content)

	return srsPlan{message: content, digest: hex.EncodeToString(sum[:]), from: from, attrs: a.srsAttributes(), operation: srsRelayedRedirect}
}

// srsDeliver registers, commits and delivers the context of recipient k
// and completes it once accepted. Context ID and generation derive from
// this instance, the queue ID and the recipient, never from the
// provider settings, so a retry registers the same context and srsmail
// never sends an accepted branch twice; a changed setting makes srsmail
// refuse the reuse, which defers.
func (a *run) srsDeliver(ctx context.Context, s *SRSMail, plan srsPlan, k int, res *queuewire.Result) {
	if _, ok := srsORCPT(a.l.Recipients[k].ORCPT); !ok {
		// srsmail carries rfc822 and utf-8 only; a relay must not drop
		// the parameter (RFC 3461 §5.2.1).
		res.Outcome, res.Code, res.Enhanced, res.Reason = queuewire.OutcomeFailed, 554, "5.3.3", reasonSRSORCPT

		return
	}

	c := a.srsContext(s, plan, k)
	ref := map[string]string{"context_id": c.ID, "generation": c.Generation, "message_sha256": plan.digest}

	reply, err := s.call(ctx, "/v3/contexts", c)
	if err == nil && reply.Kind == "conflict" && reply.Code == "context_completed" {
		// Completed only after every branch was accepted: this very plan
		// went out before.
		res.Outcome, res.Code, res.Enhanced, res.DSN = queuewire.OutcomeRelayed, 250, "2.0.0", true

		return
	}

	if a.srsFailed(err, reply, res) || !srsAcknowledged(reply, "registered", res) {
		return
	}

	commit := map[string]string{"context_id": c.ID, "generation": c.Generation, "message_sha256": plan.digest, "native_id": srsNativeID(a.l.QueueID, c.ID)}
	if reply, err = s.call(ctx, "/v1/contexts/commit", commit); a.srsFailed(err, reply, res) || !srsAcknowledged(reply, "committed", res) {
		return
	}

	// The handoff boundary: a hold set since the lease stops it here, and
	// a crash after it leaves the recipient uncertain, never resent
	// blindly (ARCHITECTURE "Handoff risk").
	if !a.srsHandoff(ctx, k, res) {
		return
	}

	reply, err = s.call(ctx, "/v1/deliver", map[string]string{"context_id": c.ID, "branch_id": srsBranch})
	if srsLost(err, res) {
		return
	}

	if a.srsFailed(err, reply, res) {
		if reply.Kind == "permanent" && reply.Code == "egress_rejected" {
			// The only branch is final: retiring releases srsmail's copy, and
			// a replay of the plan then answers context_retired, never
			// context_completed.
			a.srsComplete(ctx, s, ref)
		}

		return
	}

	if reply.Status != "accepted" {
		// A success without acceptance, or a status the API does not
		// name, never shows that srsmail did not take the copy.
		res.Outcome, res.Reason = queuewire.OutcomeUncertain, reasonSRSUnconfirmed

		return
	}

	// srsmail took NOTIFY and ORCPT with the branch: a success report is
	// its egress path's to give (RFC 3461 §5.2.2, §6.2.1).
	res.Outcome, res.Code, res.Enhanced, res.DSN = queuewire.OutcomeRelayed, 250, "2.0.0", true

	a.srsComplete(ctx, s, ref)
}

// srsComplete retires a context whose branch is final. Completion only
// releases srsmail's copy; a failure leaves it to srsmail's own
// reconciliation.
func (a *run) srsComplete(ctx context.Context, s *SRSMail, ref map[string]string) {
	if reply, err := s.call(ctx, "/v1/contexts/complete", ref); err != nil || reply.Kind != "" {
		a.s.cfg.Log.Debug("srsmail completion not confirmed", "queue_id", a.l.QueueID)
	}
}

// srsFailed maps a failed call onto res and reports whether it failed.
// A temporary condition, an unreachable or confused service and the
// operator's own grants defer; srsmail's permanent refusal fails; a
// context srsmail retired without proof of acceptance is uncertain.
func (a *run) srsFailed(err error, r srsReply, res *queuewire.Result) bool {
	if err == nil && r.Kind == "" {
		return false
	}

	res.Outcome = queuewire.OutcomeDeferred

	if err != nil {
		res.Reason = reasonSRSUnavailable
	} else {
		srsRefusal(r, res)
	}

	if res.Reason == reasonSRSPolicy || res.Reason == reasonSRSInvalid || res.Reason == reasonSRSConflict {
		// The operator's grants, or a plan srsmail does not take: a
		// deferral keeps the message while someone looks.
		a.s.cfg.Log.Warn("srsmail refused a relayed redirect", "queue_id", a.l.QueueID, "reason", res.Reason, "code", srsLogCode(r.Code))
	}

	return true
}

// srsAcknowledged reports the success state a step before the handoff
// must answer; any other success proves the step did not happen as
// planned, so the recipient defers before any handoff risk.
func srsAcknowledged(r srsReply, state string, res *queuewire.Result) bool {
	if r.Status == state {
		return true
	}

	res.Outcome, res.Reason = queuewire.OutcomeDeferred, reasonSRSInvalid

	return false
}

// srsUncertain are srsmail's codes for a copy its egress may have handed
// on without a confirmed outcome.
var srsUncertain = map[string]bool{"smtp_acceptance_uncertain": true, "return_delivery_uncertain": true}

// srsRefusal sets the outcome of an answer srsmail refused.
func srsRefusal(r srsReply, res *queuewire.Result) {
	switch {
	case srsUncertain[r.Code]:
		// srsmail's egress may have handed the copy on, whatever status
		// carried the code: the queue keeps the doubt, never an ordinary
		// deferral or failure that could end in a definitive report.
		res.Outcome, res.Reason = queuewire.OutcomeUncertain, reasonSRSUnconfirmed
	case r.Kind == "permanent" && r.Code == "egress_rejected":
		res.Outcome, res.Code, res.Enhanced, res.Reason = queuewire.OutcomeFailed, 554, "5.0.0", reasonSRSRejected
	case r.Kind == "permanent":
		res.Outcome, res.Code, res.Enhanced, res.Reason = queuewire.OutcomeFailed, 554, "5.3.0", reasonSRSRefused
	case r.Kind == "conflict" && r.Code == "context_retired":
		res.Outcome, res.Reason = queuewire.OutcomeUncertain, reasonSRSRetired
	case r.Kind == "conflict":
		res.Reason = reasonSRSConflict
	case r.Kind == "policy", r.Kind == "auth":
		res.Reason = reasonSRSPolicy
	case r.Kind == "invalid":
		res.Reason = reasonSRSInvalid
	default:
		res.Reason = reasonSRSTemporary
	}
}

// srsBranch and srsInput name the single branch and input of a context.
const (
	srsBranch = "r1"
	srsInput  = "i1"
)

var srsIdentifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// srsNativeID is the queue ID when srsmail takes it as an identifier,
// else the context ID.
func srsNativeID(qid, contextID string) string {
	if srsIdentifier.MatchString(qid) {
		return qid
	}

	return contextID
}

// srsDerive is a stable identifier of the recipient's context: this
// instance's name, the queue ID and the recipient, none of which a
// reload changes.
func (a *run) srsDerive(salt string, k int) string {
	r := a.l.Recipients[k]
	sum := sha256.Sum256([]byte(salt + "\x00" + a.s.cfg.Instance + "\x00" + a.l.QueueID + "\x00" + fmt.Sprint(r.Index) + "\x00" + r.Address))

	return hex.EncodeToString(sum[:])
}

// srsContext is the version-3 relayed_redirect context of recipient k.
type srsContext struct {
	Version       int             `json:"version"`
	ID            string          `json:"id"`
	Generation    string          `json:"generation"`
	Instance      string          `json:"instance"`
	Operation     string          `json:"operation"`
	Complete      bool            `json:"complete"`
	Message       []byte          `json:"message"`
	MessageSHA256 string          `json:"message_sha256"`
	ReceivedDKIM2 string          `json:"received_dkim2,omitempty"`
	Incoming      srsEnvelope     `json:"incoming"`
	Branches      []srsBranchSpec `json:"branches"`
}

type srsEnvelope struct {
	Attributes srsAttributes `json:"attributes"`
	MailFrom   string        `json:"mail_from"`
	Recipients []srsInputs   `json:"recipients"`
}

type srsInputs struct {
	ID      string       `json:"id"`
	Address string       `json:"address"`
	DSN     srsRecipient `json:"dsn"`
}

type srsBranchSpec struct {
	ID                    string        `json:"id"`
	Kind                  string        `json:"kind"`
	MailFrom              string        `json:"mail_from"`
	Recipient             string        `json:"recipient"`
	NativeOriginalAddress string        `json:"native_original_address"`
	Message               []byte        `json:"message"`
	MessageSHA256         string        `json:"message_sha256"`
	Attributes            srsAttributes `json:"attributes"`
	DSN                   srsRecipient  `json:"dsn"`
	Policy                srsPolicy     `json:"policy"`
}

type srsPolicy struct {
	Route         string `json:"route"`
	SigningDomain string `json:"signing_domain"`
	RequireTLS    bool   `json:"require_tls"`
	Archive       string `json:"archive"`
}

type srsParameter struct {
	Presence string `json:"presence"`
	Source   string `json:"source"`
	Value    string `json:"value"`
}

type srsNotify struct {
	Presence string   `json:"presence"`
	Source   string   `json:"source"`
	Values   []string `json:"values"`
}

type srsRecipient struct {
	Notify srsNotify    `json:"notify"`
	ORCPT  srsParameter `json:"orcpt"`
}

type srsAttributes struct {
	Profile  string       `json:"profile"`
	Body     string       `json:"body"`
	SMTPUTF8 bool         `json:"smtp_utf8"`
	EnvID    srsParameter `json:"envid"`
	Ret      srsParameter `json:"ret"`
}

// observed is a DSN parameter this MTA received from its client, or
// its absence.
func observed(v string) srsParameter {
	if v == "" {
		return srsParameter{Presence: "absent", Source: "smtp_client"}
	}

	return srsParameter{Presence: "present", Source: "smtp_client", Value: v}
}

func (a *run) srsContext(s *SRSMail, plan srsPlan, k int) srsContext {
	r := a.l.Recipients[k]
	unknown := srsRecipient{Notify: srsNotify{Presence: "absent", Source: "unknown", Values: []string{}}, ORCPT: srsParameter{Presence: "absent", Source: "unknown"}}

	return srsContext{
		Version: 3, ID: "sp-" + a.srsDerive("switchpost-srsmail-context", k)[:40], Generation: "sp-" + a.srsDerive("switchpost-srsmail-generation", k),
		Instance: s.Instance, Operation: plan.operation, Complete: true, Message: plan.message, MessageSHA256: plan.digest, ReceivedDKIM2: plan.received,
		Incoming: srsEnvelope{Attributes: plan.attrs, MailFrom: a.receivedFrom(), Recipients: []srsInputs{{ID: srsInput, Address: plan.from, DSN: unknown}}},
		Branches: []srsBranchSpec{{
			ID: srsBranch, Kind: "external", MailFrom: a.l.From, Recipient: r.Address, NativeOriginalAddress: plan.from,
			Message: plan.message, MessageSHA256: plan.digest, Attributes: plan.attrs, DSN: srsRecipientDSN(r),
			Policy: srsPolicy{Route: s.Route, SigningDomain: s.SigningDomain, RequireTLS: s.RequireTLS || a.l.RequireTLS, Archive: "none"},
		}},
	}
}

// receivedFrom is the reverse-path as received: srsmail checks the
// incoming envelope against it, while the branch leaves with From.
func (a *run) receivedFrom() string {
	if a.l.ReceivedFrom != "" {
		return a.l.ReceivedFrom
	}

	return a.l.From
}

// srsRecipientDSN passes the recipient's NOTIFY and ORCPT as received.
func srsRecipientDSN(r queuewire.LeaseRecipient) srsRecipient {
	d := srsRecipient{Notify: srsNotify{Presence: "absent", Source: "smtp_client", Values: []string{}}}
	d.ORCPT, _ = srsORCPT(r.ORCPT)

	if r.Notify != "" {
		d.Notify = srsNotify{Presence: "present", Source: "smtp_client", Values: strings.Split(strings.ToUpper(r.Notify), ",")}
	}

	return d
}

// srsORCPT is the decoded ORCPT parameter; false for one srsmail cannot
// carry, a type other than rfc822 and utf-8.
func srsORCPT(v string) (srsParameter, bool) {
	if v == "" {
		return observed(""), true
	}

	typ, addr, ok := smtp.DecodeORCPT(v)
	if !ok || (typ != "rfc822" && typ != "utf-8") {
		return observed(""), false
	}

	return observed(typ + ";" + addr), true
}

// srsAttributes are the SMTP facts of the transaction: the narrowest
// DSN profile the message fits, and RET and ENVID as received.
func (a *run) srsAttributes() srsAttributes {
	at := srsAttributes{Profile: "smtp_dsn_7bit_v1", Body: "7BIT", Ret: observed(a.l.Ret), EnvID: observed("")}

	if a.l.EightBit {
		at.Profile, at.Body = "smtp_dsn_8bitmime_v1", "8BITMIME"
	}

	if a.l.SMTPUTF8 || a.l.UTF8Header {
		at.Profile, at.SMTPUTF8 = "smtp_dsn_utf8_v1", a.l.SMTPUTF8
	}

	if a.l.EnvID != "" {
		if v, ok := smtp.DecodeXtext(a.l.EnvID); ok {
			at.EnvID = observed(v)
		}
	}

	return at
}

// srsNotSent reports a call that failed before the request reached
// srsmail: the socket refused or missed the connection.
func srsNotSent(err error) bool {
	var op *net.OpError

	return errors.Is(err, errSRSNotSent) || (errors.As(err, &op) && op.Op == "dial")
}

// errSRSNotSent marks a call that never reached a connection to srsmail.
var errSRSNotSent = errors.New("deliver: srsmail request not sent")

// srsKnownCodes are the refusal codes of srsmail's API that a log may
// name; any other value, which the provider wrote, is logged as other.
var srsKnownCodes = map[string]bool{
	"context_completed": true, "context_retired": true, "context_reuse_conflict": true, "context_mutation": true,
	"context_not_authorized": true, "commit_not_authorized": true, "commit_binding_mismatch": true, "commit_mutation": true,
	"delivery_not_authorized": true, "native_commit_conflict": true, "generation_replay": true, "forwarding_disabled": true,
	"authentication_required": true, "invalid_request": true, "request_schema_invalid": true, "request_body_limit": true,
	"invalid_context_reference": true, "unknown_operation": true, "unknown_principal_route": true, "unsupported_smtp_profile": true,
	"smtp_profile_not_enabled": true, "relayed_redirect_unaccepted": true, "external_forwarding_branch_required": true,
	"native_egress_address": true, "native_egress_envid": true, "native_egress_message": true, "native_egress_notify": true,
	"native_egress_orcpt": true, "native_egress_profile": true, "native_egress_ret": true, "native_egress_route": true,
	"store_capacity_exceeded": true, "egress_rejected": true,
}

// srsLogCode is a fixed diagnostic key for srsmail's refusal code.
func srsLogCode(code string) string {
	if srsKnownCodes[code] {
		return code
	}

	return "other"
}

// srsHandoff records the handoff risk of recipient k before the call
// that may hand it over: a hold set since the lease stops it here, and
// a crash after it leaves the recipient uncertain, never resent blindly
// (ARCHITECTURE "Handoff risk"). False means res holds the deferral.
func (a *run) srsHandoff(ctx context.Context, k int, res *queuewire.Result) bool {
	if err := a.risk([]int{k}, []int{0}); err != nil {
		a.mu.Lock()
		held := a.held
		a.mu.Unlock()

		// Too little lease left for this recipient is no attempt: srsmail
		// was never called for it.
		res.Outcome, res.Reason = queuewire.OutcomeDeferred, reasonSRSUnavailable
		if errors.Is(err, errLeaseShort) {
			res.Reason = reasonSRSSkipped
		}

		stopReason(ctx, held, res)

		return false
	}

	return true
}

// srsLost reports a handing-over call whose answer was lost after the
// request reached srsmail: srsmail may have accepted the copy, so the
// recipient stays uncertain and a retry finds the same context or
// return (POLICY "Preserve uncertainty").
func srsLost(err error, res *queuewire.Result) bool {
	if err == nil || srsNotSent(err) {
		return false
	}

	res.Outcome, res.Reason = queuewire.OutcomeUncertain, reasonSRSUnconfirmed

	return true
}
