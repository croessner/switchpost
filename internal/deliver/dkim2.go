package deliver

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"mime"
	"net/mail"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/smtp"
)

// Signer signs an outgoing copy: the DKIM2 daemon's sign route for
// submitted mail and its revise route for forwarded copies
// (*dkim2.Client).
type Signer interface {
	Sign(ctx context.Context, msg []byte, out dkim2.Envelope, tenant, domain string) (dkim2.Result, error)
	Revise(ctx context.Context, msg []byte, in, out dkim2.Envelope, tenant, domain string) (dkim2.Result, error)
	BatchCapabilities(ctx context.Context) (dkim2.BatchLimits, error)
	ReviseBatch(ctx context.Context, original []byte, in dkim2.Envelope, copies []dkim2.Copy, limits dkim2.BatchLimits) (dkim2.BatchResult, error)
}

// DKIM2 is the daemon deliver signs submitted mail (dkim2.sign, M3.5
// WP-7c2) and revises forwarded copies (dkim2.forward, WP-7c4b) with.
type DKIM2 struct {
	Signer Signer
	// Submitted, Forwarded and Batch name the routes deliver holds a
	// capability for; a lease marked for another defers.
	Submitted, Forwarded, Batch bool
	// NullSender signs a marked copy with the null reverse-path for the
	// domain of its From field (M12.5); the queue marks only those of
	// trusted accounts.
	NullSender bool
	Tenant     string
	// MessageBytes is the largest copy signed; 0 means 32 MiB. Budget
	// bounds what all attempts hold for signing; nil is unbounded
	// (tests).
	MessageBytes int64
	Budget       *dkim2.Budget
}

// signCharge is what an attempt holds per signed octet while the daemon
// works: the copy, its base64 JSON request and the answer. After the answer the attempt keeps the copy and its fields.
const signCharge = 4

// signWait bounds the wait for room in the working set: a longer wait
// defers and frees the worker.
var signWait = 30 * time.Second

// Reason keys of originator signing (docs/status.md).
const (
	reasonDKIM2Unavailable = "dkim2.unavailable"
	reasonDKIM2Refused     = "dkim2.refused"
	reasonDKIM2Rejected    = "dkim2.rejected"
	reasonDKIM2Busy        = "dkim2.busy"
	reasonDKIM2TooLarge    = "dkim2.too_large"
	reasonDKIM2Recipients  = "dkim2.one_recipient"
	reasonDKIM2Revise      = "dkim2.revise_refused"
)

// defaultSignBytes is the daemon's default server.message_bytes.
const defaultSignBytes = 32 << 20

// reserveSign prepares a lease the queue marked for signing, before the
// content is fetched: it checks the daemon, the recipient count, the
// signing domain and the size, and waits for room in the working set,
// so a waiting attempt holds no queue stream. It
// returns the recipients still to send (none means every result is set)
// and the signing domain, empty for an unsigned copy.
//
//   - A null reverse-path, an address literal or an internationalized
//     address leaves unsigned: there is no DKIM2 signing domain, as
//     with the daemon's 204.
//   - A copy over dkim2.message_bytes fails without being read.
func (a *run) reserveSign(ctx context.Context, env *smtp.Envelope, sendIdx []int, results []queuewire.Result) ([]int, string) {
	if !a.l.Sign && a.l.Revise == nil {
		return sendIdx, ""
	}

	d := a.s.cfg.DKIM2
	if !a.holdsRoute(d) {
		a.fill(results, sendIdx, queuewire.OutcomeDeferred, reasonDKIM2Unavailable)

		return nil, ""
	}

	// The queue leases one recipient per signed copy; a second one is
	// never named to the first (defence in depth across role versions).
	if len(sendIdx) > 1 {
		a.fill(results, sendIdx[1:], queuewire.OutcomeDeferred, reasonDKIM2Recipients)
		sendIdx, env.To = sendIdx[:1], env.To[:1]
	}

	domain, ok := a.leaseDomain(env)
	if !ok {
		return sendIdx, ""
	}

	// A copy over the daemon's limit is never read.
	if limit := cmp.Or(d.MessageBytes, defaultSignBytes); a.l.Length > limit {
		return a.tooLarge(results, sendIdx), ""
	}

	if d.Budget != nil {
		// A batch raises it once the copy shows DKIM2 evidence: an
		// unsigned fan-out needs no more than one copy's charge.
		charge := signCharge * a.l.Length
		if reason := acquireSign(ctx, d.Budget, charge); reason != "" {
			a.fill(results, sendIdx, queuewire.OutcomeDeferred, reason)

			return nil, ""
		}

		held := charge
		a.signHeld = func() { d.Budget.Release(held) }
		a.signGrow = func(ctx context.Context, total int64) string {
			if total <= held {
				return ""
			}

			// A charge over the whole working set would never be granted.
			if total > d.Budget.Size() {
				return reasonDKIM2TooLarge
			}

			if reason := acquireSign(ctx, d.Budget, total-held); reason != "" {
				return reason
			}

			held = total

			return ""
		}
		// keep is what stays reachable: the copy and its fields. A plan larger than the reservation keeps it all.
		a.signShrink = func(keep int64) {
			if keep < held {
				d.Budget.Release(held - keep)
				held = keep
			}
		}
	}

	return sendIdx, domain
}

// holdsRoute reports whether deliver holds the capability of the route
// the lease is marked for.
func (a *run) holdsRoute(d *DKIM2) bool {
	return d != nil && d.Signer != nil && (!a.l.Sign || d.Submitted) && (a.l.Revise == nil || d.Forwarded) &&
		(a.l.Revise == nil || a.l.Revise.Plan == nil || d.Batch)
}

// acquireSign waits up to signWait for n bytes of the working set and
// returns the reason when it gets none.
func acquireSign(ctx context.Context, b *dkim2.Budget, n int64) string {
	wctx, cancel := context.WithTimeout(ctx, signWait)
	defer cancel()

	if b.Acquire(wctx, n) == nil {
		return ""
	}

	if ctx.Err() != nil {
		return queuewire.ReasonCancelled
	}

	return reasonDKIM2Busy
}

// batchCharge is what a batch holds while the daemon works: the copy,
// the request with the copy once per actual copy and once as the
// original, each as base64 (4/3) in one buffer, and the answer (M3.5 WP-7c4c).
func (a *run) batchCharge() int64 {
	return (signCharge + 2*int64(len(a.l.Revise.Plan)+1)) * a.l.Length
}

// leaseDomain is the signing domain of a marked lease: the received
// recipient's domain for a forwarded copy, else the reverse-path's;
// false leaves the copy unsigned.
func (a *run) leaseDomain(env *smtp.Envelope) (string, bool) {
	if a.l.Revise == nil && !env.From.Null {
		return signingDomain(env)
	}

	for _, p := range env.To {
		if p.NonASCII() {
			return "", false
		}
	}

	if a.l.Revise == nil {
		// Known once the copy has been read.
		return fromAuthor, a.s.cfg.DKIM2.NullSender
	}

	return a.l.Revise.Domain, a.l.Revise.Domain != ""
}

// signCopy signs the copy reserveSign prepared, once per attempt, over
// the exact stored bytes and before any connection. A daemon error, a
// reject or a tempfail defers; a message over the daemon's limit fails
// permanently. The signed fields go above the topmost field; SIZE grows
// with them.
func (a *run) signCopy(ctx context.Context, data *queueConn, env *smtp.Envelope, sendIdx []int, results []queuewire.Result, domain string) []int {
	if domain == "" {
		return sendIdx
	}

	body, err := a.readCopy(ctx, data)
	if err != nil {
		a.fill(results, sendIdx, queuewire.OutcomeDeferred, "queue.unavailable")

		return nil
	}

	// The paths as MAIL and RCPT send them.
	out := dkim2.Envelope{MailFrom: bare(env.From), RcptTo: make([]string, len(env.To))}
	for i, p := range env.To {
		out.RcptTo[i] = bare(p)
	}

	// A forwarded copy without DKIM2 evidence leaves as classic mail:
	// the daemon revises only what it can verify. An automatic message
	// whose author gives no signing domain leaves unsigned.
	domain, plain := a.unsigned(body, domain)
	if plain {
		if a.signShrink != nil {
			a.signShrink(a.l.Length)
			a.signShrink = nil
		}

		a.content = body

		return sendIdx
	}

	fields, res, fail := a.daemonFields(ctx, body, out, domain)

	// The request and the answer are gone: keep only the copy's share.
	if a.signShrink != nil {
		a.signShrink(a.l.Length + int64(len(fields)))
		a.signShrink = nil
	}

	if fail != "" {
		return a.signFailed(results, sendIdx, fail, res.Disposition)
	}

	a.fields, a.content = fields, body
	env.Size = int64(len(fields) + len(body))

	// The revised copy leaves with the forwarder-owned reverse-path its
	// signature names (mf=); the queue built it as local@domain. Under a
	// new reverse-path the originator's DSN parameters are not passed on
	// (RFC 3461 §5.2.7.4, §5.2.7.1): a requested success report comes
	// from SwitchPost to the originator.
	if a.l.Revise != nil && fields != nil {
		forward, ok := path(a.l.Revise.MailFrom, false)
		if !ok {
			a.fill(results, sendIdx, queuewire.OutcomeDeferred, reasonDKIM2Unavailable)

			return nil
		}

		env.From, env.Ret, env.EnvID, a.revised = forward, "", "", true
	}

	return sendIdx
}

// daemonFields asks the daemon for the copy's fields: the sign route
// for submitted mail, the revise route for a one-to-one forward, the
// batch route for a fan-out's copy.
func (a *run) daemonFields(ctx context.Context, body []byte, out dkim2.Envelope, domain string) ([]byte, dkim2.Result, string) {
	d := a.s.cfg.DKIM2
	rev := a.l.Revise

	switch {
	case rev == nil:
		res, err := d.Signer.Sign(ctx, body, out, d.Tenant, domain)
		if declined(out, res, err) {
			a.s.cfg.Log.Warn("dkim2 daemon signs no null sender for this message", "queue_id", a.l.QueueID, "domain", domain)

			return nil, res, ""
		}

		fields, fail := a.plan(res, err)

		return fields, res, fail
	case rev.Plan == nil:
		out.MailFrom = rev.MailFrom
		res, err := d.Signer.Revise(ctx, body, dkim2.Envelope{MailFrom: rev.InFrom, RcptTo: rev.InRcpts}, out, d.Tenant, domain)
		fields, fail := a.plan(res, err)

		return fields, res, fail
	}

	return a.reviseBatch(ctx, body)
}

// reviseBatch revises a fan-out's copy through the batch route: the
// stored copy stands for the original and every copy, local ones
// included, each with its planned envelope; this copy's fields are
// kept. Every attempt of every copy asks again: the daemon signs the
// whole set each time, marked as exploded (dkim2d "Client workflow"
// step 5 leaves persistence to the delivery owner).
func (a *run) reviseBatch(ctx context.Context, body []byte) ([]byte, dkim2.Result, string) {
	d := a.s.cfg.DKIM2
	rev := a.l.Revise

	// A set over the working set or the daemon's bounds leaves unrevised,
	// as it would without the batch route: the limit is SwitchPost's,
	// not a failed verification.
	if a.signGrow != nil {
		if reason := a.signGrow(ctx, a.batchCharge()); reason == reasonDKIM2TooLarge {
			return a.unrevised()
		} else if reason != "" {
			return nil, dkim2.Result{}, reason
		}
	}

	limits, err := d.Signer.BatchCapabilities(ctx)
	if err != nil {
		fields, fail := a.plan(dkim2.Result{}, err)

		return fields, dkim2.Result{}, fail
	}

	copies := make([]dkim2.Copy, len(rev.Plan))
	for i, p := range rev.Plan {
		// A local copy leaves with the received reverse-path; its context
		// is never sent.
		from := p.MailFrom
		if p.Local {
			from = rev.InFrom
		}

		copies[i] = dkim2.Copy{ID: p.ID, Local: p.Local, Message: body, Out: dkim2.Envelope{MailFrom: from, RcptTo: []string{p.Rcpt}}, Tenant: d.Tenant, Domain: p.Domain}
	}

	br, err := d.Signer.ReviseBatch(ctx, body, dkim2.Envelope{MailFrom: rev.InFrom, RcptTo: rev.InRcpts}, copies, limits)
	if errors.Is(err, dkim2.ErrTooLarge) {
		return a.unrevised()
	}

	res := dkim2.Result{Signed: err == nil, Result: br.Result, Disposition: br.Disposition}

	if err != nil || !br.Accepted() {
		fields, fail := a.plan(res, err)

		return fields, res, fail
	}

	fields, ok := br.Fields[rev.Self]
	if !ok {
		a.s.cfg.Log.Warn("dkim2 batch revision named no fields for the copy", "queue_id", a.l.QueueID)

		return nil, res, reasonDKIM2Unavailable
	}

	return fields, res, ""
}

// unrevised sends a fan-out's copy as classic forwarding: no fields,
// the received reverse-path.
func (a *run) unrevised() ([]byte, dkim2.Result, string) {
	a.s.cfg.Log.Warn("dkim2 fan-out over the batch limits, forwarded unrevised", "queue_id", a.l.QueueID, "copies", len(a.l.Revise.Plan))

	return nil, dkim2.Result{}, ""
}

// signFailed sets the results of a copy the daemon did not sign: too
// large fails; a refused revision fails with 5.7.1, because forwarding a
// signed message the daemon refused to vouch for would pass a failed
// verification on (ARCHITECTURE "DKIM2 and the DSN return path", rule
// 3); every other reason, a tempfail included, defers.
func (a *run) signFailed(results []queuewire.Result, sendIdx []int, fail, disposition string) []int {
	switch {
	case fail == reasonDKIM2TooLarge:
		return a.tooLarge(results, sendIdx)
	case fail == reasonDKIM2Refused && a.l.Revise != nil && disposition != "tempfail":
		for _, k := range sendIdx {
			results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 550, "5.7.1", reasonDKIM2Revise
		}

		return nil
	default:
		a.fill(results, sendIdx, queuewire.OutcomeDeferred, fail)

		return nil
	}
}

// plan turns the daemon's answer into the fields to prepend, nil for
// an unsigned copy, or the reason the copy is not sent: too large
// fails, every other reason defers.
func (a *run) plan(res dkim2.Result, err error) ([]byte, string) {
	switch {
	case errors.Is(err, dkim2.ErrTooLarge):
		return nil, reasonDKIM2TooLarge
	case errors.Is(err, dkim2.ErrRefused):
		// A wrong capability or a request the daemon refuses: a
		// configuration fault, told apart from an outage.
		a.s.cfg.Log.Error("dkim2 daemon refused the request", "queue_id", a.l.QueueID, "error", err)

		return nil, reasonDKIM2Rejected
	case err != nil:
		a.s.cfg.Log.Warn("dkim2 signing failed", "queue_id", a.l.QueueID, "error", err)

		return nil, reasonDKIM2Unavailable
	case res.Unsigned != "":
		a.s.cfg.Log.Debug("dkim2 copy sent unsigned", "queue_id", a.l.QueueID, "reason", res.Unsigned)

		return nil, ""
	case !res.Accepted():
		a.s.cfg.Log.Warn("dkim2 signing refused", "queue_id", a.l.QueueID, "result", res.Result, "disposition", res.Disposition)

		return nil, reasonDKIM2Refused
	}

	fields, err := dkim2.Fields(res.Actions)
	if err != nil {
		a.s.cfg.Log.Warn("dkim2 signing failed", "queue_id", a.l.QueueID, "error", err)

		return nil, reasonDKIM2Unavailable
	}

	return fields, ""
}

// tooLarge fails the recipients: the copy exceeds the signing limit.
func (a *run) tooLarge(results []queuewire.Result, sendIdx []int) []int {
	for _, k := range sendIdx {
		results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 554, "5.3.4", reasonDKIM2TooLarge
	}

	return nil
}

// readCopy reads the leased message whole. The end of the attempt, a
// lost lease or shutdown interrupts a stalled queue.
func (a *run) readCopy(ctx context.Context, data *queueConn) ([]byte, error) {
	stop := context.AfterFunc(ctx, func() { _ = data.c.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	src := io.Reader(&contentReader{cr: data.c.Content(queuewire.OpEnd), length: a.l.Length, sum: a.l.SHA256})
	if a.stream != nil {
		// The copy outbound.transmit changed; the stream checks the
		// stored bytes under it.
		src, a.stream = a.stream, nil
	}

	body, err := io.ReadAll(io.LimitReader(src, a.l.Length+a.edited+1))
	if err == nil && int64(len(body)) != a.l.Length+a.edited {
		err = errors.New("deliver: content does not match the lease")
	}

	return body, err
}

// releaseSign returns the signing budget the attempt held.
func (a *run) releaseSign() {
	// The buffers go first: the run stays reachable through the delivery
	// hooks and the report.
	a.fields, a.content, a.stream = nil, nil, nil

	if a.signHeld != nil {
		a.signHeld()
		a.signHeld = nil
	}
}

// hasDKIM2 reports a DKIM2-Signature field in the message's header
// section.
func hasDKIM2(msg []byte) bool {
	for line := range bytes.SplitSeq(msg, []byte("\n")) {
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			return false
		}

		// WSP before the colon is obsolete syntax a parser may accept
		// (RFC 5322 §4.5); a continuation line starts
		// with WSP and never matches.
		if name, _, ok := bytes.Cut(line, []byte(":")); ok && strings.EqualFold(string(bytes.TrimRight(name, " \t")), "dkim2-signature") {
			return true
		}
	}

	return false
}

// unsigned reports a copy that leaves without asking the daemon, and
// otherwise its signing domain.
func (a *run) unsigned(body []byte, domain string) (string, bool) {
	if domain == fromAuthor {
		return authorDomain(body)
	}

	return domain, a.l.Revise != nil && !hasDKIM2(body)
}

// declined reports a null sender the daemon does not sign for: its policy
// takes none, or not this one. The message then leaves unsigned, as without
// dkim2.null_sender_accounts. A wrong capability, a temporary failure and an
// outage are none of that and defer.
func declined(out dkim2.Envelope, res dkim2.Result, err error) bool {
	return out.MailFrom == "" && (errors.Is(err, dkim2.ErrNotAdmitted) || err == nil && res.Disposition == "reject")
}

// fromAuthor stands for the signing domain of a copy with the null
// reverse-path until its From field has been read.
const fromAuthor = "<author>"

// authorDomain is the domain of the one ASCII mailbox in a message's From
// field, the signing domain of automatic mail with the null reverse-path
// (draft -11 §10.8). plain reports a message without one, one already signed
// with DKIM2 and a delivery status report, which the daemon signs on routes
// of their own only.
func authorDomain(msg []byte) (domain string, plain bool) {
	m, err := mail.ReadMessage(bytes.NewReader(msg))
	if err != nil || len(m.Header["From"]) != 1 || len(m.Header["Content-Type"]) > 1 || len(m.Header["Dkim2-Signature"]) > 0 || len(m.Header["Message-Instance"]) > 0 ||
		maybeDSN(m.Header.Get("Content-Type")) {
		return "", true
	}

	// ParseAddress takes a group of one, which the daemon refuses; only a
	// group has a semicolon outside quotes.
	from := m.Header.Get("From")

	a, err := mail.ParseAddress(from)
	if err != nil || strings.Contains(from, ";") {
		return "", true
	}

	p, err := smtp.ParseMailbox(a.Address)
	if err != nil || p.NonASCII() || p.Domain == "" || strings.HasPrefix(p.Domain, "[") {
		return "", true
	}

	return strings.ToLower(p.Domain), false
}

// maybeDSN reports a delivery status report's type, or one that cannot be
// read.
func maybeDSN(contentType string) bool {
	if contentType == "" {
		return false
	}

	typ, params, err := mime.ParseMediaType(contentType)

	return err != nil || typ == "multipart/report" && strings.EqualFold(params["report-type"], "delivery-status")
}

// bare is a path as dkim2.Envelope takes it: the RFC 5321 path without
// its angle brackets.
func bare(p smtp.Path) string {
	return strings.TrimSuffix(strings.TrimPrefix(p.String(), "<"), ">")
}

// signingDomain is the reverse-path's domain in lower case, the
// originator signing domain (dkim2 milter-adapter: "An originator route
// may select its signing domain from the strictly validated ASCII SMTP
// reverse-path").
func signingDomain(env *smtp.Envelope) (string, bool) {
	if env.From.Null || env.From.NonASCII() || strings.HasPrefix(env.From.Domain, "[") {
		return "", false
	}

	for _, p := range env.To {
		if p.NonASCII() {
			return "", false
		}
	}

	return strings.ToLower(env.From.Domain), true
}

// copyContent is the transaction's content: the signed copy when
// signCopy read it, else the queue's stream.
func (a *run) copyContent(data *queueConn) io.Reader {
	if a.stream != nil {
		// The copy with its delivery header fields (M4.1 WP-1).
		return a.stream
	}

	if a.content != nil {
		// No second copy of the message.
		return io.MultiReader(bytes.NewReader(a.fields), bytes.NewReader(a.content))
	}

	return &contentReader{cr: data.c.Content(queuewire.OpEnd), length: a.l.Length, sum: a.l.SHA256}
}
