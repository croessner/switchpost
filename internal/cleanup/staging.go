package cleanup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/luahost"
)

// Staging results beyond the direct stream's.
const (
	streamStagingFull streamResult = iota + 100
	streamStagingFailed
)

// staged is a message held in the staging directory for the before_queue
// stage. It is never a queue: nothing derives a job from it, and it is
// removed when the message ends either way (ARCHITECTURE "Pre-queue
// cleanup").
type staged struct {
	// frame is receive's end frame.
	frame     cleanupwire.End
	s         *Service
	max       int64 // the message's generation's staging limit
	f         *os.File
	n         int64
	reserved  int64
	fields    []luahost.Field
	end       int64 // offset of the empty line ending the header section
	sectionOK bool
	eight     bool // a non-ASCII octet in the received header section
	// content is the content rules' result per rule, filled while the
	// content is staged (Policy.contentChecker).
	content *contentFindings
}

func (st *staged) close() {
	if st == nil || st.f == nil {
		return
	}

	name := st.f.Name()
	_ = st.f.Close()
	_ = os.Remove(name)

	st.s.staged.Add(-st.reserved)
}

// runStaged stages the content, runs the before_queue list and seals the
// result to the queue. Every refusal comes after a durable abort.
// facts are the before_queue facts of a staged message.
func (m *msg) facts(st *staged) facts {
	f := facts{
		sender: m.b.From, headers: st.fields, sectionOK: st.sectionOK, size: st.n,
		ingress: m.b.Ingress, messageKind: messageKind(st.fields), origin: "external", content: st.content,
		redirect: m.b.RedirectInput, findings: m.b.Findings, ids: luahost.IDs{Session: m.session(), Queue: m.qid},
	}

	if !m.system {
		f.limits = m.parse().Named()
		f.limits["max_received_headers"] = m.maxReceived()
	}

	if m.system {
		f.origin = "system"
	}

	if m.b.Sender != "" {
		f.sender = m.b.Sender
	}

	for i, r := range m.b.Recipients {
		if r.Removed == nil && !hidden(r) {
			f.recipients, f.at = append(f.recipients, r.Effective), append(f.at, i)
		}
	}

	return f
}

func (m *msg) runStaged(ctx context.Context) error {
	st, result := m.stage()
	defer st.close()

	switch result {
	case streamOK:
	case streamConnLost:
		return m.abandon(ctx, errors.New("receive connection lost during content"))
	case streamCancelled, streamMismatch:
		return m.finishAbort(ctx)
	case streamHeader:
		return m.refuseAfterAbort(ctx, "cleanup.header_too_large")
	case streamHops, streamShape:
		return m.refuseAfterAbort(ctx, contentReason[result])
	case streamStagingFull:
		return m.refuseAfterAbort(ctx, "cleanup.staging_full")
	default:
		return m.refuseAfterAbort(ctx, "cleanup.staging_failed")
	}

	f := m.facts(st)
	m.kind = f.messageKind
	// Taken before the before_queue rules, which may remove the fields.
	m.dkim2, m.received, m.hold = st.frame.DKIM2 || dkim2In(f.headers), st.frame.Received, st.frame.Hold

	// Receive waits queue.handoff_timeout plus the clarify window after
	// its end frame. The list gets half the handoff timeout, the seal and
	// publication the rest, so receive learns the outcome in time and
	// never gives up on a message that is published later.
	m.handoff = m.s.cfg.Clock.Now()

	header := st.fields
	st.fields = nil

	if m.g.policy.stages() {
		reason, fields := m.beforeQueue(ctx, f)
		if reason != "" {
			return m.refuseAfterAbort(ctx, reason)
		}

		if st.fields = fields; fields != nil {
			header = fields

			if result := m.fits(fields); result != streamOK {
				return m.refuseAfterAbort(ctx, contentReason[result])
			}
		}
	}

	signatures, err := m.signatures(st, header)
	if err != nil {
		m.s.cfg.OnError("signing", err)

		return m.refuseAfterAbort(ctx, "cleanup.staging_failed")
	}

	_ = m.q.SetDeadline(m.handoffLimit())

	length, sum, result := m.seal(st, signatures)
	if result != streamOK {
		return m.finishAbort(ctx)
	}

	return m.publish(ctx, length, sum)
}

// fits holds a changed header section to the bounds a received one has.
func (m *msg) fits(fields []luahost.Field) streamResult {
	limits, n := m.parse(), 0
	for _, f := range fields {
		n += len(f.Raw)
	}

	if n > limits.HeaderBytes || len(fields) > limits.HeaderFields {
		return streamHeader
	}

	return streamOK
}

// beforeQueue runs the before_queue list within smtpd.before_queue and half
// the handoff timeout. It returns a refusal's catalog key, or the changed header
// fields (nil when unchanged).
func (m *msg) beforeQueue(ctx context.Context, f facts) (string, []luahost.Field) {
	hctx, cancel := context.WithTimeout(ctx, m.g.handoff/2)
	defer cancel()

	dctx := hctx

	if f.ownLimit = m.g.beforeQueue > 0 && m.g.beforeQueue < m.g.handoff/2; f.ownLimit {
		var end context.CancelFunc

		dctx, end = context.WithTimeout(hctx, m.g.beforeQueue)
		defer end()
	}

	o := m.g.policy.decide(dctx, f)
	late := o.late || hctx.Err() != nil

	defer func() { m.b.Recipients = removeRecipients(m.b.Recipients, o.removed, m.b.From, m.b.Sender) }()

	switch {
	case late || o.action == "defer":
		return "cleanup.policy_deferred", nil
	case o.action == "reject":
		return "cleanup.policy_denied", nil
	case !o.edited:
		return "", nil
	case m.b.NoBcc && addsBcc(o.headers):
		// The copy left receive without Bcc fields; a binding must not
		// put one back (RFC 8621 §7.5).
		m.g.policy.log.Warn("before_queue change refused: it adds a Bcc field to a copy without Bcc")

		return "cleanup.policy_deferred", nil
	}

	return "", o.headers
}

// removeRecipients gives each removed recipient its recorded end, with the
// failure report NOTIFY asks for, and drops the automatic copies only its
// RCPTs caused (ARCHITECTURE "Return types", M13.2).
func removeRecipients(rs []cleanupwire.Recipient, removed map[int]string, senders ...string) []cleanupwire.Recipient {
	if len(removed) == 0 {
		return rs
	}

	out, alive, edits := slices.Clone(rs), map[int]bool{}, map[string]bool{}

	for i := range out {
		by, gone := removed[i]
		if gone {
			out[i].Removed = &queuewire.Removal{Source: queuewire.HoldText(by), Report: true}
		}

		for _, v := range out[i].Via {
			switch {
			case v.Hidden:
			case out[i].Removed == nil:
				alive[v.Origin] = true
				edits[v.Address] = true
			case v.Origin == queuewire.NoOrigin && !edits[v.Address]:
				edits[v.Address] = false
			}
		}
	}

	// A copy for an added recipient names its address only; the sender's own
	// address stands for a sender rule.
	caused := func(v queuewire.Via) bool {
		if v.Origin != queuewire.NoOrigin {
			return alive[v.Origin]
		}

		stays, edited := edits[v.Address]

		return !edited || stays || slices.Contains(senders, v.Address)
	}

	return slices.DeleteFunc(out, func(r cleanupwire.Recipient) bool { return hidden(r) && !slices.ContainsFunc(r.Via, caused) })
}

// addsBcc reports a Bcc field among the changed header fields.
func addsBcc(fields []luahost.Field) bool {
	for _, f := range fields {
		if strings.EqualFold(f.Name, "Bcc") {
			return true
		}
	}

	return false
}

// refuseAfterAbort aborts the publication durably, then refuses the
// content with a catalog key.
func (m *msg) refuseAfterAbort(ctx context.Context, reason string) error {
	if err := m.abortDurably(ctx); err != nil {
		return err
	}

	return reply(m.c, cleanupwire.OpError, cleanupwire.Error{Code: cleanupwire.CodeContent, Reason: reason, QueueID: m.qid})
}

// stage reads receive's content into a staging file within
// cleanup.staging.max_bytes, checks the end frame and splits the header
// section.
func (m *msg) stage() (*staged, streamResult) {
	f, err := os.CreateTemp(m.s.cfg.StagingDir, "msg-*")
	if err != nil {
		m.s.cfg.OnError("staging", err)

		return nil, drain(m.c.Content(cleanupwire.OpEnd))
	}

	st := &staged{s: m.s, max: m.g.stagingMax, f: f}

	mime := newMIMEScanner(m.parse())

	if onField, found := m.g.policy.contentChecker(); onField != nil {
		mime, st.content = newMIMEFieldScanner(m.parse(), onField), found
	}

	if r := st.read(m.c.Content(cleanupwire.OpEnd), mime, newHeaderScanner(m.maxReceived(), m.parse())); r != streamOK {
		return st, r
	}

	if st.content != nil {
		st.content.incomplete = mime.incomplete
	}

	head := make([]byte, min(st.n, maxHeaderSection+2))
	if _, err := f.ReadAt(head, 0); err != nil && !errors.Is(err, io.EOF) {
		return st, streamStagingFailed
	}

	fields, endAt, ok := splitHeader(head, st.n == int64(len(head)))
	st.fields, st.end, st.sectionOK = fields, int64(endAt), ok

	return st, streamOK
}

// read stages the content and checks the end frame; it reads to the end
// even after a write failure so the connection stays in step.
func (st *staged) read(cr *ipc.ContentReader, mime *mimeScanner, scan *headerScanner) streamResult {
	shape := mime // scanWhileStaged gives the scanner up after a failure
	raw := sha256.New()
	buf := make([]byte, ipc.MaxContent)
	headerOK, full, failed := true, false, false

	for {
		n, err := cr.Read(buf)
		if n > 0 {
			st.n += int64(n)
			_, _ = raw.Write(buf[:n])
			headerOK = headerOK && scan.scan(buf[:n])
			full = full || !st.reserve(int64(n))

			mime = scanWhileStaged(mime, full || failed, buf[:n])

			if headerOK && !full && !failed {
				_, werr := st.f.Write(buf[:n])
				failed = werr != nil
			}
		}

		if err != nil {
			if r := interrupted(cr, err); r != streamOK {
				return r
			}

			break
		}
	}

	st.eight = scan.eight

	mime.finish()

	if !endMatches(cr, st.n, raw, &st.frame) {
		return streamMismatch
	}

	return stagedResult(contentVerdict(scan.hops, headerOK, shape.beyond), full, failed)
}

// stagedResult classifies staged content whose end frame matched: what the
// content is refused for before the staging limits.
func stagedResult(verdict streamResult, full, failed bool) streamResult {
	switch {
	case verdict != streamOK:
		return verdict
	case full:
		return streamStagingFull
	case failed:
		return streamStagingFailed
	default:
		return streamOK
	}
}

// endMatches checks receive's end frame against the octets read and,
// with into, keeps it.
func endMatches(cr *ipc.ContentReader, n int64, raw hash.Hash, into *cleanupwire.End) bool {
	last, _ := cr.Last()

	var end cleanupwire.End

	if ipc.DecodeBody(last, &end) != nil || end.Length != n || end.SHA256 != hex.EncodeToString(raw.Sum(nil)) || !queuewire.ValidHold(end.Hold) {
		return false
	}

	if into != nil {
		*into = end
	}

	return true
}

// dkim2In reports a DKIM2-Signature or Message-Instance field (M6.1).
func dkim2In(fields []luahost.Field) bool {
	for _, f := range fields {
		if strings.EqualFold(f.Name, "DKIM2-Signature") || strings.EqualFold(f.Name, "Message-Instance") {
			return true
		}
	}

	return false
}

// interrupted maps a content read error: a cancel, a lost connection, or
// streamOK at the end frame.
func interrupted(cr *ipc.ContentReader, err error) streamResult {
	switch {
	case errors.Is(err, ipc.ErrInterrupted):
		if last, _ := cr.Last(); last.Op == cleanupwire.OpCancel {
			return streamCancelled
		}

		return streamConnLost
	case !errors.Is(err, io.EOF):
		return streamConnLost
	default:
		return streamOK
	}
}

// reserve claims n octets of the instance's staging space.
func (st *staged) reserve(n int64) bool {
	if st.s.staged.Add(n) > st.max {
		st.s.staged.Add(-n)

		return false
	}

	st.reserved += n

	return true
}

// copyFrom passes the staged octets from off on to write.
func (st *staged) copyFrom(off int64, write func([]byte) bool) bool {
	buf := make([]byte, ipc.MaxContent)

	for off < st.n {
		n, err := st.f.ReadAt(buf[:min(int64(len(buf)), st.n-off)], off)
		if n > 0 {
			if !write(buf[:n]) {
				return false
			}

			off += int64(n)
		}

		if err != nil && !errors.Is(err, io.EOF) {
			return false
		}
	}

	return true
}

// drain reads the content so the connection stays in step and reports
// how it ended: a cancel or a lost connection as such, a complete content
// as a staging failure.
func drain(cr *ipc.ContentReader) streamResult {
	raw := sha256.New()

	n, err := io.Copy(raw, cr)
	if err == nil {
		err = io.EOF
	}

	switch r := interrupted(cr, err); {
	case r != streamOK:
		return r
	case !endMatches(cr, n, raw, nil):
		return streamMismatch
	default:
		return streamStagingFailed
	}
}

// sealedUTF8 reports a non-ASCII octet in the sealed header section: the
// Received field, then the changed fields or the received section.
func sealedUTF8(hdr []byte, st *staged) bool {
	if !queuewire.ASCII(string(hdr)) || (st.fields == nil && st.eight) {
		return true
	}

	return slices.ContainsFunc(st.fields, func(h luahost.Field) bool { return !queuewire.ASCII(string(h.Raw)) })
}

// sealOut writes the sealed message to the queue. The MIME structure and
// the TLS-Required tag are read from what is sealed: a binding may change
// the Content-Type or the field. The Received and PREPEND fields go out
// before the first content and count like any other.
type sealOut struct {
	q      *ipc.Conn
	hdr    []byte
	wrote  bool
	length int64
	sealed hash.Hash
	mime   *mimeScanner
}

func (o *sealOut) write(p []byte) bool {
	o.mime.scan(p)
	o.length += int64(len(p))
	_, _ = o.sealed.Write(p)

	return o.q.WriteContent(p) == nil && o.q.Flush() == nil
}

// body writes content, the trace header first.
func (o *sealOut) body(p []byte) bool {
	if len(p) > 0 && !o.wrote {
		o.hdr, o.wrote = separated(o.hdr, p), true
		if !o.write(o.hdr) {
			return false
		}
	}

	return o.write(p)
}

// close writes the trace header of a message left without content.
func (o *sealOut) close() bool {
	if o.wrote {
		return true
	}

	o.wrote = true

	return o.write(o.hdr)
}

// seal streams the Received field, the signatures below it, the header section
// (changed when st.fields is set) and the rest of the staged message to the queue and
// checks what it stored.
func (m *msg) seal(st *staged, signatures []byte) (int64, string, streamResult) {
	out := &sealOut{q: m.q, hdr: m.traceHeader(m.trace(), signatures), sealed: sha256.New(), mime: newMIMEScanner(m.parse())}
	ok := m.q.WriteMessage(queuewire.OpContent, queuewire.Content{Acceptance: m.acc}) == nil

	from := int64(0)

	if st.fields != nil {
		for _, h := range st.fields {
			ok = ok && out.body(h.Raw)
		}

		from = st.end
	}

	if !ok || !st.copyFrom(from, out.body) || !out.close() {
		return 0, "", streamQueueLost
	}

	hdr, length, sealed, mime := out.hdr, out.length, out.sealed, out.mime
	mime.finish()

	// The header section as stored: the Received field, then the changed
	// fields or the received section, and the header fields of its body
	// parts (RFC 6532 §3.7; M3.6 WP-3b).
	m.utf8Header = sealedUTF8(hdr, st) || mime.eight
	m.tlsOptional = mime.tlsOptional()

	sum := hex.EncodeToString(sealed.Sum(nil))

	var stored queuewire.Stored

	op, _, err := call(m.q, queuewire.OpEnd, queuewire.End{Length: length, SHA256: sum}, &stored)
	if err != nil || op != queuewire.OpStored || stored.Length != length || stored.SHA256 != sum {
		return 0, "", streamQueueLost
	}

	return length, sum, streamOK
}

// scanWhileStaged passes content to the content rules' scanner until
// staging fails: the message is refused then, so no more lookups. It
// returns the scanner still in use.
func scanWhileStaged(mime *mimeScanner, failed bool, p []byte) *mimeScanner {
	if failed {
		return nil
	}

	mime.scan(p)

	return mime
}
