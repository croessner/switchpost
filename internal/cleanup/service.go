// Package cleanup is the cleanup role: it takes one message at a time from
// receive, prepends the Received trace field, streams the sealed content to
// the queue and publishes it. It answers Released only after the queue's
// durable release and Aborted only after a durable abort; when neither is
// known by receive's deadline it closes the connection without an answer.
//
// Without before_queue rules or committed notices content streams
// straight to the queue, which stores and hashes it. With them, cleanup
// stages each message in cleanup.staging.directory within
// cleanup.staging.max_bytes, runs the list and seals the result (M3.3
// WP-6c). cleanup.staging.max_concurrent_messages bounds the messages in
// flight either way.
package cleanup

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"math"

	"github.com/croessner/switchpost/internal/authres"
	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/failpoint"
	"github.com/croessner/switchpost/internal/generation"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/timing"
	"github.com/croessner/switchpost/internal/worker"
)

// Config configures the cleanup service.
type Config struct {
	Instance    string
	Generation  string
	Hostname    string
	QueueSocket string
	// QueueUID is the user that must serve QueueSocket.
	QueueUID uint32
	// QueueOnly refuses the receive role from QueueUID: the user is
	// admitted on the socket for its reports only.
	QueueOnly bool
	Clock     clock.Clock
	// Parallel, Waiting and Wait are cleanup.max_parallel,
	// cleanup.max_waiting and cleanup.wait_timeout.
	Parallel int
	Waiting  int
	Wait     time.Duration
	// MaxConcurrent is cleanup.staging.max_concurrent_messages.
	MaxConcurrent int
	// MaxRecipients is cleanup.max_final_recipients.
	MaxRecipients int
	// HandoffTimeout bounds Publish (queue.handoff_timeout).
	HandoffTimeout time.Duration
	// BeforeQueue bounds the before_queue list (smtpd.before_queue), at
	// most half of HandoffTimeout; 0 is that half.
	BeforeQueue time.Duration
	// DialTimeout bounds connecting to the queue; zero means 5s.
	DialTimeout time.Duration
	// RetryInterval spaces clarification attempts; zero means 1s.
	RetryInterval time.Duration
	// Metrics receives the cleanup families (M4.5 WP-4b); nil records
	// none.
	Metrics *metrics.Registry
	// OnError receives connection-level errors; never content.
	OnError func(component string, err error)
	// Policy is the before_queue stage and the committed notices, nil
	// without; StagingDir and StagingMax are cleanup.staging.directory
	// and cleanup.staging.max_bytes.
	Policy *Policy
	// Signing holds the keys of cleanup.signing, nil without; OnUnsealed hears of
	// a message whose ARC chain cannot go on.
	Signing    *signing
	OnUnsealed func(queueID string)
	StagingDir string
	StagingMax int64
	// StagingMinFree is cleanup.staging.min_free_bytes: a message starts
	// only while the staging file system has this much free space.
	// FreeBytes measures it; nil uses statfs.
	StagingMinFree int64
	FreeBytes      func(dir string) (int64, error)
}

// Service is the cleanup role.
type Service struct {
	tel  *Telemetry
	cfg  Config
	gens *generation.Set[gen]
	// closed is a test hook called when a generation closed.
	closed   func(id uint64)
	parallel *worker.Limiter
	inflight *worker.Limiter
	staged   atomic.Int64 // octets held in the staging directory
}

// New validates cfg and returns a service.
func New(cfg Config) (*Service, error) {
	if cfg.Clock == nil {
		cfg.Clock = clock.System{}
	}

	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 5 * time.Second
	}

	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = time.Second
	}

	if cfg.OnError == nil {
		cfg.OnError = func(string, error) {}
	}

	if cfg.OnUnsealed == nil {
		cfg.OnUnsealed = func(string) {}
	}

	par, err := worker.NewLimiter(worker.LimiterConfig{Name: "cleanup", Capacity: cfg.Parallel, MaxWaiting: cfg.Waiting, MaxWait: cfg.Wait, Clock: cfg.Clock})
	if err != nil {
		return nil, err
	}

	inf, err := worker.NewLimiter(worker.LimiterConfig{Name: "cleanup-staging", Capacity: cfg.MaxConcurrent, Clock: cfg.Clock})
	if err != nil {
		return nil, err
	}

	s := &Service{cfg: cfg, tel: newTelemetry(cfg.Metrics), parallel: par, inflight: inf}
	s.gens = generation.New(1, gen{policy: cfg.Policy, signing: cfg.Signing, maxRecipients: cfg.MaxRecipients, stagingMax: cfg.StagingMax, handoff: cfg.HandoffTimeout, beforeQueue: cfg.BeforeQueue}, func(id uint64, g gen) {
		g.policy.Close()

		if s.closed != nil {
			s.closed(id)
		}
	})

	return s, nil
}

// Update is a reload's part for the cleanup service: the new before_queue
// stage and transaction limits. Messages in flight keep their generation;
// the replaced policy closes after the last of them.
type Update struct {
	ID            uint64
	Policy        *Policy
	Signing       *signing
	MaxRecipients int
	StagingMax    int64
	Handoff       time.Duration
	BeforeQueue   time.Duration
}

// Activate makes u the generation of new messages.
func (s *Service) Activate(u Update) {
	s.gens.Swap(u.ID, gen{policy: u.Policy, signing: u.Signing, maxRecipients: u.MaxRecipients, stagingMax: u.StagingMax, handoff: u.Handoff, beforeQueue: u.BeforeQueue})
}

// Generation is the id of the active generation.
func (s *Service) Generation() uint64 {
	id, _ := s.gens.Current()

	return id
}

// limit is the active generation's recipient limit.
func (s *Service) limit() int {
	_, g := s.gens.Current()

	return g.maxRecipients
}

// Close closes the active generation's policy once its messages ended.
func (s *Service) Close() { s.gens.Shutdown() }

// Run serves the cleanup socket until ctx ends and waits for every
// connection.
func (s *Service) Run(ctx context.Context, l *ipc.Listener) error {
	var wg sync.WaitGroup

	wg.Go(func() {
		for {
			c, uid, err := l.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					return
				}

				s.cfg.OnError("accept", err)

				continue
			}

			wg.Go(func() {
				if err := worker.Protect("cleanup", "session", func() error { return s.serve(ctx, c, uid) }); err != nil {
					s.cfg.OnError("session", err)
				}
			})
		}
	})

	<-ctx.Done()

	_ = l.Close()

	wg.Wait()

	return nil
}

// roleAllowed checks the peer's user against its role. The system path
// is the queue manager's own user only (M3.5 WP-2): a receive process
// cannot claim system origin, and a queue user admitted for its reports
// only cannot claim the receive role.
func (s *Service) roleAllowed(system bool, uid uint32) error {
	if system && uid != s.cfg.QueueUID {
		return fmt.Errorf("cleanup: role queue from uid %d", uid)
	}

	if !system && s.cfg.QueueOnly && uid == s.cfg.QueueUID {
		return fmt.Errorf("cleanup: role receive from the queue's uid %d", uid)
	}

	return nil
}

func (s *Service) serve(ctx context.Context, c *ipc.Conn, uid uint32) error {
	defer c.Close()

	// Shutdown interrupts only the wait for the next message. A message in
	// flight runs to its outcome or its deadline, so no publication is
	// left unanswered by a stop.
	var idle sync.Mutex

	stop := context.AfterFunc(ctx, func() {
		if idle.TryLock() {
			_ = c.SetDeadline(time.Unix(1, 0))
			idle.Unlock()
		}
	})
	defer stop()

	h, err := ipc.ServerHandshake(c, time.Now(), 5*time.Second, s.cfg.Instance, s.cfg.Generation, cleanupwire.RoleReceive, cleanupwire.RoleQueue)
	if err != nil {
		return err
	}

	system := h.Role == cleanupwire.RoleQueue
	if err := s.roleAllowed(system, uid); err != nil {
		return err
	}

	// The handshake replaces the deadline a stop may have set.
	if ctx.Err() != nil {
		return nil
	}

	var batch []cleanupwire.Recipient

	for {
		m, err := c.ReadMessage()
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}

			return err
		}

		if m.Op == cleanupwire.OpRecipients {
			if batch, err = s.addBatch(batch, m); err != nil {
				return err
			}

			continue
		}

		idle.Lock()

		err = s.request(ctx, c, m, batch, system)
		idle.Unlock()

		batch = nil

		if err != nil {
			return err
		}

		if more, err := idleAgain(ctx, c); !more {
			return err
		}
	}
}

// request serves a question of receive or one message.
func (s *Service) request(ctx context.Context, c *ipc.Conn, m ipc.Message, batch []cleanupwire.Recipient, system bool) error {
	if m.Op == cleanupwire.OpSubmission && !system {
		return s.submission(ctx, c, m)
	}

	return s.message(ctx, c, m, batch, system)
}

// submissionTime bounds the question for a native submission's record.
const submissionTime = 10 * time.Second

// submission passes receive's question for the record of a native submission
// on to the queue manager (M17.1): receive has no way to it of its own.
func (s *Service) submission(ctx context.Context, c *ipc.Conn, m ipc.Message) error {
	var q queuewire.SubmissionQuery
	if ipc.DecodeBody(m, &q) != nil || !q.Valid() {
		return refuse(c, cleanupwire.CodeProtocol, "")
	}

	end := time.Now().Add(submissionTime)
	if err := c.SetDeadline(end); err != nil {
		return err
	}

	conn, err := s.dial(ctx)
	if err != nil {
		return refuse(c, cleanupwire.CodeUnavailable, "")
	}

	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(end)

	var rec queuewire.SubmissionRecord

	op, code, err := call(conn, queuewire.OpSubmission, q, &rec)

	switch {
	case err == nil && op == queuewire.OpSubmissionRecord:
		return reply(c, cleanupwire.OpSubmissionRecord, rec)
	case err == nil && code == queuewire.CodeUnknown:
		return refuse(c, cleanupwire.CodeUnknown, "")
	default:
		return refuse(c, cleanupwire.CodeUnavailable, "")
	}
}

// idleAgain flushes the answer and clears the message deadline for the
// wait for the next message. It reports false when the connection ends.
func idleAgain(ctx context.Context, c *ipc.Conn) (bool, error) {
	if err := c.Flush(); err != nil {
		return false, err
	}

	if ctx.Err() != nil {
		return false, nil
	}

	if err := c.SetDeadline(time.Time{}); err != nil {
		return false, err
	}

	// A stop between the check above and clearing the deadline must still
	// end the wait for the next message.
	return ctx.Err() == nil, nil
}

// addBatch appends a Recipients batch; a malformed or oversized batch
// ends the connection.
func (s *Service) addBatch(batch []cleanupwire.Recipient, m ipc.Message) ([]cleanupwire.Recipient, error) {
	var r cleanupwire.Recipients
	if ipc.DecodeBody(m, &r) != nil || len(r.Recipients) > cleanupwire.MaxRecipientsPerFrame || len(batch)+len(r.Recipients) > s.limit()+cleanupwire.MaxRecipientsPerFrame {
		return nil, ipc.ErrMalformed
	}

	return append(batch, r.Recipients...), nil
}

func reply(c *ipc.Conn, op string, body any) error {
	if err := c.WriteMessage(op, body); err != nil {
		return err
	}

	return c.Flush()
}

func refuse(c *ipc.Conn, code, reason string) error {
	return reply(c, cleanupwire.OpError, cleanupwire.Error{Code: code, Reason: reason})
}

// message handles one Begin and everything up to the outcome. A returned
// error ends the connection without an answer.
func (s *Service) message(ctx context.Context, c *ipc.Conn, m ipc.Message, batch []cleanupwire.Recipient, system bool) error {
	var b cleanupwire.Begin
	if m.Op != cleanupwire.OpBegin || ipc.DecodeBody(m, &b) != nil {
		return refuse(c, cleanupwire.CodeProtocol, "")
	}

	b.Recipients = append(batch, b.Recipients...)

	// Only the queue manager's role carries a report link.
	valid := func(b cleanupwire.Begin) bool { return b.Report == nil && !b.Notice && validBegin(b) }
	if system {
		valid = validSystemBegin
	}

	if !s.beginBounds(b) || !valid(b) || !timing.ValidContext(b.Trace) || !validProvenance(b) {
		return refuse(c, cleanupwire.CodeProtocol, "")
	}

	// The message pins the generation current at its begin (M3.6 WP-1).
	pin := s.gens.Acquire()
	defer s.gens.Release(pin)

	g := pin.Value

	if len(b.Recipients) > g.maxRecipients {
		return refuse(c, cleanupwire.CodeContent, "cleanup.too_many_recipients")
	}

	if err := c.SetDeadline(b.Deadline); err != nil {
		return err
	}

	slot, err := s.parallel.Acquire(ctx)
	if err != nil {
		return refuse(c, cleanupwire.CodeBusy, "")
	}
	defer slot.Release()

	inflight, err := s.inflight.TryAcquire()
	if err != nil {
		return refuse(c, cleanupwire.CodeBusy, "")
	}
	defer inflight.Release()

	if code := s.spaceCheck(); code != "" {
		return refuse(c, code, "")
	}

	m1 := &msg{s: s, g: g, c: c, b: b, acc: queuewire.NewID(), system: system, outcome: outcomeNotReleased}
	start := s.cfg.Clock.Now()

	ctx, span := timing.Continue(ctx, timing.ParseContext(b.Trace), "cleanup")
	err = m1.run(ctx)
	span.Set("switchpost.outcome", m1.outcome)
	span.End(m1.outcome != outcomeReleased)
	s.tel.message(m1.outcome, s.cfg.Clock.Now().Sub(start))

	return err
}

// msg is one message in flight.
type msg struct {
	s   *Service
	g   gen
	c   *ipc.Conn
	b   cleanupwire.Begin
	acc string
	// utf8Header marks a stored header section with non-ASCII octets.
	utf8Header bool
	// dkim2 marks DKIM2 fields in the message as received, before any
	// change by receive or a before_queue rule (M6.1).
	dkim2 bool
	// received is the size a service handed over (cleanupwire.End.Received).
	received int64
	// hold is receive's hold of the message (M13.1).
	hold *queuewire.Hold
	// scanDKIM2 marks DKIM2 fields the streaming scan read.
	scanDKIM2 bool
	// tlsOptional marks a stored message tagged "TLS-Required: No".
	tlsOptional bool
	qid         string
	q           *ipc.Conn
	kind        string // message_kind, known once staged
	// system marks a report the queue manager generated: origin system
	// (M3.5 WP-2).
	system bool
	// handoff is when a staged message's end frame was verified; zero on
	// the direct stream.
	handoff time.Time
	// outcome is the message's result for telemetry.
	outcome string
}

// handoffLimit is the end of the publication: the handoff timeout from
// now, or from the verified end frame of a staged message, and never
// after receive's deadline.
func (m *msg) handoffLimit() time.Time {
	start := m.handoff
	if start.IsZero() {
		start = m.s.cfg.Clock.Now()
	}

	limit := start.Add(m.g.handoff)
	if m.b.Deadline.Before(limit) {
		limit = m.b.Deadline
	}

	return limit
}

func (m *msg) run(ctx context.Context) error {
	// From here on the message runs to its outcome or receive's deadline:
	// shutdown must not disable the abort and clarify path.
	ctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), m.b.Deadline)
	defer cancel()

	q, err := m.s.dial(ctx)
	if err != nil {
		return refuse(m.c, cleanupwire.CodeUnavailable, "")
	}

	m.q = q
	defer func() { _ = m.q.Close() }()

	// Every queue request of this message ends by receive's deadline.
	_ = q.SetDeadline(m.b.Deadline)

	var p queuewire.Prepared

	op, code, err := call(q, queuewire.OpPrepare, queuewire.Prepare{Acceptance: m.acc, QueueID: m.b.QueueID, Deadline: m.b.Deadline.Add(m.g.handoff), Report: m.b.Report != nil}, &p)

	switch {
	case err != nil:
		return refuse(m.c, cleanupwire.CodeUnavailable, "")
	case op == queuewire.OpError && code == queuewire.CodeFull:
		return refuse(m.c, cleanupwire.CodeFull, "")
	case op != queuewire.OpPrepared:
		return refuse(m.c, cleanupwire.CodeUnavailable, "")
	}

	m.qid = p.QueueID

	if err := reply(m.c, cleanupwire.OpReady, cleanupwire.Ready{QueueID: m.qid, Throttle: p.Throttle}); err != nil {
		return m.abandon(ctx, err)
	}

	if (m.g.policy != nil && !m.b.Prepared) || m.signs() {
		return m.runStaged(ctx)
	}

	sealedLen, sealedSum, result := m.stream()

	switch result {
	case streamOK:
	case streamConnLost:
		return m.abandon(ctx, errors.New("receive connection lost during content"))
	case streamQueueLost:
		return m.finishAbort(ctx)
	case streamCancelled, streamMismatch:
		return m.finishAbort(ctx)
	case streamHeader, streamHops, streamShape:
		return m.refuseAfterAbort(ctx, contentReason[result])
	}

	return m.publish(ctx, sealedLen, sealedSum)
}

type streamResult int

const (
	streamOK streamResult = iota
	streamConnLost
	streamQueueLost
	streamCancelled
	streamMismatch
	streamHeader
	streamHops
	streamShape
)

// contentReason names the refusal of a stream result that refuses the
// content itself.
var contentReason = map[streamResult]string{streamHeader: "cleanup.header_too_large", streamHops: "cleanup.too_many_hops", streamShape: "cleanup.structure_limit"}

// beginBounds checks a Begin's recipients, deadline and Received bound.
func (s *Service) beginBounds(b cleanupwire.Begin) bool {
	now := s.cfg.Clock.Now()

	return len(b.Recipients) != 0 && b.Deadline.After(now) && !b.Deadline.After(now.Add(maxBeginWindow)) && b.MaxReceived >= 0 && b.MaxReceived <= maxReceivedBound && (b.Parse == nil || b.Parse.Valid()) &&
		len(b.Findings) <= cleanupwire.MaxFindings && !slices.ContainsFunc(b.Findings, func(f cleanupwire.Finding) bool { return !f.Valid() })
}

// maxReceived is receive's smtpd.max_received_headers for the message; an
// older receive sends none, which takes the default of 100.
func (m *msg) maxReceived() int {
	if m.b.MaxReceived == 0 {
		return defaultMaxReceived
	}

	return m.b.MaxReceived
}

// parse are receive's smtpd.limits for the message's structure; an older
// receive sends none, which takes the defaults. A report wraps an accepted
// message, so the wrapping never refuses it.
func (m *msg) parse() cleanupwire.ParseLimits {
	if m.system {
		l := cleanupwire.MaxParse
		l.MIMEDepth, l.MIMEParts = math.MaxInt, math.MaxInt

		return l
	}

	if m.b.Parse == nil {
		return cleanupwire.DefaultParse
	}

	return *m.b.Parse
}

// defaultMaxReceived is the Received bound when receive names none;
// maxReceivedBound is the highest smtpd.max_received_headers.
const (
	defaultMaxReceived = 100
	maxReceivedBound   = 1000
)

// stream copies receive's content to the queue behind the Received field
// and hashes both versions: the raw one is compared with receive's end
// frame, the sealed one is what the queue must have stored.
func (m *msg) stream() (int64, string, streamResult) {
	hdr := m.traceHeader(m.trace(), nil)
	sealed, raw := sha256.New(), sha256.New()

	queueOK := m.q.WriteMessage(queuewire.OpContent, queuewire.Content{Acceptance: m.acc}) == nil

	cr := m.c.Content(cleanupwire.OpEnd)
	scan, mime := newHeaderScanner(m.maxReceived(), m.parse()), newMIMEScanner(m.parse())
	wrote := false
	// The trace header goes out before the first content: the MIME
	// structure and the TLS-Required tag include the PREPEND fields.
	writeHdr := func(next []byte) {
		hdr, wrote = separated(hdr, next), true
		_, _ = sealed.Write(hdr)
		mime.scan(hdr)
		queueOK = queueOK && m.q.WriteContent(hdr) == nil
	}

	buf := make([]byte, ipc.MaxContent)
	headerOK := true

	var rawLen int64

	for {
		n, err := cr.Read(buf)
		if n > 0 && !wrote {
			writeHdr(buf[:n])
		}

		if n > 0 {
			rawLen += int64(n)
			_, _ = raw.Write(buf[:n])
			_, _ = sealed.Write(buf[:n])
			headerOK = headerOK && scan.scan(buf[:n])
			mime.scan(buf[:n])
			// Each chunk is flushed: the queue's request deadline runs per
			// frame it sees, so buffered content must not wait for 64 KiB
			// from a slow sender.
			queueOK = queueOK && headerOK && !mime.beyond && m.q.WriteContent(buf[:n]) == nil && m.q.Flush() == nil
		}

		if err != nil {
			if !wrote {
				writeHdr(nil)
			}

			// A non-ASCII octet in the header section, the Received field
			// included, or in the header of a body part needs SMTPUTF8 at
			// the next hop (RFC 6532 §3.7).
			mime.finish()
			m.utf8Header = !queuewire.ASCII(string(hdr)) || scan.eight || mime.eight
			m.tlsOptional = mime.tlsOptional()
			m.scanDKIM2 = scan.dkim2

			return m.closeStream(cr, err, rawLen, raw, sealed, int64(len(hdr)), queueOK, contentVerdict(scan.hops, headerOK, mime.beyond))
		}
	}
}

// trace is the message's Received field data.
func (m *msg) trace() Trace {
	if m.system {
		return Trace{Hostname: m.s.cfg.Hostname, QueueID: m.qid, Date: m.s.cfg.Clock.Now(), Local: true}
	}

	trace := Trace{
		Helo: m.b.Helo, ClientAddress: m.b.ClientAddress, Hostname: m.s.cfg.Hostname,
		Protocol: withKeyword(m.b), QueueID: m.qid, Date: m.s.cfg.Clock.Now(),
	}
	if m.b.TLS != nil {
		trace.TLS = m.b.TLS.Version + " " + m.b.TLS.Cipher
	}

	// A hidden client is named localhost, without its address (RFC 5321
	// §4.4 allows a from clause without TCP-info; §7.6).
	if m.b.HideClient {
		trace.Helo, trace.ClientAddress = "localhost", ""
	}

	// The for clause names a single visible recipient; automatic copies
	// neither appear in it nor suppress it.
	if v := visible(m.b.Recipients); len(v) == 1 {
		trace.For = v[0].Effective
	}

	return trace
}

// contentVerdict is what the scanners say of the content: too many hops
// first, then the header section, then the MIME structure.
func contentVerdict(hops, headerOK, beyond bool) streamResult {
	switch {
	case hops:
		return streamHops
	case !headerOK:
		return streamHeader
	case beyond:
		return streamShape
	default:
		return streamOK
	}
}

func (m *msg) closeStream(cr *ipc.ContentReader, err error, rawLen int64, raw, sealed hash.Hash, hdrLen int64, queueOK bool, verdict streamResult) (int64, string, streamResult) {
	switch {
	case errors.Is(err, ipc.ErrInterrupted):
		if last, _ := cr.Last(); last.Op == cleanupwire.OpCancel {
			return 0, "", streamCancelled
		}

		return 0, "", streamConnLost
	case !errors.Is(err, io.EOF):
		return 0, "", streamConnLost
	case verdict == streamHeader:
		return 0, "", streamHeader
	}

	end, ok := endFrame(cr, rawLen, raw)
	if !ok {
		return 0, "", streamMismatch
	}

	// A permanent refusal only for content that arrived as receive sent it.
	if verdict != streamOK {
		return 0, "", verdict
	}

	m.dkim2, m.received, m.hold = end.DKIM2 || m.scanDKIM2, end.Received, end.Hold

	if !queueOK {
		return 0, "", streamQueueLost
	}

	sum := hex.EncodeToString(sealed.Sum(nil))
	length := hdrLen + rawLen

	var st queuewire.Stored

	op, _, qerr := call(m.q, queuewire.OpEnd, queuewire.End{Length: length, SHA256: sum}, &st)
	if qerr != nil || op != queuewire.OpStored || st.Length != length || st.SHA256 != sum {
		return 0, "", streamQueueLost
	}

	return length, sum, streamOK
}

// endFrame decodes receive's end frame and checks it against the content
// that arrived.
func endFrame(cr *ipc.ContentReader, rawLen int64, raw hash.Hash) (cleanupwire.End, bool) {
	last, _ := cr.Last()

	var end cleanupwire.End
	if ipc.DecodeBody(last, &end) != nil || end.Length != rawLen || end.SHA256 != hex.EncodeToString(raw.Sum(nil)) || !queuewire.ValidHold(end.Hold) {
		return end, false
	}

	return end, true
}

// publish releases the message within the handoff timeout and receive's
// deadline. A lost answer is resolved by a conditional abort and
// clarification, never by publishing again with other data.
func (m *msg) publish(ctx context.Context, length int64, sum string) error {
	_ = m.q.SetDeadline(m.handoffLimit())

	// Recipients travel ahead in batches: one control frame cannot carry
	// a large envelope.
	rcpts := make([]queuewire.Recipient, 0, len(m.b.Recipients))
	for _, r := range m.b.Recipients {
		rcpts = append(rcpts, queuewire.Recipient{Original: r.Original, Effective: r.Effective, Route: r.Route, Via: r.Via, Removed: r.Removed, Expires: r.Expires})
	}

	failpoint.Hit(failpoint.CleanupBeforePublish)

	// Batches are bounded by count and encoded size; the recipients were
	// checked to fit one batch each when they arrived.
	batches, werr := ipc.Batch(rcpts, queuewire.MaxRecipientsPerFrame)

	for _, b := range batches {
		if werr != nil {
			break
		}

		werr = m.q.WriteMessage(queuewire.OpRecipients, queuewire.Recipients{Acceptance: m.acc, Recipients: b})
	}

	var (
		r        queuewire.Released
		op, code string
		err      = werr
	)
	if err == nil {
		env := queuewire.Envelope{Hold: m.hold, Trace: m.b.Trace, Provenance: m.b.Provenance, HookData: m.b.HookData, Service: m.b.Service, ServiceBytes: m.received, From: m.b.From, Sender: m.b.Sender, EightBit: m.b.EightBit, SMTPUTF8: m.b.SMTPUTF8, UTF8Header: m.utf8Header, RequireTLS: m.b.RequireTLS, TLSOptional: m.tlsOptional && !m.b.RequireTLS, RedirectInput: m.b.RedirectInput, RedirectMarker: m.b.RedirectMarker, RedirectRoute: m.b.RedirectRoute, ReturnRoutes: m.b.ReturnRoutes, ForwardRoutes: m.b.ForwardRoutes, ReturnBindings: m.b.ReturnBindings, Prepared: m.b.Prepared, Copy: m.b.Copy, Submission: m.b.Submission, DKIM2: m.dkim2, Ret: m.b.Ret, EnvID: m.b.EnvID, Account: m.b.Account, Client: quotaClient(m.b.ClientAddress), Report: m.b.Report}
		op, code, err = call(m.q, queuewire.OpPublish, queuewire.Publish{Acceptance: m.acc, Envelope: env, RecipientCount: len(m.b.Recipients), Length: length, SHA256: sum}, &r)
	}

	switch {
	case err == nil && op == queuewire.OpReleased:
		failpoint.Hit(failpoint.CleanupAfterRelease)
		m.committed(r.QueueID)

		m.outcome = outcomeReleased

		return reply(m.c, cleanupwire.OpReleased, cleanupwire.Released{QueueID: r.QueueID, Replayed: r.Replayed})
	case err == nil && op == queuewire.OpError && code == queuewire.CodeAborted:
		return reply(m.c, cleanupwire.OpAborted, nil)
	case err == nil && op == queuewire.OpError && quotaRefusal[code] != "":
		// The quota refused before anything changed: abort durably, then
		// defer, or refuse for good when no wait admits it (M3.4 WP-8b).
		return m.refuseAfterAbort(ctx, quotaRefusal[code])
	default:
		return m.finishAbort(ctx)
	}
}

// quotaRefusal maps the queue's quota refusals to cleanup's reasons.
var quotaRefusal = map[string]string{
	queuewire.CodeRateLimit: "cleanup.rate_limited",
	queuewire.CodeHoldFull:  "cleanup.hold_full",
	queuewire.CodeOverLimit: "cleanup.over_limit",
	// The branch was accepted with other bytes (M6.1).
	queuewire.CodeCopyConflict: "cleanup.copy_conflict",
	queuewire.CodeCopyExpired:  "cleanup.copy_expired",
	// The native submission was accepted with other data, or is too old for
	// a first acceptance (M17.1).
	queuewire.CodeSubmissionConflict: "cleanup.submission_conflict",
	queuewire.CodeSubmissionStale:    "cleanup.submission_stale",
}

// quotaClient is the canonical form of the client address, or empty.
func quotaClient(a string) string {
	if ip, err := netip.ParseAddr(a); err == nil {
		return ip.Unmap().String()
	}

	return ""
}

// committed tells the cleanup.committed calls about the released message, once.
func (m *msg) committed(qid string) {
	origin := "external"
	if m.system {
		origin = "system"
	}

	ids := luahost.IDs{Session: m.session(), Queue: qid}
	m.g.policy.committedNotice(ids, origin, cmp.Or(m.kind, "message"), len(visible(m.b.Recipients)), m.s.cfg.Clock.Now())
}

// session is the receiving session, empty for what the system made.
func (m *msg) session() string {
	if p, _ := queuewire.DecodeProvenance(m.b.Provenance); p.Accepted != nil {
		return p.Accepted.Session
	}

	return ""
}

// finishAbort makes the message unpublishable, or learns that it was
// released, and answers accordingly. Without a durable answer by receive's
// deadline it ends the connection without one.
func (m *msg) finishAbort(ctx context.Context) error {
	released, qid, err := m.resolve(ctx)

	switch {
	case err != nil:
		m.outcome = outcomeUnresolved

		return err
	case released:
		m.outcome = outcomeReleased
		m.committed(qid)

		return reply(m.c, cleanupwire.OpReleased, cleanupwire.Released{QueueID: qid})
	default:
		return reply(m.c, cleanupwire.OpAborted, nil)
	}
}

// abortDurably aborts and fails if the message turns out released (which
// cannot happen before Publish) or the abort is not durable in time.
func (m *msg) abortDurably(ctx context.Context) error {
	released, _, err := m.resolve(ctx)
	if err == nil && released {
		return errors.New("cleanup: acceptance released unexpectedly")
	}

	return err
}

// abandon aborts after receive is gone; there is nobody to answer.
func (m *msg) abandon(ctx context.Context, cause error) error {
	_, _, _ = m.resolve(ctx)

	return cause
}

var errUnresolved = errors.New("cleanup: publication outcome unknown at the deadline")

// resolve sends a conditional Abort on a fresh connection until it gets a
// durable answer or receive's deadline passes.
func (m *msg) resolve(ctx context.Context) (bool, string, error) {
	_ = m.q.Close()

	for {
		if !m.s.cfg.Clock.Now().Before(m.b.Deadline) {
			return false, "", errUnresolved
		}

		released, qid, ok := m.tryAbort(ctx)
		if ok {
			return released, qid, nil
		}

		t := m.s.cfg.Clock.NewTimer(m.s.cfg.RetryInterval)
		<-t.C()
	}
}

func (m *msg) tryAbort(ctx context.Context) (bool, string, bool) {
	q, err := m.s.dial(ctx)
	if err != nil {
		return false, "", false
	}
	defer q.Close()

	_ = q.SetDeadline(m.b.Deadline)

	op, code, err := call(q, queuewire.OpAbort, queuewire.Abort{Acceptance: m.acc}, nil)

	switch {
	case err != nil:
		return false, "", false
	case op == queuewire.OpAborted:
		return false, "", true
	case op == queuewire.OpError && code == queuewire.CodeReleased:
		var st queuewire.State

		op, _, err := call(q, queuewire.OpClarify, queuewire.Clarify{Acceptance: m.acc}, &st)
		if err != nil || op != queuewire.OpState || st.State != queuewire.StateReleased {
			return false, "", false
		}

		return true, st.QueueID, true
	default:
		return false, "", false
	}
}

func (s *Service) dial(ctx context.Context) (*ipc.Conn, error) {
	q, err := ipc.Dial(ctx, s.cfg.QueueSocket, s.cfg.DialTimeout, s.cfg.QueueUID)
	if err != nil {
		if errors.Is(err, ipc.ErrServerRefused) {
			// Someone else serves the queue's socket: tell the operator.
			s.cfg.OnError("queue", err)
		}

		return nil, err
	}

	if _, err := ipc.ClientHandshake(q, time.Now(), s.cfg.DialTimeout, ipc.Hello{Role: queuewire.RoleCleanup, Instance: s.cfg.Instance, Generation: s.cfg.Generation}); err != nil {
		_ = q.Close()

		return nil, err
	}

	return q, nil
}

// call sends one request and reads its reply. For an error reply it
// returns the code.
func call(q *ipc.Conn, op string, body, out any) (string, string, error) {
	if err := q.WriteMessage(op, body); err != nil {
		return "", "", err
	}

	if err := q.Flush(); err != nil {
		return "", "", err
	}

	m, err := q.ReadMessage()
	if err != nil {
		return "", "", err
	}

	if m.Op == queuewire.OpError {
		var e queuewire.Error

		_ = ipc.DecodeBody(m, &e)

		return m.Op, e.Code, nil
	}

	if out != nil && len(m.Body) > 0 {
		if err := ipc.DecodeBody(m, out); err != nil {
			return "", "", err
		}
	}

	return m.Op, "", nil
}

// protocols are the hello protocols receive may name; cleanup derives
// the Received "with" keyword from them (RFC 3848).
var protocols = map[string]bool{"SMTP": true, "ESMTP": true, "LMTP": true, cleanupwire.ProtocolHandoff: true}

// tlsVersions are the TLS versions a listener can negotiate, as Go names
// them.
var tlsVersions = map[string]bool{"TLS 1.2": true, "TLS 1.3": true}

// withKeyword derives the Received "with" keyword from closed facts
// (RFC 3848 §2): ESMTP with S for TLS and A for a login; HELO and LMTP
// keep theirs.
//
// With SMTPUTF8 the keywords of RFC 6531 §4.3 apply: UTF8SMTP and
// UTF8LMTP with the same S and A suffixes.
func withKeyword(b cleanupwire.Begin) string {
	switch {
	case b.SMTPUTF8 && b.Protocol == "ESMTP":
		return "UTF8" + strings.TrimPrefix(esmtpKeyword(b), "E")
	case b.SMTPUTF8 && b.Protocol == "LMTP":
		return "UTF8LMTP"
	case b.Protocol == cleanupwire.ProtocolHandoff:
		return ""
	case b.Protocol != "ESMTP":
		return b.Protocol
	}

	return esmtpKeyword(b)
}

// esmtpKeyword is ESMTP with S for TLS and A for a login (RFC 3848 §2).
func esmtpKeyword(b cleanupwire.Begin) string {
	k := "ESMTP"
	if b.TLS != nil {
		k += "S"
	}

	if b.Account != "" {
		k += "A"
	}

	return k
}

// validBegin checks the values cleanup writes into the Received field or
// hands to the queue: a peer must not be able to inject header lines.
func validBegin(b cleanupwire.Begin) bool {
	if !protocols[b.Protocol] || !token(b.Helo, 255) || !validPaths(b) || (b.Sender != "" && (b.From == "" || b.Sender == b.From)) {
		return false
	}

	if !validSessionFacts(b) || !validPrepend(b) || !validPrepared(b) {
		return false
	}

	vias := make([][]queuewire.Via, 0, len(b.Recipients))

	for _, r := range b.Recipients {
		if !queuewire.ValidAddress(r.Original, 256, true) || !queuewire.ValidAddress(r.Effective, 256, false) || !token(r.Route, 64) || !queuewire.ValidVias(r.Via) {
			return false
		}

		vias = append(vias, r.Via)
	}

	// Copies of one origin agree; recipients without paths (an older
	// receive) carry none.
	return queuewire.ConsistentOrigins(vias)
}

// maxAuthResults bounds the results of trusted filters.
const maxAuthResults = 8 << 10

// validAuthResults checks the results cleanup writes into an ARC set: mail from
// outside only, and one line that reads as Authentication-Results.
func validAuthResults(b cleanupwire.Begin) bool {
	if b.AuthResults == "" || len(b.SealRoutes) == 0 {
		return b.AuthResults == "" && len(b.SealRoutes) == 0
	}

	_, results, err := authres.Parse(b.AuthResults)

	return err == nil && len(results) > 0 && len(b.AuthResults) <= maxAuthResults && !strings.ContainsAny(b.AuthResults, "\r\n") && b.Account == "" && !b.Prepared
}

// validSRSRoutes checks the srsmail route lists and the return
// bindings receive recorded at admission (M6.1).
func validSRSRoutes(b cleanupwire.Begin) bool {
	return queuewire.ValidRouteList(b.ReturnRoutes) && queuewire.ValidRouteList(b.ForwardRoutes) && queuewire.ValidReturnBindings(b.ReturnRoutes, b.ReturnBindings)
}

// validPrepared checks the mark of a prepared copy (M6.1): only an SMTP
// session without a login sends it; a redirect input is a login.
func validPrepared(b cleanupwire.Begin) bool {
	if !validSRSRoutes(b) || !validAuthResults(b) {
		return false
	}

	if !queuewire.ValidForwarding(b.RedirectInput, b.RedirectMarker, b.RedirectRoute, b.Account, b.Prepared) || (b.Copy != nil && !b.Prepared) {
		return false
	}

	// A redirect input takes no added field that could pose as its
	// marker; a prepared copy arrives over SMTP, unchanged.
	return (!b.RedirectInput || len(b.Prepend) == 0) && (!b.Prepared || (b.Ingress == "smtp" && len(b.Prepend) == 0))
}

// validSystemBegin checks a report the queue manager submits: a report
// link, the null reverse-path, no session facts, no RET or ENVID of its
// own (RFC 3461 §6.1) and plain recipients. REQUIRETLS may be set: a
// report on a REQUIRETLS message carries it (RFC 8689 §5, M3.5 WP-5a).
func validSystemBegin(b cleanupwire.Begin) bool {
	if b.Notice == (b.Report != nil) || b.Report != nil && !queuewire.ValidReportOf(b.Report) || !sessionless(b) {
		return false
	}

	// A report to a UTF-8 sender comes with SMTPUTF8 (M3.6 WP-3c).
	if !b.SMTPUTF8 && !queuewire.ASCIIEnvelope("", "", recipientsOf(b.Recipients)) {
		return false
	}

	for _, r := range b.Recipients {
		if !queuewire.ValidAddress(r.Original, 256, true) || !queuewire.ValidAddress(r.Effective, 256, false) || !token(r.Route, 64) || len(r.Via) != 0 {
			return false
		}
	}

	return true
}

// sessionless reports a Begin without reverse-path and session facts.
func validProvenance(b cleanupwire.Begin) bool {
	if _, err := queuewire.DecodeHookData(b.HookData); err != nil {
		return false
	}

	_, ok := queuewire.DecodeProvenance(b.Provenance)

	return ok
}

func sessionless(b cleanupwire.Begin) bool {
	return cmp.Or(b.From, b.Sender, b.Helo, b.Protocol, b.ClientAddress, b.Ingress, b.Account, b.Service, b.Ret, b.EnvID, b.Provenance) == "" && b.TLS == nil && b.Prepend == nil && !b.Prepared && b.Copy == nil && b.Submission == nil && b.AuthResults == "" && !b.RedirectInput &&
		len(b.Findings) == 0
}

// maxPrepend and maxPrependBytes bound the PREPEND header fields of one
// message and their JSON encoding, as receive does.
const (
	maxPrepend      = 64
	maxPrependBytes = 32 << 10
)

// validPrepend checks receive's PREPEND header fields as the access map
// parser does, so none can end the header or carry another field, and no
// blind copy returns on a listener that removes them.
func validPrepend(b cleanupwire.Begin) bool {
	if len(b.Prepend) > maxPrepend {
		return false
	}

	size := 0

	for _, f := range b.Prepend {
		got, ok := config.AccessPrepend("PREPEND " + f)
		name, _, _ := strings.Cut(f, ":")
		enc, _ := json.Marshal(f)
		size += len(enc) + 1

		if !ok || got != f || size > maxPrependBytes || (b.NoBcc && (strings.EqualFold(name, "Bcc") || strings.EqualFold(name, "Resent-Bcc"))) {
			return false
		}
	}

	return true
}

// visible returns the recipients that are neither automatic copies only nor
// removed.
func visible(rs []cleanupwire.Recipient) []cleanupwire.Recipient {
	var out []cleanupwire.Recipient

	for _, r := range rs {
		if !hidden(r) && r.Removed == nil {
			out = append(out, r)
		}
	}

	return out
}

// hidden reports an automatic copy only.
func hidden(r cleanupwire.Recipient) bool {
	return len(r.Via) > 0 && !slices.ContainsFunc(r.Via, func(v queuewire.Via) bool { return !v.Hidden })
}

// validSessionFacts checks the TLS and login facts: closed TLS names, no
// TLS on LMTP, a login only after EHLO (RFC 4954 §4).
func validSessionFacts(b cleanupwire.Begin) bool {
	if !slices.Contains([]string{"", "smtp", "submission", "lmtp", "relay", cleanupwire.IngressJMAP}, b.Ingress) {
		return false
	}

	if b.TLS != nil && (!tlsVersions[b.TLS.Version] || !cipherName(b.TLS.Cipher) || b.Protocol == "LMTP") {
		return false
	}

	if !queuewire.ValidDSN(b.Ret, b.EnvID) || !validService(b) {
		return false
	}

	return b.Account == "" || ((b.Protocol == "ESMTP" || b.Ingress == cleanupwire.IngressJMAP) && queuewire.ValidAccount(b.Account))
}

// validService: a handoff names its service and came over TLS without a
// login (M8.1); an SMTP submission names one beside its account. A native
// submission is a user's own and came over TLS as well (M17.1).
func validService(b cleanupwire.Begin) bool {
	native := b.Ingress == cleanupwire.IngressJMAP
	if native != (b.Submission != nil) || !queuewire.ValidSubmission(b.Submission, b.Account) {
		return false
	}

	if native {
		return b.Protocol == cleanupwire.ProtocolHandoff && b.TLS != nil && b.NoBcc
	}

	handoff := b.Protocol == cleanupwire.ProtocolHandoff
	if handoff != (b.Ingress == "relay") || (b.Service != "" && !token(b.Service, 64)) {
		return false
	}

	if handoff {
		return b.Service != "" && b.TLS != nil && b.Account == ""
	}

	return b.Service == "" || b.Account != ""
}

// maxBeginWindow bounds receive's deadline: the longest SMTP session
// (smtpd.timeouts.session, at most 6h like a prepared acceptance) plus
// handoff and clarification.
const maxBeginWindow = 7 * time.Hour

// cipherName is a cipher suite name as Go spells it: A-Z, 0-9 and _.
func cipherName(v string) bool {
	if v == "" || len(v) > 64 {
		return false
	}

	for _, c := range v {
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}

	return true
}

// token is non-empty printable ASCII without spaces.
func token(v string, limit int) bool {
	return v != "" && printable(v, limit) && !strings.ContainsAny(v, " ")
}

// printable is ASCII without control characters.
func printable(v string, limit int) bool {
	if len(v) > limit {
		return false
	}

	for i := range len(v) {
		if v[i] < 32 || v[i] > 126 {
			return false
		}
	}

	return true
}

// validPaths checks the reverse-path and the canonical sender, and that
// UTF-8 paths come only with SMTPUTF8 (RFC 6531 §3.4; M3.6 WP-3b).
func validPaths(b cleanupwire.Begin) bool {
	return queuewire.ValidAddress(b.From, 256, true) && queuewire.ValidAddress(b.Sender, 256, true) &&
		(b.SMTPUTF8 || queuewire.ASCIIEnvelope(b.From, b.Sender, recipientsOf(b.Recipients)))
}

// recipientsOf lists the paths of receive's recipients for the envelope
// checks of the queue wire.
func recipientsOf(rs []cleanupwire.Recipient) []queuewire.Recipient {
	out := make([]queuewire.Recipient, len(rs))
	for i, r := range rs {
		out[i] = queuewire.Recipient{Original: r.Original, Effective: r.Effective, Via: r.Via}
	}

	return out
}
