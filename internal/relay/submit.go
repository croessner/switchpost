package relay

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/relay/submissionv1"
	"github.com/croessner/switchpost/smtp"
)

// Submission carries out one native submission under the receiver's own rules
// (M17.1).
type Submission interface {
	// Admit resolves the account and decides the envelope. A refusal of all is
	// one reply; the others are in the order of the recipients.
	Admit(ctx context.Context, b *submissionv1.Begin, id *queuewire.Submission) (all smtp.Reply, rcpts []smtp.Reply)
	// Content takes the message for all recipients.
	Content(ctx context.Context, body io.Reader) SubmitResult
	Close()
}

// SubmitResult is the outcome of a submission's content.
type SubmitResult struct {
	Reply   smtp.Reply
	QueueID string
	// Known is false when the publication could not be resolved.
	Known bool
	// Replayed: the queue had the job already. Stale: it had none, and the
	// time for a first acceptance ended meanwhile.
	Replayed, Stale bool
}

// SubmitConfig configures the native submission service of one instance.
type SubmitConfig struct {
	Instance string
	// Pin returns the active configuration generation, as for ServerConfig.
	Pin func() SubmitGeneration
	// Find returns the record of a submission, nil without one.
	Find func(ctx context.Context, q queuewire.SubmissionQuery) (*queuewire.SubmissionRecord, error)
	// Claim is how long after its first dispatch a submission may be accepted
	// for the first time.
	Claim     time.Duration
	MaxActive int
	Total     time.Duration
	Now       func() time.Time
	Log       *slog.Logger
	// OnSubmit counts a finished submission by its result: accepted, replayed,
	// refused, conflict, stale, busy (too many, or the job under way), unknown or
	// error.
	OnSubmit func(result string, took time.Duration)
}

// SubmitGeneration is what one configuration generation decides about a
// submission.
type SubmitGeneration struct {
	Registry *Registry
	Open     func(ctx context.Context, s *Service) Submission
	// Retain is how long the record outlives the job, Idle the longest wait for
	// a part of the message.
	Retain, Idle time.Duration
	// Settle is how long a publication may still succeed after the call that
	// began it has gone without knowing.
	Settle        time.Duration
	MaxBytes      int64
	MaxRecipients int
	MaxLine       int
	Release       func()
}

// SubmitServer implements the native submission contract.
type SubmitServer struct {
	submissionv1.UnimplementedSubmissionServiceServer

	cfg SubmitConfig
	door

	started time.Time
	mu      sync.Mutex
	// jobs holds the submissions under way, and those whose last call ended
	// without knowing until its publication can no longer succeed.
	jobs map[string]submitted
}

type submitted struct {
	running bool
	open    time.Time
}

// NewSubmitServer returns a server for registration with a grpc.Server.
func NewSubmitServer(c SubmitConfig) *SubmitServer {
	return &SubmitServer{cfg: c, door: newDoor(c.MaxActive, c.Log), started: c.Now(), jobs: map[string]submitted{}}
}

// begin admits one call for a job at a time.
func (s *SubmitServer) begin(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.cfg.Now()

	maps.DeleteFunc(s.jobs, func(_ string, j submitted) bool { return !j.running && !now.Before(j.open) })

	j := s.jobs[id]
	if j.running {
		return false
	}

	j.running = true
	s.jobs[id] = j

	return true
}

// end closes a call; after one without a known outcome no other call's refusal
// is final for as long as settle.
func (s *SubmitServer) end(id string, known bool, settle time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()

	j := s.jobs[id]
	j.running = false

	if !known {
		j.open = s.cfg.Now().Add(settle)
	}

	s.jobs[id] = j
}

// settled reports that no earlier call for the job can still queue it, also
// none of the process before this one. The producer's clock says nothing about
// that: it may be ahead.
func (s *SubmitServer) settled(id string, settle time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.cfg.Now()

	return !now.Before(s.jobs[id].open) && now.Sub(s.started) >= settle
}

// maxAhead is how far a first dispatch may lie in this clock's future.
const maxAhead = 5 * time.Minute

type submitStream = grpc.ClientStreamingServer[submissionv1.SubmitRequest, submissionv1.SubmitResponse]

// Submit implements submissionv1.SubmissionServiceServer.
func (s *SubmitServer) Submit(stream submitStream) error {
	start, result := s.cfg.Now(), "error"

	defer func() { s.cfg.OnSubmit(result, s.cfg.Now().Sub(start)) }()

	g := s.cfg.Pin()
	defer g.Release()

	svc, err := s.login(stream.Context(), g.Registry, PermSubmit)
	if err != nil {
		return err
	}

	if !s.enter() {
		result = "busy"

		return status.Error(codes.ResourceExhausted, "too many active submissions")
	}

	defer s.leave()

	ctx, cancel := context.WithTimeout(stream.Context(), s.cfg.Total)
	defer cancel()

	in := &parts[*submissionv1.SubmitRequest]{ctx: ctx, stream: stream, idle: g.Idle}

	first, err := in.next()
	if err != nil {
		return err
	}

	b := first.GetBegin()
	if err := s.checkSubmit(b); err != nil {
		s.log.Warn("submission refused", "service", svc.ID, "job", printable(b.GetJob().GetId()), "cause", status.Convert(err).Message())

		return err
	}

	id := submissionOf(svc, b, g.Retain)

	if !s.begin(id.ID) {
		result = "busy"

		return status.Error(codes.Unavailable, "the job is under way; repeat it")
	}

	known := false
	defer func() { s.end(id.ID, known, g.Settle) }()

	out, err := s.submit(ctx, g, svc, b, id, in)
	known = !errors.Is(err, errOpen)

	if err != nil {
		if status.Code(err) == codes.Unavailable {
			result = "unknown"
		}

		return err
	}

	result = resultOf(out)
	s.log.Info("submission finished", "service", svc.ID, "job", b.GetJob().GetId(), "submission", id.ID, "result", result, "code", out.GetReply().GetCode(), "queue_id", out.GetQueueId())

	return stream.SendAndClose(out)
}

func resultOf(r *submissionv1.SubmitResponse) string {
	switch r.GetOutcome() {
	case submissionv1.Outcome_OUTCOME_ACCEPTED:
		if r.GetReplayed() {
			return "replayed"
		}

		return "accepted"
	case submissionv1.Outcome_OUTCOME_CONFLICT:
		return "conflict"
	case submissionv1.Outcome_OUTCOME_STALE:
		return "stale"
	default:
		return "refused"
	}
}

// errOpen ends a call whose publication could not be resolved, errUnsettled one
// that queued nothing while it is not sure of another, or of the queue.
var (
	errOpen      = status.Error(codes.Unavailable, "the outcome is not known; repeat the job")
	errUnsettled = status.Error(codes.Unavailable, "no final answer yet; repeat the job")
)

// submit answers one submission. An accepted one is answered from its record
// before anything else is asked, so that neither a rule, a quota nor the
// account's end refuses what is already queued.
func (s *SubmitServer) submit(ctx context.Context, g SubmitGeneration, svc *Service, b *submissionv1.Begin, id *queuewire.Submission, in *parts[*submissionv1.SubmitRequest]) (*submissionv1.SubmitResponse, error) {
	if out, err := s.recorded(ctx, id); out != nil || err != nil {
		return out, err
	}

	out, err := s.first(ctx, g, svc, b, id, in)
	if err != nil || out.GetOutcome() == submissionv1.Outcome_OUTCOME_ACCEPTED {
		return out, err
	}

	// Nothing was queued by this call. An earlier one may have been slower, here
	// or at another server of the same queue.
	if out, err := s.recorded(ctx, id); out != nil || err != nil {
		return out, err
	}

	if !s.settled(id.ID, g.Settle) {
		return nil, errUnsettled
	}

	return out, nil
}

// first runs a submission that has no record.
func (s *SubmitServer) first(ctx context.Context, g SubmitGeneration, svc *Service, b *submissionv1.Begin, id *queuewire.Submission, in *parts[*submissionv1.SubmitRequest]) (*submissionv1.SubmitResponse, error) {
	stale := &submissionv1.SubmitResponse{Outcome: submissionv1.Outcome_OUTCOME_STALE}

	switch {
	case s.cfg.Now().Sub(id.FirstDispatch) >= s.cfg.Claim:
		return stale, nil
	case b.GetLength() > uint64(g.MaxBytes): //nolint:gosec // a positive limit
		return refused(replyTooBig), nil
	case len(b.GetRecipients()) > g.MaxRecipients:
		return refused(replyTooManyRcpts), nil
	}

	sess := g.Open(ctx, svc)
	defer sess.Close()

	if out := admitted(sess.Admit(ctx, b, id)); out != nil {
		return out, nil
	}

	body := &content{piece: submitPiece(in, b), max: int64(b.GetLength()), line: g.MaxLine, sum: sha256.New()} //nolint:gosec // checked against the limit
	res := sess.Content(ctx, body)

	switch {
	case body.err != nil && !errors.Is(body.err, errContent):
		// The stream broke before its end: nothing was published.
		return nil, body.err
	case body.err != nil:
		return refused(replyContent), nil
	case !res.Known:
		return s.reconciled(ctx, id)
	case res.Stale:
		return stale, nil
	case res.Reply.Code/100 != 2:
		return refused(res.Reply), nil
	}

	return &submissionv1.SubmitResponse{Outcome: submissionv1.Outcome_OUTCOME_ACCEPTED, QueueId: res.QueueID, Replayed: res.Replayed}, nil
}

// reconciled answers a submission whose publication could not be resolved: by
// its record, or not at all.
func (s *SubmitServer) reconciled(ctx context.Context, id *queuewire.Submission) (*submissionv1.SubmitResponse, error) {
	if out, _ := s.recorded(ctx, id); out != nil {
		return out, nil
	}

	return nil, errOpen
}

var (
	replyTooBig       = smtp.Reply{Code: 552, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 3, Detail: 4}, Lines: []string{"Message size exceeds fixed limit"}}
	replyTooManyRcpts = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 5, Detail: 3}, Lines: []string{"Too many recipients"}}
)

var replyContent = smtp.Reply{Code: 554, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 6}, Lines: []string{"Message content refused"}}

func refused(rp smtp.Reply) *submissionv1.SubmitResponse {
	return &submissionv1.SubmitResponse{Outcome: submissionv1.Outcome_OUTCOME_REFUSED, Reply: submitReply(rp)}
}

func submitReply(rp smtp.Reply) *submissionv1.Reply {
	w := wireReply(rp)

	return &submissionv1.Reply{Code: w.GetCode(), Enhanced: w.GetEnhanced(), Text: w.GetText()}
}

// admitted turns an admission into a refusal of the whole submission, nil when
// every recipient was taken. A permanent refusal of one recipient is the
// answer before a temporary one: a repetition would not help.
func admitted(all smtp.Reply, rcpts []smtp.Reply) *submissionv1.SubmitResponse {
	if all.Code != 0 {
		return refused(all)
	}

	var (
		out   *submissionv1.SubmitResponse
		worst int
	)

	for i, rp := range rcpts {
		if rp.Code/100 == 2 {
			continue
		}

		if out == nil {
			out = refused(rp)
		}

		if rp.Code/100 > worst {
			worst, out.Reply = rp.Code/100, submitReply(rp)
		}

		out.Refused = append(out.Refused, &submissionv1.RefusedRecipient{Recipient: uint32(i), Reply: submitReply(rp)})
	}

	return out
}

// recorded answers a submission that has a record, nil for one without.
func (s *SubmitServer) recorded(ctx context.Context, id *queuewire.Submission) (*submissionv1.SubmitResponse, error) {
	r, err := s.cfg.Find(ctx, queuewire.SubmissionQuery{ID: id.ID})

	switch {
	case err != nil:
		s.log.Warn("submission record not available", "submission", id.ID, "error", err)

		return nil, errUnsettled
	case r == nil:
		return nil, nil //nolint:nilnil // no record is no answer
	case r.Binding != id.Binding:
		return &submissionv1.SubmitResponse{Outcome: submissionv1.Outcome_OUTCOME_CONFLICT}, nil
	default:
		return &submissionv1.SubmitResponse{Outcome: submissionv1.Outcome_OUTCOME_ACCEPTED, QueueId: r.QueueID, Replayed: true}, nil
	}
}

// submitPiece reads the announced number of octets.
func submitPiece(in *parts[*submissionv1.SubmitRequest], b *submissionv1.Begin) func(*content) ([]byte, bool, error) {
	return func(c *content) ([]byte, bool, error) {
		if uint64(c.n) == b.GetLength() { //nolint:gosec // a length
			return nil, true, c.matches(b.GetLength(), b.GetSha256())
		}

		m, err := in.next()
		if err != nil {
			return nil, false, err
		}

		v, ok := m.GetPart().(*submissionv1.SubmitRequest_Chunk)
		if !ok {
			return nil, false, status.Error(codes.InvalidArgument, "unexpected part")
		}

		return v.Chunk, false, nil
	}
}

// digest condenses values so that no two lists of them read the same.
type digest struct{ b []byte }

func (d *digest) add(v ...string) {
	for _, s := range v {
		d.b = binary.BigEndian.AppendUint64(d.b, uint64(len(s)))
		d.b = append(d.b, s...)
	}
}

func (d *digest) flags(v ...bool) {
	for _, f := range v {
		if f {
			d.b = append(d.b, 1)
		} else {
			d.b = append(d.b, 0)
		}
	}
}

func (d *digest) hex() string {
	h := sha256.Sum256(d.b)

	return hex.EncodeToString(h[:])
}

// jobID names a job of an account at this instance. The jobs of a service without
// jobs of its own stay the same when it gets another name.
func jobID(svc *Service, j *submissionv1.Job) string {
	var d digest

	d.add("switchpost.submission.v1", j.GetAccount(), j.GetId())

	if svc.OwnJobs {
		d.add(svc.ID)
	}

	return d.hex()
}

// submissionOf condenses what identifies and what binds a submission.
func submissionOf(svc *Service, b *submissionv1.Begin, retain time.Duration) *queuewire.Submission {
	var d digest

	first := time.UnixMilli(b.GetFirstDispatchMs()).UTC()

	d.add(first.Format(time.RFC3339Nano), b.GetReversePath(), b.GetRet(), b.GetEnvid(), string(b.GetSha256()))
	d.b = binary.BigEndian.AppendUint64(d.b, b.GetLength())
	d.flags(b.GetEightBit(), b.GetSmtputf8(), b.GetRequireTls())

	for _, r := range b.GetRecipients() {
		d.add(r.GetAddress(), r.GetNotify(), r.GetOrcpt())
	}

	// Jobs without it keep the binding they had before the field existed.
	if b.GetHold() != "" {
		d.add(b.GetHold())
	}

	return &queuewire.Submission{ID: jobID(svc, b.GetJob()), Binding: d.hex(), FirstDispatch: first, Retain: retain, Hold: b.GetHold()}
}

func (s *SubmitServer) checkJob(j *submissionv1.Job) error {
	switch {
	case j.GetInstance() != s.cfg.Instance:
		return status.Error(codes.FailedPrecondition, "another instance")
	case !queuewire.ValidAccount(j.GetAccount()) || !token.MatchString(j.GetId()):
		return status.Error(codes.InvalidArgument, "malformed job")
	default:
		return nil
	}
}

// checkSubmit refuses a submission nobody could repeat with success.
func (s *SubmitServer) checkSubmit(b *submissionv1.Begin) error {
	if b == nil {
		return status.Error(codes.InvalidArgument, "the stream does not start with begin")
	}

	if len(b.GetRequired()) > 0 {
		return status.Error(codes.FailedPrecondition, "a required feature is not supported")
	}

	if err := s.checkJob(b.GetJob()); err != nil {
		return err
	}

	first := b.GetFirstDispatchMs()

	switch {
	case first <= 0 || time.UnixMilli(first).After(s.cfg.Now().Add(maxAhead)):
		return status.Error(codes.InvalidArgument, "time of the first dispatch")
	case b.GetLength() == 0 || len(b.GetSha256()) != sha256.Size:
		return status.Error(codes.InvalidArgument, "length and checksum of the content")
	case len(b.GetRecipients()) == 0:
		return status.Error(codes.InvalidArgument, "no recipients")
	case !queuewire.ValidFutureRelease(b.GetHold()):
		return status.Error(codes.InvalidArgument, "request for a later release")
	case !validSubmitEnvelope(b):
		return status.Error(codes.InvalidArgument, "malformed envelope")
	}

	return nil
}

func validSubmitEnvelope(b *submissionv1.Begin) bool {
	utf8 := b.GetSmtputf8()

	return validReversePath(b.GetReversePath(), utf8) && queuewire.ValidDSN(b.GetRet(), b.GetEnvid()) &&
		!slices.ContainsFunc(b.GetRecipients(), func(r *submissionv1.Recipient) bool {
			return !validParams(r.GetNotify(), r.GetOrcpt()) || !validMailbox(r.GetAddress(), utf8)
		})
}

func validParams(notify, orcpt string) bool {
	return (notify == "" || smtp.ValidNotify(notify)) && (orcpt == "" || smtp.ValidORCPT(orcpt))
}

func validMailbox(v string, utf8 bool) bool {
	_, ok := Mailbox(v, utf8)

	return ok
}

var states = map[string]submissionv1.State{
	"deferred": submissionv1.State_STATE_DEFERRED, "delivered": submissionv1.State_STATE_DELIVERED, "relayed": submissionv1.State_STATE_RELAYED,
	"failed": submissionv1.State_STATE_FAILED, "uncertain": submissionv1.State_STATE_UNCERTAIN,
}

// Status implements submissionv1.SubmissionServiceServer. It needs the service
// only: the outcomes stay readable when the account has gone.
func (s *SubmitServer) Status(ctx context.Context, r *submissionv1.StatusRequest) (*submissionv1.StatusResponse, error) {
	g := s.cfg.Pin()
	defer g.Release()

	svc, err := s.login(ctx, g.Registry, PermSubmit)
	if err != nil {
		return nil, err
	}

	if err := s.checkJob(r.GetJob()); err != nil {
		return nil, err
	}

	if r.GetAfter() < 0 {
		return nil, status.Error(codes.InvalidArgument, "a number of 0 or more")
	}

	limit := queuewire.MaxSubmissionStatuses
	if l := r.GetLimit(); l > 0 && l < queuewire.MaxSubmissionStatuses {
		limit = int(l)
	}

	rec, err := s.cfg.Find(ctx, queuewire.SubmissionQuery{ID: jobID(svc, r.GetJob()), After: r.GetAfter(), Limit: limit})

	switch {
	case err != nil:
		s.log.Warn("submission record not available", "service", svc.ID, "error", err)

		return nil, status.Error(codes.Unavailable, "the queue does not answer")
	case rec == nil:
		return nil, status.Error(codes.NotFound, "no record of this job")
	}

	out := &submissionv1.StatusResponse{QueueId: rec.QueueID, Deliveries: uint32(rec.Deliveries), LastSeq: rec.Seq} //nolint:gosec // counts and positions

	for _, st := range rec.Statuses {
		w := &submissionv1.Status{Seq: st.Seq, Delivery: uint32(st.Recipient), State: states[strings.ToLower(st.State)], Code: uint32(st.Code), Enhanced: st.Enhanced, AtMs: st.At.UnixMilli()} //nolint:gosec // as above
		for _, o := range st.Origins {
			w.Recipients = append(w.Recipients, uint32(o)) //nolint:gosec // as above
		}

		out.Statuses = append(out.Statuses, w)
	}

	return out, nil
}
