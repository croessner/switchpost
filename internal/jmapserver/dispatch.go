package jmapserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/failpoint"
	"github.com/croessner/switchpost/internal/relay/submissionv1"
	"github.com/croessner/switchpost/internal/timing"
)

// dispatcher hands submissions to the native submission service of the instance
// and follows them until every delivery has ended. Several of them may share
// one database: a claim gives a submission to one.
type dispatcher struct {
	store    *store
	log      *slog.Logger
	instance string
	timeout  time.Duration
	api      func() submissionv1.SubmissionServiceClient
	// addresses are the current ones of an account, for the check of a delayed
	// submission.
	addresses func(ctx context.Context, account string) ([]string, error)
	retention time.Duration
	changed   func(account string)
	poll      time.Duration
}

const (
	// leaseMargin lies between the end of a call and the end of its claim.
	leaseMargin = 30 * time.Second
	// workers is the number of submissions one process works on at once beside
	// those of waiting clients.
	workers    = 16
	pollEvery  = time.Second
	contentRPC = 64 << 10
	maxStatus  = 4 << 20
)

func dial(endpoint string, tc *tls.Config) (*grpc.ClientConn, error) {
	return grpc.NewClient("dns:///"+endpoint,
		grpc.WithTransportCredentials(credentials.NewTLS(tc)), grpc.WithUserAgent("switchpost"),
		// The dispatcher alone decides about a repetition.
		grpc.WithDisableRetry(), grpc.WithDisableServiceConfig(), grpc.WithNoProxy(),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxStatus)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second}),
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff:           backoff.Config{BaseDelay: 250 * time.Millisecond, Multiplier: 1.6, Jitter: 0.2, MaxDelay: 3 * time.Second},
			MinConnectTimeout: 5 * time.Second,
		}),
	)
}

// lease is the time of a claim: longer than any call under it.
func (d *dispatcher) lease() time.Duration { return d.timeout + 2*leaseMargin }

// answer is the result of one handoff.
type answer int

const (
	accepted answer = iota
	refused         // for good
	postponed
	open     // no answer: the message may be queued
	lost     // the instance cannot say any more
	excluded // the call was refused before it could queue anything
)

var answerNames = map[answer]string{accepted: "accepted", refused: "refused", postponed: "postponed", open: "open", lost: "unknown", excluded: "not_admitted"}

// handoff submits the job once and records its answer in sub.
func (d *dispatcher) handoff(ctx context.Context, sub *submission, content []byte) answer {
	ctx, op := timing.Start(ctx, timing.JMAPHandoff)
	res, err := d.submit(ctx, sub, content)

	a := open

	switch {
	case err != nil:
		// These the service answers before it takes a job; everything else may
		// have come after.
		switch status.Code(err) {
		case codes.InvalidArgument, codes.FailedPrecondition, codes.Unauthenticated, codes.PermissionDenied:
			a = excluded
			sub.Outcome.Reply = "451 4.3.5 the submission instance does not admit the service"
		}

		d.log.Warn("handoff without a result", "account", sub.Account, "id", sub.ID, "attempt", sub.Attempts+1, "code", status.Code(err).String(), "cause", status.Convert(err).Message())
	case res.GetOutcome() == submissionv1.Outcome_OUTCOME_ACCEPTED:
		a = accepted
		sub.QueueID, sub.Outcome = res.GetQueueId(), outcome{}
	case res.GetOutcome() == submissionv1.Outcome_OUTCOME_REFUSED:
		a = refused
		if res.GetReply().GetCode()/100 == 4 {
			a = postponed
		}

		sub.Outcome = outcome{Reply: replyText(res.GetReply()), Refused: map[int]string{}}
		for _, r := range res.GetRefused() {
			sub.Outcome.Refused[int(r.GetRecipient())] = replyText(r.GetReply())
		}
	case res.GetOutcome() == submissionv1.Outcome_OUTCOME_STALE, res.GetOutcome() == submissionv1.Outcome_OUTCOME_CONFLICT:
		a, sub.Outcome = lost, outcome{Unknown: true}

		d.log.Error("the submission instance cannot say what became of a submission; it is not repeated", "account", sub.Account, "id", sub.ID, "outcome", res.GetOutcome().String())
	}

	op.End(answerNames[a])
	failpoint.Hit(failpoint.JMAPAfterHandoff)

	return a
}

func replyText(r *submissionv1.Reply) string {
	return strings.Join(strings.Fields(fmt.Sprintf("%d %s %s", r.GetCode(), r.GetEnhanced(), r.GetText())), " ")
}

func (d *dispatcher) job(sub *submission) *submissionv1.Job {
	return &submissionv1.Job{Instance: d.instance, Account: sub.Account, Id: sub.ID}
}

func (d *dispatcher) submit(ctx context.Context, sub *submission, content []byte) (*submissionv1.SubmitResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	o := sub.Object
	b := &submissionv1.Begin{
		Job: d.job(sub), FirstDispatchMs: sub.FirstDispatch.UnixMilli(), ReversePath: o.Envelope.MailFrom.Email,
		EightBit: o.EightBit, Smtputf8: o.SMTPUTF8, Length: uint64(len(content)), Sha256: o.SHA256, Hold: o.Hold,
	}

	for _, r := range o.Envelope.RcptTo {
		b.Recipients = append(b.Recipients, &submissionv1.Recipient{Address: r.Email})
	}

	st, err := d.api().Submit(ctx)
	if err != nil {
		return nil, err
	}

	err = st.Send(&submissionv1.SubmitRequest{Part: &submissionv1.SubmitRequest_Begin{Begin: b}})
	for rest := content; err == nil && len(rest) > 0; {
		n := min(len(rest), contentRPC)
		err = st.Send(&submissionv1.SubmitRequest{Part: &submissionv1.SubmitRequest_Chunk{Chunk: rest[:n]}})
		rest = rest[n:]
	}

	// An early answer ends the stream.
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}

	return st.CloseAndRecv()
}

// first hands over a new submission while its client waits. A refusal is the
// error of the creation, and the submission is gone. Any other answer leaves
// it, and the client has created it.
func (d *dispatcher) first(ctx context.Context, sub *submission, content []byte) error {
	a := d.handoff(ctx, sub, content)

	if a == refused || a == postponed || a == excluded {
		reply := sub.Outcome.Reply

		// If it is not known to be gone, a worker repeats the job later, and the
		// client must not send the message again.
		if err := retry(ctx, func() error { return d.store.drop(ctx, sub) }); err != nil {
			d.log.Warn("refused submission not removed", "account", sub.Account, "id", sub.ID, "error", err)

			return errUncertain
		}

		return refusal(a, sub, reply)
	}

	attempts := sub.Attempts

	err := retry(ctx, func() error {
		sub.Attempts = attempts

		return d.record(ctx, sub, a)
	})
	if err == nil {
		return nil
	}

	// The write may have come through before its answer was lost.
	if _, visible, lerr := d.store.row(ctx, sub.Account, sub.ID); lerr == nil && visible {
		return nil
	}

	// Its lease ends, and a worker asks the instance again. Until then the client
	// could not find what it created.
	d.log.Warn("result of a submission not recorded", "account", sub.Account, "id", sub.ID, "error", err)

	return errUncertain
}

// refusal is the SetError of a refused creation (RFC 8621 §7.5).
func refusal(a answer, sub *submission, reply string) *setError {
	if a != refused {
		return &setError{Type: setServerFail, Description: "refused for now: " + reply}
	}

	if len(sub.Outcome.Refused) > 0 {
		e := &setError{Type: setInvalidRecipients, Description: reply}

		for _, i := range sortedInts(sub.Outcome.Refused) {
			if i < len(sub.Object.Envelope.RcptTo) {
				e.InvalidRecipients = append(e.InvalidRecipients, sub.Object.Envelope.RcptTo[i].Email)
			}
		}

		return e
	}

	return &setError{Type: setForbiddenToSend, Description: reply}
}

// record writes what the answer means for a submission that stays.
func (d *dispatcher) record(ctx context.Context, sub *submission, a answer) error {
	wait, shown, c := 2*time.Second, true, callNone

	switch {
	case a == accepted:
		sub.Phase, sub.Attempts, sub.LastSeq = phaseTracking, 0, 0
	case a == lost, a == refused && !sub.Open, (a == postponed || a == excluded) && !sub.Open && sub.Late:
		sub.Phase, wait = phaseDone, d.retention

		// The instance looks for a job only after it has admitted the service.
		if a == excluded && sub.Doubt {
			sub.Outcome = outcome{Unknown: true}
		}
	default:
		// Until a known end the client sees a submission under way.
		sub.Outcome, sub.Attempts, shown = outcome{}, sub.Attempts+1, false
		wait = pause(sub.Attempts, 5*time.Second, 15*time.Minute)

		if a == open {
			c = callOpen
		} else if a == postponed && !sub.Open {
			c = callClosed
		}
	}

	if err := d.store.update(ctx, sub, wait, shown, c); err != nil {
		return err
	}

	d.changed(sub.Account)
	d.log.Info("submission handed over", "account", sub.Account, "id", sub.ID, "result", answerNames[a], "queue_id", sub.QueueID, "phase", sub.Phase)

	return nil
}

// pause doubles from first with every attempt up to most.
func pause(attempt int, first, most time.Duration) time.Duration {
	for ; attempt > 1 && first < most; attempt-- {
		first *= 2
	}

	return min(first, most)
}

// run works on due submissions until ctx ends, and returns when the last call
// has.
func (d *dispatcher) run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()

	free := make(chan struct{}, workers)
	tick := time.NewTicker(d.poll)

	defer tick.Stop()

	failed := false

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}

		room := workers - len(free)
		if room == 0 {
			continue
		}

		// The calls end before the lease, which starts later than this.
		deadline := time.Now().Add(d.lease() - leaseMargin)

		due, err := d.store.claim(ctx, randomID(""), d.lease(), room)
		if err != nil {
			if !failed && ctx.Err() == nil {
				d.log.Error("due submissions not read", "error", err)
			}

			failed = true

			continue
		}

		failed = false

		for _, sub := range due {
			free <- struct{}{}

			if sub.Phase == phaseSending && sub.FirstDispatch == nil {
				d.changed(sub.Account)
			}

			wg.Go(func() {
				defer func() { <-free }()

				// A stop lets a step end, which takes no longer than its lease.
				wctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
				defer cancel()

				if err := d.step(wctx, sub); err != nil {
					d.log.Warn("submission step failed", "account", sub.Account, "id", sub.ID, "phase", sub.Phase, "error", err)
				}
			})
		}
	}
}

// step does what is due for a claimed submission. After an error its lease ends
// and the step is repeated.
func (d *dispatcher) step(ctx context.Context, sub *submission) error {
	switch sub.Phase {
	case phaseSending:
		return d.send(ctx, sub)
	case phaseTracking:
		return d.track(ctx, sub)
	default:
		if err := d.store.expire(ctx, sub); err != nil {
			return err
		}

		d.changed(sub.Account)

		return nil
	}
}

func (d *dispatcher) send(ctx context.Context, sub *submission) error {
	if sub.FirstDispatch == nil {
		if ok, err := d.stillAllowed(ctx, sub); err != nil || !ok {
			return err
		}

		if err := d.store.dispatching(ctx, sub); err != nil {
			return err
		}
	}

	content, err := d.store.content(ctx, sub)
	if err != nil {
		return err
	}

	return d.record(ctx, sub, d.handoff(ctx, sub, content))
}

// stillAllowed checks before the first handoff of a delayed submission that the
// account still owns the addresses it comes from.
func (d *dispatcher) stillAllowed(ctx context.Context, sub *submission) (bool, error) {
	addrs, err := d.addresses(ctx, sub.Account)
	if err != nil {
		sub.Attempts++

		return false, errors.Join(err, d.store.update(ctx, sub, pause(sub.Attempts, 5*time.Second, 5*time.Minute), false, callNone))
	}

	allowed := map[string]bool{}
	for _, a := range addrs {
		allowed[addressKey(a)] = true
	}

	for _, a := range sub.Object.Originators {
		if !allowed[addressKey(a)] {
			sub.Phase, sub.Outcome = phaseDone, outcome{Reply: "550 5.7.1 the account may no longer send from its address"}

			d.log.Warn("delayed submission refused: an address is no longer the account's", "account", sub.Account, "id", sub.ID)

			return false, d.end(ctx, sub)
		}
	}

	return true, nil
}

func (d *dispatcher) end(ctx context.Context, sub *submission) error {
	if err := d.store.update(ctx, sub, d.retention, true, callNone); err != nil {
		return err
	}

	d.changed(sub.Account)

	return nil
}

var deliveredBy = map[submissionv1.State]string{
	submissionv1.State_STATE_DEFERRED: deliveredQueued, submissionv1.State_STATE_DELIVERED: deliveredYes, submissionv1.State_STATE_RELAYED: deliveredUnknown,
	submissionv1.State_STATE_FAILED: deliveredNo, submissionv1.State_STATE_UNCERTAIN: deliveredUnknown,
}

// track reads the outcomes since the last question.
func (d *dispatcher) track(ctx context.Context, sub *submission) error {
	changed := false

	for ctx.Err() == nil {
		r, err := d.api().Status(ctx, &submissionv1.StatusRequest{Job: d.job(sub), After: sub.LastSeq})

		if status.Code(err) == codes.NotFound {
			// The instance keeps a record for days after the end of the job.
			sub.Phase, sub.Outcome.Unknown = phaseDone, true

			return d.end(ctx, sub)
		}

		if err != nil {
			d.log.Warn("delivery status not available", "account", sub.Account, "id", sub.ID, "code", status.Code(err).String())

			break
		}

		sub.Outcome.Total = int(r.GetDeliveries())

		if len(r.GetStatuses()) == 0 {
			break
		}

		for _, s := range r.GetStatuses() {
			sub.Outcome.add(s)
			sub.LastSeq = max(sub.LastSeq, s.GetSeq())
		}

		changed = true
	}

	if sub.Outcome.ended() {
		sub.Phase = phaseDone

		return d.end(ctx, sub)
	}

	sub.Attempts++

	if err := d.store.update(ctx, sub, pause(sub.Attempts, 2*time.Second, 5*time.Minute), changed, callNone); err != nil {
		return err
	}

	if changed {
		d.changed(sub.Account)
	}

	return nil
}

func (o *outcome) add(s *submissionv1.Status) {
	if o.Deliveries == nil {
		o.Deliveries = map[int]delivery{}
	}

	v := delivery{State: deliveredBy[s.GetState()]}
	if v.State == "" {
		v.State = deliveredUnknown
	}

	for _, r := range s.GetRecipients() {
		v.Recipients = append(v.Recipients, int(r))
	}

	code, text := s.GetCode(), map[submissionv1.State]string{
		submissionv1.State_STATE_DEFERRED: "delivery is delayed", submissionv1.State_STATE_DELIVERED: "delivered", submissionv1.State_STATE_RELAYED: "taken by the next server",
		submissionv1.State_STATE_FAILED: "delivery failed", submissionv1.State_STATE_UNCERTAIN: "the outcome of the delivery is not known",
	}[s.GetState()]

	if code == 0 {
		code = map[submissionv1.State]uint32{submissionv1.State_STATE_FAILED: 550, submissionv1.State_STATE_DEFERRED: 451}[s.GetState()]
	}

	if code == 0 {
		code = 250
	}

	v.Reply = replyText(&submissionv1.Reply{Code: code, Enhanced: s.GetEnhanced(), Text: text})
	o.Deliveries[int(s.GetDelivery())] = v
}
