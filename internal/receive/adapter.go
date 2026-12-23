package receive

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/timing"
	"github.com/croessner/switchpost/smtp"
)

// stageBudget bounds every external call of one stage, including waits
// and retries; an exhausted budget is a temporary failure, never a
// permit (ARCHITECTURE "Rule evaluation per stage").
var stageBudget = 30 * time.Second // a variable only so tests can shorten it

// external is one external stage entry: a Policy Service, Nauthilus
// policy, Milter, MTA hook or Lua binding (M3.3). It decides only; the
// stage maps its result to a reply.
type external interface {
	// kind names the adapter type for logs and metrics.
	kind() string
	// needsContent reports whether the entry reads the message; such an
	// entry makes receive spool the content before cleanup sees it.
	needsContent() bool
	// call asks the adapter. The result is continue, permit, reject,
	// defer, defer_if_permit, defer_if_reject or disconnect; an error is
	// a failure the entry's on_error maps.
	call(ctx context.Context, req extRequest) (extResult, error)
}

// extRequest is what an adapter may see of a stage call.
type extRequest struct {
	stage  string
	facts  stageFacts
	rcpt   string // the RCPT being decided, RCPT stage only
	target string // its effective address after canonical rewriting
	// destination is final or relay at the relay and RCPT stages.
	destination string
	sender      string   // the sender a MAIL FROM rule decides
	options     []string // its MAIL parameters, upper case
	mechanisms  []string // the AUTH mechanisms offered so far, auth_capabilities only
	reason      string   // reset_reason or close_reason
	// authAccount and authMech are the login an inbound.auth call
	// decides, before the session takes it on.
	authAccount, authMech string
	// uncharged: the call does not spend the message's Lua budget (the end-of-headers re-run after header changes).
	uncharged bool
	content   io.ReaderAt // the spooled message, content stages only
	size      int64       // its length
	observe   bool        // an observed inline entry: its changes are dropped
	// chunk and offset are the content piece inbound.body_chunk inspects
	// and its position in the message (M4.4 WP-3c).
	chunk  []byte
	offset int64
	// native is the handoff a submission.handoff call decides.
	native *nativeCall
}

// nativeCall is a handoff before its admission.
type nativeCall struct {
	service, sender, kind string
	rcpts                 []string
}

// extResult is an adapter's decision. SwitchPost owns the reply code,
// enhanced code and text (ARCHITECTURE "SMTP reject footers and soft
// bounce"), so an adapter decides only the action.
type extResult struct {
	action string
	// decision is the policy service's own record of the decision, for the log.
	decision []any
	// mechanisms is a Lua restrict result at auth_capabilities.
	mechanisms []string
}

// errContinue marks an adapter failure whose own contract continues the
// list, such as an MTA hook subscription with onFailure continue.
var errContinue = errors.New("failure accepted")

// extEntry binds an adapter into a stage list.
type extEntry struct {
	ext external
	// onError is defer (the default) or continue; continue is only for
	// entries whose failure the operator accepted.
	onError string
	// overrides maps an adapter result to another, such as a Policy
	// Service OK to continue (smtpd.overrides).
	overrides map[string]string
	// defaults maps an adapter result that no override names, such as
	// a Nauthilus PERMIT to continue.
	defaults map[string]string
}

// inline reports whether an observed entry runs in the session instead
// of the observation queue: a Milter dialogue is session state.
func (e *extEntry) inline() bool {
	i, ok := e.ext.(interface{ inline() bool })

	return ok && i.inline()
}

// budget is the external-call budget of one stage decision (one RCPT at
// RCPT). Time spent in observed inline entries is credited back, so an
// observed filter never shortens the enforced entries' budget.
type budget struct{ deadline time.Time }

func newBudget(d time.Duration) *budget { return &budget{deadline: time.Now().Add(d)} }

type budgetKey struct{}

// withBudget gives every external call of one list the same budget.
func (r *rules) withBudget(ctx context.Context, stage string) context.Context {
	return context.WithValue(ctx, budgetKey{}, newBudget(r.limit(stage)))
}

// budgetOf is the list's budget, or a new one outside a list.
func (r *rules) budgetOf(ctx context.Context, stage string) *budget {
	if b, ok := ctx.Value(budgetKey{}).(*budget); ok {
		return b
	}

	return newBudget(r.limit(stage))
}

// listBound ends a lookup of a list with the list's budget; outside a list
// the lookup keeps its own time.
func listBound(ctx context.Context) (context.Context, context.CancelFunc) {
	if b, ok := ctx.Value(budgetKey{}).(*budget); ok {
		return b.within(ctx)
	}

	return ctx, func() {}
}

// limit is the time of the external calls of one stage: smtpd.stage, or
// smtpd.end_of_message after the content.
func (r *rules) limit(stage string) time.Duration {
	d := r.stageTime
	if stage == "end_of_message" {
		d = r.messageTime
	}

	if d <= 0 {
		return stageBudget
	}

	return d
}

// within gives an enforced call or lookup the rest of the budget.
func (b *budget) within(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithDeadline(parent, b.deadline)
}

// observeInline runs an observed inline entry on the session context
// with its own budget, credits the time to b and only logs the result or
// failure (ARCHITECTURE "Time limits per Milter connection").
func (e *extEntry) observeInline(ctx context.Context, b *budget, log *slog.Logger, id string, req extRequest) {
	req.observe = true

	start := time.Now()

	ctx, cancel := context.WithTimeout(ctx, stageBudget)
	defer func() {
		cancel()

		b.deadline = b.deadline.Add(time.Since(start))
	}()

	res, err := e.ext.call(ctx, req)

	// A body chunk is logged only when it would have decided: a long
	// message would log every piece.
	quiet := req.stage == "body_chunk" && (errors.Is(err, errLuaBudget) || err == nil && res.action == "continue")

	switch {
	case quiet:
		return
	case err != nil:
		log.Info("stage entry observed", "stage", req.stage, "rule", id, "kind", e.ext.kind(), "error", err)

		return
	}

	log.Info("stage entry observed", append([]any{"stage", req.stage, "rule", id, "kind", e.ext.kind(), "intended", res.action}, res.decision...)...)
}

// ref names the configured filter, hook, policy or script behind the entry.
func (e *extEntry) ref() string {
	if n, ok := e.ext.(interface{ ref() string }); ok {
		return n.ref()
	}

	return ""
}

// run calls an enforced entry within the stage budget and maps failures.
func (e *extEntry) run(ctx context.Context, log *slog.Logger, id string, req extRequest) extResult {
	ctx, op := timing.Start(ctx, timing.Policy, req.stage, e.ext.kind())

	res, err := e.ext.call(ctx, req)
	if err != nil {
		op.End("failed")
	} else {
		op.End(res.action)
	}

	switch {
	case err != nil && (e.onError == "continue" || errors.Is(err, errContinue)):
		log.Warn("stage entry failed, continuing", "stage", req.stage, "rule", id, "kind", e.ext.kind(), "ref", e.ref(), "action", "continue", "error", err)

		return extResult{action: "continue"}
	case err != nil:
		log.Warn("stage entry failed", "stage", req.stage, "rule", id, "kind", e.ext.kind(), "ref", e.ref(), "action", "defer", "error", err)

		return extResult{action: "defer"}
	}

	if len(res.decision) > 0 {
		log.Info("policy decision", append([]any{"stage", req.stage, "rule", id, "ref", e.ref(), "result", res.action}, res.decision...)...)
	}

	if o, ok := e.overrides[res.action]; ok {
		res.action = o
	} else if d, ok := e.defaults[res.action]; ok {
		res.action = d
	}

	switch res.action {
	case "continue", "permit", "reject", "defer", "defer_if_permit", "defer_if_reject", "disconnect":
		return res
	case "error":
		// Only a Lua RCPT entry answers it, with rcpt.lookup_unavailable.
		if req.stage == "rcpt" {
			return res
		}

		log.Warn("stage entry answered an unknown action", "stage", req.stage, "rule", id, "kind", e.ext.kind())

		return extResult{action: "defer"}
	default:
		log.Warn("stage entry answered an unknown action", "stage", req.stage, "rule", id, "kind", e.ext.kind())

		return extResult{action: "defer"}
	}
}

// observer runs observed external calls on a bounded queue apart from
// the message path: a full queue drops the call and counts it, and no
// result ever reaches a reply, route or deadline. Closing cancels the
// running calls and drops the queued ones, so a generation's adapters
// close only after their observers stopped.
type observer struct {
	mu      sync.Mutex
	closed  bool
	jobs    chan func(context.Context)
	ctx     context.Context
	stop    context.CancelFunc
	dropped atomic.Int64
	done    sync.WaitGroup
}

// observeQueue and observeWorkers bound the observation work of one
// generation.
const (
	observeQueue   = 256
	observeWorkers = 4
)

func newObserver() *observer {
	ctx, stop := context.WithCancel(context.Background())
	o := &observer{jobs: make(chan func(context.Context), observeQueue), ctx: ctx, stop: stop}

	for range observeWorkers {
		o.done.Go(func() {
			for f := range o.jobs {
				if o.ctx.Err() != nil {
					o.dropped.Add(1)

					continue
				}

				f(o.ctx)
			}
		})
	}

	return o
}

// submit queues f, or drops it when the queue is full or closed.
func (o *observer) submit(f func(context.Context)) bool {
	o.mu.Lock()
	defer o.mu.Unlock()

	if o.closed {
		o.dropped.Add(1)

		return false
	}

	select {
	case o.jobs <- f:
		return true
	default:
		o.dropped.Add(1)

		return false
	}
}

// close cancels running calls, drops queued ones and waits for the
// workers; it is safe to call more than once.
func (o *observer) close() {
	o.mu.Lock()
	if !o.closed {
		o.closed = true
		o.stop()
		close(o.jobs)
	}
	o.mu.Unlock()

	o.done.Wait()
}

// observe queues an observed external call with its own budget; the
// request is copied, and content is never handed to observation.
func (o *observer) observe(log *slog.Logger, id string, e *extEntry, req extRequest) {
	req.content, req.size = nil, 0
	req.facts.stage = nil // never pin the session from the queue

	if !o.submit(func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, stageBudget)
		defer cancel()

		res := e.run(ctx, log, id, req)
		log.Info("stage entry observed", "stage", req.stage, "rule", id, "kind", e.ext.kind(), "intended", res.action)
	}) {
		log.Warn("observation call dropped", "stage", req.stage, "rule", id, "kind", e.ext.kind())
	}
}

// condDefer carries DEFER_IF_PERMIT and DEFER_IF_REJECT through a list:
// they continue, and turn a later permit or reject, explicit or by
// default, into defer (Postfix access(5)).
type condDefer struct{ ifPermit, ifReject bool }

// note records a conditional result and reports whether it was one.
func (d *condDefer) note(action string) bool {
	switch action {
	case "defer_if_permit":
		d.ifPermit = true
	case "defer_if_reject":
		d.ifReject = true
	default:
		return false
	}

	return true
}

// reply applies the recorded conditions to what a MAIL list answers after
// its last permit.
func (d *condDefer) reply(rp smtp.Reply) smtp.Reply {
	if rp.Code == 0 && d.ifPermit || rp.Code/100 == 5 && d.ifReject {
		return replySenderDefer
	}

	return rp
}

// final applies the recorded conditions to a terminal result. A DNS
// check's refusal is a reject too, whatever its disposition.
func (d *condDefer) final(action string) string {
	reject := action == "reject" || strings.HasPrefix(action, "unknown_")
	if (action == "permit" && d.ifPermit) || (reject && d.ifReject) {
		return "defer"
	}

	return action
}
