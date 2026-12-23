//go:build unix

package manage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/generation"
	"github.com/croessner/switchpost/internal/timing"
)

// Control changes a role's configuration (M16.3; ARCHITECTURE "Operations, rollout
// and qualification"). SIGHUP and the management API share it, so candidates are
// judged, prepared and activated one at a time, and a refused or failed one leaves
// the active generation as it is.
//
// A candidate can be prepared first: it is compiled, judged and built, everything
// but served. A rollout prepares every role on every node and publishes only once
// all of them are ready. A rollback publishes an earlier candidate as a new
// generation; it takes back no delivery.
type Control[C any] struct {
	o    Loader[C]
	log  *slog.Logger
	work chan func()
	done chan struct{}

	mu sync.Mutex // guards what readers outside the loop see
	// id is the active generation, active what it was built from, revision its
	// settings.
	id       uint64
	active   C
	revision string
	past     []kept[C]
	history  []ConfigChange

	ready *prepared[C] // the loop's own
	// late are the generations whose drain time was reported as over.
	late map[uint64]bool
}

// Loader is a role's part of a change.
type Loader[C any] struct {
	// Load compiles the candidate on disk.
	Load func() (C, error)
	// Revision names a candidate's settings.
	Revision func(C) string
	// Judge compares a candidate with the active generation: what changes, what
	// needs a restart (which refuses it), and what the operator's own checks find.
	Judge func(ctx context.Context, c C) (ConfigPlan, error)
	// Build makes a candidate ready to serve as generation id. Publish switches to
	// it and must not fail; Drop frees one that is not published.
	Build func(ctx context.Context, c C, id uint64) (*Ready, error)
	// Changed learns of the outcome of every attempt to change the generation; nil
	// is told nothing.
	Changed func(id uint64, err error)
	// Trusts refuses a candidate from disk that the active one does not trust
	// (config.Generation.AllowsNext); nil trusts all. A rollback is not asked.
	Trusts func(active, next C) error
	// Bounds are the active candidate's, nil sets none; Draining lists the replaced
	// generations still in use, nil for a role that keeps none.
	Bounds   func(C) config.ReloadBounds
	Draining func() []generation.Draining
	Now      func() time.Time
}

// Bounds are those of a compiled configuration, none without one.
func Bounds(g *config.Generation) config.ReloadBounds {
	if g == nil {
		return config.ReloadBounds{}
	}

	return g.ReloadBounds()
}

// Ready is a built candidate.
type Ready struct{ Publish, Drop func() }

type kept[C any] struct {
	c        C
	revision string
}

type prepared[C any] struct {
	kept[C]

	plan  ConfigPlan
	base  uint64 // the generation it was judged against
	at    time.Time
	ready *Ready
}

const (
	// keepGenerations are the earlier candidates a rollback can return to.
	keepGenerations = 3
	// keepChanges bounds the history.
	keepChanges = 100
	// keepPrepared is how long a prepared candidate holds its resources.
	keepPrepared = time.Hour
	// watchDrain is how often replaced generations are looked at, waitDrain how
	// often a change that waits for one looks.
	watchDrain, waitDrain = time.Second, 50 * time.Millisecond
)

// NewControl starts at generation 1, built from active.
func NewControl[C any](o Loader[C], active C, log *slog.Logger) *Control[C] {
	if o.Now == nil {
		o.Now = time.Now
	}

	c := &Control[C]{o: o, log: log, work: make(chan func()), done: make(chan struct{}), id: 1, active: active, revision: o.Revision(active)}
	c.record(ConfigChange{Operation: "start", Outcome: "activated"})

	return c
}

// Run serves requests and signals until ctx ends, then drops what was prepared.
func (c *Control[C]) Run(ctx context.Context, signal <-chan struct{}) {
	defer close(c.done)
	defer c.drop()

	idle := time.NewTicker(time.Minute)
	defer idle.Stop()

	watch := time.NewTicker(watchDrain)
	defer watch.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-idle.C:
			if c.ready != nil && c.o.Now().Sub(c.ready.at) > keepPrepared {
				c.drop()
				c.log.Info("prepared configuration dropped, nobody published it")
			}
		case <-watch.C:
			c.watchDraining()
		case <-signal:
			_, _ = c.activate(ctx, "SIGHUP", "")
		case f := <-c.work:
			f()
		}
	}
}

// Generation is the active generation's number.
func (c *Control[C]) Generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.id
}

// Revision names the active settings.
func (c *Control[C]) Revision() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.revision
}

// Serving is both at one moment.
func (c *Control[C]) Serving() (generation uint64, revision string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.id, c.revision
}

// Active is the candidate the active generation was built from.
func (c *Control[C]) Active() C {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.active
}

// originKey carries who asks for a change and why.
type originKey struct{}

type origin struct{ by, reason string }

func withOrigin(ctx context.Context, by, reason string) context.Context {
	return context.WithValue(ctx, originKey{}, origin{by, reason})
}

// call runs f in the loop. One that changes something is waited for to its outcome
// once it was taken; a question gives up with its caller.
func (c *Control[C]) call(ctx context.Context, changes bool, f func(context.Context) (ConfigPlan, error)) (ConfigPlan, error) {
	ctx = context.WithValue(ctx, startKey{}, time.Now())

	type answer struct {
		plan ConfigPlan
		err  error
	}

	reply := make(chan answer, 1)
	busy := func(err error) (ConfigPlan, error) {
		return ConfigPlan{}, fmt.Errorf("%w: %w", ErrReloaderBusy, err)
	}

	select {
	case c.work <- func() { p, err := f(ctx); reply <- answer{p, err} }:
	case <-ctx.Done():
		return busy(ctx.Err())
	case <-c.done:
		return busy(errors.New("the role is stopping"))
	}

	if changes {
		a := <-reply

		return a.plan, a.err
	}

	select {
	case a := <-reply:
		return a.plan, a.err
	case <-ctx.Done():
		return busy(ctx.Err())
	}
}

// Check judges the candidate on disk and changes nothing.
func (c *Control[C]) Check(ctx context.Context) (ConfigPlan, error) {
	return c.call(ctx, false, func(ctx context.Context) (ConfigPlan, error) {
		_, plan, err := c.judged(ctx)

		return plan, err
	})
}

// Prepare builds the candidate on disk without serving it.
func (c *Control[C]) Prepare(ctx context.Context) (ConfigPlan, error) {
	return c.call(ctx, true, func(ctx context.Context) (ConfigPlan, error) {
		c.drop()

		p, err := c.prepare(ctx)
		if c.record(c.change(ctx, "prepare", p.plan, err)); err == nil {
			c.ready = p
		}

		return p.plan, err
	})
}

// Activate serves the candidate on disk if expected is still the active generation.
func (c *Control[C]) Activate(ctx context.Context, expected string) (ConfigPlan, error) {
	return c.call(ctx, true, func(ctx context.Context) (ConfigPlan, error) { return c.activate(ctx, "activate", expected) })
}

// Publish serves the prepared candidate, which has to be of revision.
func (c *Control[C]) Publish(ctx context.Context, expected, revision string) (ConfigPlan, error) {
	return c.call(ctx, true, func(ctx context.Context) (ConfigPlan, error) {
		p := c.ready
		if p == nil || p.revision != revision || p.base != c.id || expected != c.number() {
			return c.stale(ctx, "publish", revision)
		}

		// What was trusted when it was prepared may have expired since.
		if err := c.trusts(p.c); err != nil {
			c.outcome(c.change(ctx, "publish", p.plan, err), err)

			return p.plan, err
		}

		c.ready = nil

		return c.publish(ctx, "publish", p, c.left()), nil
	})
}

// Discard drops the prepared candidate, if any.
func (c *Control[C]) Discard(ctx context.Context) error {
	_, err := c.call(ctx, true, func(ctx context.Context) (ConfigPlan, error) {
		if c.ready != nil {
			c.record(c.change(ctx, "discard", c.ready.plan, nil))
			c.drop()
		}

		return ConfigPlan{}, nil
	})

	return err
}

// Rollback serves the candidate before the active one again, as a new generation.
func (c *Control[C]) Rollback(ctx context.Context, expected string) (ConfigPlan, error) {
	return c.call(ctx, true, func(ctx context.Context) (ConfigPlan, error) {
		plan := ConfigPlan{Generation: c.number(), Changed: []string{}, Restart: []string{}}

		if expected != plan.Generation {
			return c.stale(ctx, "rollback", "")
		}

		if len(c.past) == 0 {
			err := errors.New("no earlier configuration since the start")
			c.record(c.change(ctx, "rollback", plan, err))

			return plan, err
		}

		n := len(c.past) - 1

		p, err := c.build(ctx, c.past[n].c)
		if err != nil {
			c.outcome(c.change(ctx, "rollback", p.plan, err), err)

			return p.plan, err
		}

		// The one that is left is no earlier configuration to return to: another
		// rollback goes further back.
		return c.publish(ctx, "rollback", p, c.past[:n]), nil
	})
}

// Changes lists what happened to the configuration, newest first.
func (c *Control[C]) Changes() []ConfigChange {
	c.mu.Lock()
	defer c.mu.Unlock()

	out := make([]ConfigChange, 0, len(c.history))
	for i := len(c.history) - 1; i >= 0; i-- {
		out = append(out, c.history[i])
	}

	return out
}

func (c *Control[C]) number() string { return strconv.FormatUint(c.id, 10) }

// activate loads, judges, builds and publishes in one step.
func (c *Control[C]) activate(ctx context.Context, op, expected string) (ConfigPlan, error) {
	if expected != "" && expected != c.number() {
		return c.stale(ctx, op, "")
	}

	p, err := c.prepare(ctx)
	if err != nil {
		c.outcome(c.change(ctx, op, p.plan, err), err)

		return p.plan, err
	}

	c.drop()

	return c.publish(ctx, op, p, c.left()), nil
}

// stale refuses a request made against another state and records it.
func (c *Control[C]) stale(ctx context.Context, op, revision string) (ConfigPlan, error) {
	plan := ConfigPlan{Generation: c.number(), Revision: revision, Changed: []string{}, Restart: []string{}}
	c.record(c.change(ctx, op, plan, ErrStaleGeneration))

	return plan, ErrStaleGeneration
}

func (c *Control[C]) judged(ctx context.Context) (C, ConfigPlan, error) {
	n, err := c.o.Load()
	if err != nil {
		return n, ConfigPlan{Generation: c.number(), Changed: []string{}, Restart: []string{}}, err
	}

	plan, err := c.judge(ctx, n)
	if err == nil {
		err = c.trusts(n)
	}

	return n, plan, err
}

func (c *Control[C]) judge(ctx context.Context, n C) (ConfigPlan, error) {
	plan, err := c.o.Judge(ctx, n)
	plan.Generation, plan.Revision = c.number(), c.o.Revision(n)

	if plan.Changed == nil {
		plan.Changed = []string{}
	}

	if plan.Restart == nil {
		plan.Restart = []string{}
	}

	if err == nil && len(plan.Restart) > 0 {
		err = fmt.Errorf("changes need a restart: %s", strings.Join(plan.Restart, ", "))
	}

	return plan, err
}

// prepare always returns a value whose plan can be shown.
func (c *Control[C]) prepare(ctx context.Context) (*prepared[C], error) {
	ctx, cancel := c.within(ctx)
	defer cancel()

	n, err := c.o.Load()
	if err != nil {
		return &prepared[C]{plan: ConfigPlan{Generation: c.number(), Changed: []string{}, Restart: []string{}}}, err
	}

	if err := c.trusts(n); err != nil {
		return &prepared[C]{plan: ConfigPlan{Generation: c.number(), Revision: c.o.Revision(n), Changed: []string{}, Restart: []string{}}}, err
	}

	return c.build(ctx, n)
}

func (c *Control[C]) trusts(n C) error {
	if c.o.Trusts == nil {
		return nil
	}

	return c.o.Trusts(c.active, n)
}

// bounds are the active configuration's.
func (c *Control[C]) bounds() config.ReloadBounds {
	if c.o.Bounds == nil {
		return config.ReloadBounds{}
	}

	return c.o.Bounds(c.Active())
}

// Draining lists the replaced generations still in use, and which of them are over
// their time.
func (c *Control[C]) Draining() []DrainingGeneration {
	out := []DrainingGeneration{}

	if c.o.Draining == nil {
		return out
	}

	limit := c.bounds().Drain

	for _, g := range c.o.Draining() {
		out = append(out, DrainingGeneration{
			Generation: strconv.FormatUint(g.ID, 10), Since: g.Since.UTC(), Users: g.Users, Overdue: limit > 0 && time.Since(g.Since) > limit,
		})
	}

	return out
}

// watchDraining reports each generation whose time is over once.
func (c *Control[C]) watchDraining() {
	late := map[uint64]bool{}

	for _, g := range c.Draining() {
		id, _ := strconv.ParseUint(g.Generation, 10, 64)

		if late[id] = g.Overdue; g.Overdue && !c.late[id] {
			c.log.Warn("an earlier configuration is still in use after core.drain_timeout", "generation", g.Generation, "since", g.Since, "users", g.Users)
		}
	}

	c.late = late
}

// room waits until the next generation fits beside those in use.
func (c *Control[C]) room(ctx context.Context) error {
	limit := c.bounds().Generations
	if limit == 0 || c.o.Draining == nil {
		return nil
	}

	for {
		old := c.o.Draining()
		if len(old)+2 <= limit { // the active and the next one
			return nil
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: core.max_generations is %d, and generation %d still has %d users since %s", ErrReloaderBusy, limit, old[0].ID, old[0].Users, old[0].Since.UTC().Format(time.RFC3339))
		case <-time.After(waitDrain):
		}
	}
}

// within bounds a preparation by core.reload_timeout.
func (c *Control[C]) within(ctx context.Context) (context.Context, context.CancelFunc) {
	if limit := c.bounds().Reload; limit > 0 {
		return context.WithTimeout(ctx, limit)
	}

	return context.WithCancel(ctx)
}

// build prepares a candidate within core.reload_timeout, the wait for room
// included.
func (c *Control[C]) build(ctx context.Context, n C) (*prepared[C], error) {
	p := &prepared[C]{kept: kept[C]{n, c.o.Revision(n)}, base: c.id, at: c.o.Now()}

	ctx, cancel := c.within(ctx)
	defer cancel()

	var err error
	if p.plan, err = c.judge(ctx, n); err != nil {
		return p, err
	}

	if err := c.room(ctx); err != nil {
		return p, err
	}

	// A stop, or a request that expired meanwhile, activates nothing.
	if err := ctx.Err(); err != nil {
		return p, err
	}

	if p.ready, err = c.o.Build(ctx, n, c.id+1); err != nil {
		return p, err
	}

	if err := ctx.Err(); err != nil {
		p.ready.Drop()

		return p, err
	}

	return p, nil
}

// left are the earlier candidates once the active one is replaced.
func (c *Control[C]) left() []kept[C] {
	past := append(slices.Clip(c.past), kept[C]{c.active, c.revision})

	return past[max(len(past)-keepGenerations, 0):]
}

func (c *Control[C]) publish(ctx context.Context, op string, p *prepared[C], past []kept[C]) ConfigPlan {
	p.ready.Publish()

	c.mu.Lock()
	c.past = past
	c.id, c.active, c.revision = c.id+1, p.c, p.revision
	c.mu.Unlock()

	p.plan.Generation, p.plan.Activated = c.number(), true
	c.outcome(c.change(ctx, op, p.plan, nil), nil)

	return p.plan
}

func (c *Control[C]) drop() {
	if c.ready != nil {
		c.ready.ready.Drop()
		c.ready = nil
	}
}

// startKey carries when a change was asked for.
type startKey struct{}

func (c *Control[C]) change(ctx context.Context, op string, plan ConfigPlan, err error) ConfigChange {
	o, _ := ctx.Value(originKey{}).(origin)
	ch := ConfigChange{Operation: op, Revision: plan.Revision, By: o.by, Reason: o.reason, Outcome: map[bool]string{true: "activated", false: "ready"}[plan.Activated]}

	if op == "discard" {
		ch.Outcome = "dropped"
	}

	if err != nil {
		ch.Outcome, ch.Error = "refused", Bounded(err.Error())
	}

	if start, ok := ctx.Value(startKey{}).(time.Time); ok {
		timing.Observe(timing.Config, time.Since(start), op, ch.Outcome)
	}

	return ch
}

// outcome records an attempt to change the generation, logs it and tells the role.
func (c *Control[C]) outcome(ch ConfigChange, err error) {
	c.record(ch)

	if err != nil {
		c.log.Error("reload refused, keeping the active generation", "generation", c.id, "error", err)
	} else {
		c.log.Info("reload activated", "generation", c.id, "revision", ch.Revision, "operation", ch.Operation)
	}

	if c.o.Changed != nil {
		c.o.Changed(c.id, err)
	}
}

func (c *Control[C]) record(ch ConfigChange) {
	c.mu.Lock()
	defer c.mu.Unlock()

	ch.At, ch.Generation = c.o.Now().UTC(), strconv.FormatUint(c.id, 10)
	if ch.Revision == "" && ch.Operation == "start" {
		ch.Revision = c.revision
	}

	c.history = append(c.history, ch)
	c.history = c.history[max(len(c.history)-keepChanges, 0):]
}
