package luaapi

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Source is one script of a generation and the stages bound to it.
type Source struct {
	Name, Text, Digest string
	Stages             []string
}

// PoolConfig configures the workers of one instance and generation.
type PoolConfig struct {
	// OnRestart learns of each worker started in place of a lost one: how long it
	// took to start and prepare its sources, and whether it failed.
	OnRestart  func(took time.Duration, err error)
	Program    string // absolute path of switchpost-lua
	Instance   string
	Generation uint64
	Sources    []Source

	Processes, MaxWaiting int
	Memory                int64
	MaxIPC, MaxSource     int
	MaxCode               int // compiled octets per source (lua.max_code_bytes)
	CompileTimeout, Grace time.Duration
	MaxRestarts           int
	RestartWindow         time.Duration

	// JIT lets the workers compile hot loops to native code (lua.jit).
	JIT bool

	// Limits apply to every call; a binding may only lower them.
	CallStack, Registry int
}

// Lookups answers lookup.get for a call; the pool refuses a map the
// binding does not list before asking.
type Lookups func(ctx context.Context, mapName, key string) (status, value, code string)

// Failure classes the pool adds to the worker's.
const (
	FailOverload    = "overload"
	FailUnavailable = "unavailable"
)

// CallError is a failed invocation with a fixed class.
type CallError struct{ Class string }

func (e *CallError) Error() string { return "lua: call failed: " + e.Class }

// Pool runs calls on a bounded set of worker processes, one call per
// worker at a time (ARCHITECTURE "Isolation and failure contract").
type Pool struct {
	c       PoolConfig
	idle    chan *proc
	waiting chan struct{}

	mu        sync.Mutex
	closed    bool
	starting  int         // workers being started
	retry     *time.Timer // a scheduled refill
	retryWhen time.Time   // when it fires
	restarts  []time.Time
	procs     map[*proc]bool
	nextID    uint64
}

type proc struct {
	stop sync.Once // Close and a failed call may kill the same worker
	cmd  *exec.Cmd
	in   *os.File
	out  *os.File
	rd   *bufio.Reader
}

// NewPool starts and prepares every worker; any failure refuses the
// generation and leaves nothing running.
func NewPool(ctx context.Context, c PoolConfig) (*Pool, error) {
	p := &Pool{c: c, idle: make(chan *proc, c.Processes), waiting: make(chan struct{}, c.Processes+c.MaxWaiting), procs: map[*proc]bool{}}

	for range c.Processes {
		w, err := p.start(ctx)
		if err != nil {
			p.Close()

			return nil, err
		}

		p.idle <- w
	}

	return p, nil
}

func (p *Pool) start(ctx context.Context) (*proc, error) {
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}

	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()

		return nil, err
	}

	args := []string{
		"-memory", strconv.FormatInt(p.c.Memory, 10), "-max-ipc", strconv.Itoa(p.c.MaxIPC), "-max-source", strconv.Itoa(p.c.MaxSource),
		"-max-code", strconv.Itoa(cmp.Or(p.c.MaxCode, 1<<20)),
	}
	if p.c.JIT {
		args = append(args, "-jit")
	}

	//nolint:gosec // G204: the program is the configured worker path, the arguments are numbers.
	cmd := exec.Command(p.c.Program, args...)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.SysProcAttr = workerAttr()
	cmd.Stdin, cmd.Stdout = inR, outW
	// Diagnostics of the worker are fixed strings; it never sees mail.
	cmd.Stderr = nil

	err = cmd.Start()

	_ = inR.Close()
	_ = outW.Close()

	if err != nil {
		_ = inW.Close()
		_ = outR.Close()

		return nil, fmt.Errorf("lua: start worker: %w", err)
	}

	w := &proc{cmd: cmd, in: inW, out: outR, rd: bufio.NewReader(outR)}

	p.mu.Lock()
	p.procs[w] = true
	p.mu.Unlock()

	if err := p.prepare(ctx, w); err != nil {
		p.kill(w)

		return nil, err
	}

	return w, nil
}

// startAllowance is the time a new worker process has to come up, apart
// from lua.compile_timeout per source.
const startAllowance = 5 * time.Second

func (p *Pool) prepare(ctx context.Context, w *proc) error {
	dl := time.Now().Add(startAllowance)

	for _, s := range p.c.Sources {
		dl = dl.Add(p.c.CompileTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(dl) {
			dl = d
		}

		id := p.id()

		_ = w.in.SetWriteDeadline(dl)

		f := &Frame{Type: FramePrepare, ID: id, Instance: p.c.Instance, Generation: p.c.Generation, Digest: s.Digest, Name: s.Name, Source: s.Text, Stages: s.Stages}
		if err := WriteFrame(w.in, f, p.c.MaxIPC); err != nil {
			return fmt.Errorf("lua: prepare %s: %w", s.Name, err)
		}

		_ = w.out.SetReadDeadline(dl)

		r, err := ReadFrame(w.rd, p.c.MaxIPC)
		if err != nil {
			return fmt.Errorf("lua: prepare %s: worker unavailable", s.Name)
		}

		if r.Type != FramePrepared || r.ID != id || r.Digest != s.Digest {
			return fmt.Errorf("lua: prepare %s: protocol", s.Name)
		}

		if r.Error != "" {
			return fmt.Errorf("lua: prepare %s: %s", s.Name, r.Error)
		}
	}

	return nil
}

func (p *Pool) id() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.nextID++

	return p.nextID
}

// Call runs the binding's export with copies of the inputs and returns
// the decoded result and the time the worker spent on it. The deadline is
// the shorter of ctx and the binding's budget; waiting for a worker
// counts against the deadline but not in the returned time.
func (p *Pool) Call(ctx context.Context, b Binding, in map[string]any, lk Lookups) (any, time.Duration, error) {
	select {
	case p.waiting <- struct{}{}:
		defer func() { <-p.waiting }()
	default:
		return nil, 0, &CallError{Class: FailOverload}
	}

	if b.Timeout > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, time.Duration(b.Timeout)*time.Millisecond)
		defer cancel()
	}

	var w *proc

	select {
	case w = <-p.idle:
	case <-ctx.Done():
		return nil, 0, &CallError{Class: FailTimeout}
	}

	start := time.Now()
	res, kill, err := p.call(ctx, w, b, in, lk)
	spent := time.Since(start)

	if kill {
		// The worker may still run or speak out of turn: replace it.
		p.kill(w)
		p.refill()

		return nil, spent, err
	}

	p.idle <- w

	return res, spent, err
}

// call runs one exchange; kill reports a worker that missed the
// supervisor deadline or broke the protocol. A worker that reports its
// own timeout in time stays.
func (p *Pool) call(ctx context.Context, w *proc, b Binding, in map[string]any, lk Lookups) (any, bool, error) {
	dl, _ := ctx.Deadline()

	remaining := time.Until(dl).Milliseconds()
	if dl.IsZero() || remaining <= 0 {
		return nil, false, &CallError{Class: FailTimeout}
	}

	input, err := json.Marshal(Input{Ctx: in, Params: b.Params})
	if err != nil || int64(len(input)) > b.MaxInput {
		return nil, false, &CallError{Class: FailInput}
	}

	id := p.id()
	f := &Frame{
		Type: FrameCall, ID: id, Instance: p.c.Instance, Generation: p.c.Generation, Digest: b.Digest, Stage: b.Stage,
		DeadlineMs: remaining, Input: input,
		Limits: &CallLimits{MaxDepth: int(b.MaxDepth), MaxOutput: int(b.MaxOutput), MaxLookups: int(b.MaxLookup), CallStack: p.c.CallStack, Registry: p.c.Registry},
	}

	// The supervisor deadline, for reads and writes alike: the worker's
	// own deadline plus a grace.
	_ = w.in.SetWriteDeadline(dl.Add(p.c.Grace))
	_ = w.out.SetReadDeadline(dl.Add(p.c.Grace))

	if err := WriteFrame(w.in, f, p.c.MaxIPC); err != nil {
		if errors.Is(err, ErrFrameTooLarge) {
			return nil, false, &CallError{Class: FailInput}
		}

		return nil, true, writeFailure(err)
	}

	lookups, room := int64(0), b.MaxInput-int64(len(input))

	for {
		r, err := ReadFrame(w.rd, p.c.MaxIPC)

		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			return nil, true, &CallError{Class: FailTimeout}
		case err != nil, r.ID != id: // broken, stale or forged
			return nil, true, &CallError{Class: FailProtocol}
		}

		switch r.Type {
		case FrameLookup:
			// The role counts too: a worker cannot exceed the budget
			// by lying about its own count.
			if lookups++; lookups > b.MaxLookup {
				return nil, true, &CallError{Class: FailProtocol}
			}

			if err := p.answerLookup(ctx, w, b, r, lk, &room); err != nil {
				return nil, true, err
			}
		case FrameResult:
			res, err := result(b, r, dl, room)

			return res, false, err
		default:
			return nil, true, &CallError{Class: FailProtocol}
		}
	}
}

func writeFailure(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return &CallError{Class: FailTimeout}
	}

	return &CallError{Class: FailProtocol}
}

// answerLookup answers lookup.get for a map the binding lists; any other
// map gets not_granted without asking the role. room is what the input budget
// has left.
func (p *Pool) answerLookup(ctx context.Context, w *proc, b Binding, r *Frame, lk Lookups, room *int64) error {
	a := &Frame{Type: FrameLookupResult, ID: r.ID, Status: "error", Code: "not_granted"}
	if slices.Contains(b.Maps, r.Map) && lk != nil {
		var value string

		a.Status, value, a.Code = lk(ctx, r.Map, string(r.Key))
		a.Value = []byte(value)
	}

	// An answer beyond the input budget is not given, and the call fails.
	if *room -= int64(len(a.Value)); *room < 0 {
		a.Status, a.Value, a.Code = "error", nil, "input_budget"
	}

	if err := WriteFrame(w.in, a, p.c.MaxIPC); err != nil {
		return writeFailure(err)
	}

	return nil
}

// result decodes a worker's result within the output budget. One that comes after
// the deadline dl, if within the grace, or had more input than room is none.
func result(b Binding, r *Frame, dl time.Time, room int64) (any, error) {
	switch {
	case time.Now().After(dl):
		return nil, &CallError{Class: FailTimeout}
	case room < 0:
		return nil, &CallError{Class: FailInput}
	}

	switch r.Error {
	case "":
	case FailScript, FailTimeout, FailInput, FailOutput, FailUnknown:
		return nil, &CallError{Class: r.Error}
	default:
		// Only fixed classes reach logs.
		return nil, &CallError{Class: FailProtocol}
	}

	if len(r.Result) > int(b.MaxOutput) {
		return nil, &CallError{Class: FailOutput}
	}

	var v any

	d := json.NewDecoder(bytes.NewReader(r.Result))
	d.UseNumber()

	if d.Decode(&v) != nil {
		return nil, &CallError{Class: FailProtocol}
	}

	return v, nil
}

// refill starts workers for missing ones within the restart budget.
// When the budget is spent or a start fails, it tries again once the
// oldest restart leaves the window or after a back-off, so a pool that
// lost every worker recovers without a reload.
func (p *Pool) refill() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return
	}

	now := time.Now()
	p.restarts = slices.DeleteFunc(p.restarts, func(t time.Time) bool { return now.Sub(t) > p.c.RestartWindow })

	for len(p.procs)+p.starting < p.c.Processes {
		if len(p.restarts) >= p.c.MaxRestarts {
			if len(p.restarts) > 0 {
				p.retryAt(p.restarts[0].Add(p.c.RestartWindow).Sub(now) + time.Millisecond)
			}

			return
		}

		p.restarts = append(p.restarts, now)
		p.starting++

		go p.startOne()
	}
}

// retryAt schedules one refill; a pending later one is brought forward.
func (p *Pool) retryAt(d time.Duration) {
	at := time.Now().Add(d)
	if p.retry != nil {
		if !at.Before(p.retryWhen) || !p.retry.Stop() {
			return
		}
	}

	p.retryWhen = at
	p.retry = time.AfterFunc(d, func() {
		p.mu.Lock()
		p.retry = nil
		p.mu.Unlock()

		p.refill()
	})
}

// startBackoff is the wait after a failed start before the next try.
const startBackoff = time.Second

func (p *Pool) startOne() {
	ctx, cancel := context.WithTimeout(context.Background(), startAllowance+p.c.CompileTimeout*time.Duration(max(len(p.c.Sources), 1)))
	defer cancel()

	begin := time.Now()
	w, err := p.start(ctx)

	if p.c.OnRestart != nil {
		p.c.OnRestart(time.Since(begin), err)
	}

	p.mu.Lock()
	p.starting--
	closed := p.closed

	if err != nil && !closed {
		p.retryAt(startBackoff)
	}
	p.mu.Unlock()

	switch {
	case err != nil:
	case closed:
		p.kill(w)
	default:
		p.idle <- w
	}
}

func (p *Pool) kill(w *proc) {
	p.mu.Lock()
	delete(p.procs, w)
	p.mu.Unlock()

	w.stop.Do(func() {
		_ = w.cmd.Process.Kill()
		_ = w.in.Close()
		_ = w.out.Close()
		_ = w.cmd.Wait()
	})
}

// Live is the number of running or starting workers.
func (p *Pool) Live() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return len(p.procs) + p.starting
}

// Close stops every worker; running calls fail.
func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true

	if p.retry != nil {
		p.retry.Stop()
	}

	procs := make([]*proc, 0, len(p.procs))
	for w := range p.procs {
		procs = append(procs, w)
	}
	p.mu.Unlock()

	for _, w := range procs {
		p.kill(w)
	}
}
