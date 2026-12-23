//go:build unix

package manage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/generation"
)

// desk is a role whose configuration is one word.
type desk struct {
	disk    string
	loadErr error
	serving string
	open    map[string]int // built and not dropped
	now     time.Time
}

func newDesk() (*desk, *Control[string]) {
	d := &desk{disk: "one", serving: "one", open: map[string]int{}, now: time.Unix(1_700_000_000, 0)}

	return d, NewControl(Loader[string]{
		Load:     func() (string, error) { return d.disk, d.loadErr },
		Revision: func(c string) string { return "rev-" + c },
		Judge: func(_ context.Context, c string) (ConfigPlan, error) {
			p := ConfigPlan{Changed: []string{d.serving + ">" + c}}
			if strings.HasPrefix(c, "restart") {
				p.Restart = []string{"port"}
			}

			return p, nil
		},
		Build: func(_ context.Context, c string, _ uint64) (*Ready, error) {
			if strings.HasPrefix(c, "broken") {
				return nil, errors.New("cannot build")
			}

			d.open[c]++

			return &Ready{Publish: func() { d.serving = c }, Drop: func() { d.open[c]-- }}, nil
		},
		Now: func() time.Time { return d.now },
	}, "one", slog.New(slog.DiscardHandler))
}

// TestControl (M16.3): a candidate is judged, prepared and published in steps or
// at once, a refused one changes nothing, a rollback goes back step by step, and
// the history tells all of it.
func TestControl(t *testing.T) {
	d, c := newDesk()
	ctx, stop := context.WithCancel(t.Context())
	signal := make(chan struct{})

	go c.Run(ctx, signal)

	expect := func(what, serving string, id uint64, err error, want string) {
		t.Helper()
		d.expect(t, c, what, serving, id, err, want)
	}

	asked := withOrigin(ctx, "uid 7", "because")

	d.disk = "two"
	p, err := c.Check(ctx)
	expect("check", "one", 1, err, "")

	if p.Revision != "rev-two" || p.Generation != "1" || len(p.Changed) != 1 || p.Activated {
		t.Errorf("plan %+v", p)
	}

	_, err = c.Prepare(asked)
	expect("prepare", "one", 1, err, "")
	_, err = c.Publish(ctx, "1", "rev-other")
	expect("publish another revision", "one", 1, err, ErrStaleGeneration.Error())
	_, err = c.Publish(ctx, "2", "rev-two")
	expect("publish on another generation", "one", 1, err, ErrStaleGeneration.Error())

	d.disk = "three" // what is on disk by now does not matter
	p, err = c.Publish(asked, "1", "rev-two")
	expect("publish", "two", 2, err, "")

	if !p.Activated || p.Generation != "2" {
		t.Errorf("published %+v", p)
	}

	_, err = c.Publish(ctx, "2", "rev-two")
	expect("publish twice", "two", 2, err, ErrStaleGeneration.Error())

	_, err = c.Activate(ctx, "1")
	expect("activate on an old generation", "two", 2, err, ErrStaleGeneration.Error())
	_, err = c.Activate(ctx, "2")
	expect("activate", "three", 3, err, "")

	d.disk = "restart"
	p, err = c.Activate(ctx, "3")
	expect("a change that needs a restart", "three", 3, err, "changes need a restart: port")

	if len(p.Restart) != 1 {
		t.Errorf("plan %+v", p)
	}

	d.disk = "broken"
	_, err = c.Prepare(ctx)
	expect("one that cannot be built", "three", 3, err, "cannot build")

	// SIGHUP takes the same way.
	d.disk = "four"

	signal <- struct{}{}

	_, err = c.Rollback(ctx, "9")
	expect("rollback of another generation", "four", 4, err, ErrStaleGeneration.Error())
	_, err = c.Rollback(asked, "4")
	expect("rollback", "three", 5, err, "")
	_, err = c.Rollback(ctx, "5")
	expect("further back", "two", 6, err, "")
	_, err = c.Rollback(ctx, "6")
	expect("to the start", "one", 7, err, "")
	_, err = c.Rollback(ctx, "7")
	expect("before the start", "one", 7, err, "no earlier configuration")

	checkDiscard(t, d, c)
	stop()
	<-c.done

	if d.open["five"] != 0 {
		t.Error("a prepared candidate outlives the role")
	}

	if _, err := c.Check(t.Context()); !errors.Is(err, ErrReloaderBusy) {
		t.Errorf("after the end: %v", err)
	}

	checkChanges(t, c)
}

func (d *desk) expect(t *testing.T, c *Control[string], what, serving string, id uint64, err error, want string) {
	t.Helper()

	if got := fmt.Sprint(err); err == nil && want != "" || err != nil && (want == "" || !strings.Contains(got, want)) {
		t.Errorf("%s: %v, want %q", what, err, want)
	}

	if d.serving != serving || c.Generation() != id || c.Revision() != "rev-"+serving {
		t.Errorf("%s: serving %s as generation %d of %s", what, d.serving, c.Generation(), c.Revision())
	}
}

// checkDiscard drops a prepared candidate and leaves another one for the end.
func checkDiscard(t *testing.T, d *desk, c *Control[string]) {
	t.Helper()

	ctx := t.Context()
	d.disk = "five"
	_, err := c.Prepare(ctx)
	d.expect(t, c, "prepare again", "one", 7, err, "")

	if err := c.Discard(ctx); err != nil || d.open["five"] != 0 {
		t.Errorf("discard: %v, %d open", err, d.open["five"])
	}

	if _, err = c.Prepare(ctx); err != nil {
		t.Error(err)
	}
}

func checkChanges(t *testing.T, c *Control[string]) {
	t.Helper()

	var ops []string
	for _, h := range c.Changes() {
		ops = append(ops, h.Operation+":"+h.Outcome+":"+h.Generation)
	}

	want := "prepare:ready:7 discard:dropped:7 prepare:ready:7 rollback:refused:7 rollback:activated:7 rollback:activated:6 rollback:activated:5 rollback:refused:4 SIGHUP:activated:4 prepare:refused:3 activate:refused:3 activate:activated:3 activate:refused:2 publish:refused:2 publish:activated:2 publish:refused:1 publish:refused:1 prepare:ready:1 start:activated:1"
	if got := strings.Join(ops, " "); got != want {
		t.Errorf("history\n%s\nwant\n%s", got, want)
	}

	if h := c.Changes()[len(ops)-5]; h.By != "uid 7" || h.Reason != "because" || h.Revision != "rev-two" || h.At.IsZero() {
		t.Errorf("entry %+v", h)
	}
}

// TestControlWaits: a check gives up with its caller while a candidate loads, and
// a stale activation is refused before anything is read.
func TestControlWaits(t *testing.T) {
	loads, release := make(chan struct{}, 4), make(chan struct{})
	c := NewControl(Loader[string]{
		Load:     func() (string, error) { loads <- struct{}{}; <-release; return "", errors.New("synthetic candidate") },
		Revision: func(string) string { return "" },
	}, "", slog.New(slog.DiscardHandler))

	ctx, stop := context.WithCancel(t.Context())
	defer stop()

	go c.Run(ctx, nil)

	short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()

	if _, err := c.Check(short); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrReloaderBusy) {
		t.Errorf("check while the candidate loads: %v", err)
	}

	<-loads
	close(release)

	if _, err := c.Activate(t.Context(), "7"); !errors.Is(err, ErrStaleGeneration) || len(loads) != 0 {
		t.Errorf("stale activation: %v, %d loads", err, len(loads))
	}

	if _, err := c.Activate(t.Context(), "1"); err == nil || !strings.Contains(err.Error(), "synthetic candidate") {
		t.Errorf("activation: %v", err)
	}
}

// TestControlCancelled: a request that ends while its candidate is built activates
// nothing and leaves nothing open.
func TestControlCancelled(t *testing.T) {
	d, c := newDesk()
	ctx, cancel := context.WithCancel(t.Context())
	build := c.o.Build
	c.o.Build = func(ctx context.Context, s string, id uint64) (*Ready, error) {
		cancel()

		return build(ctx, s, id)
	}

	go c.Run(t.Context(), nil)

	d.disk = "two"

	if _, err := c.Activate(ctx, "1"); !errors.Is(err, context.Canceled) || d.serving != "one" || d.open["two"] != 0 {
		t.Errorf("activation after the request ended: %v, serving %s, %d open", err, d.serving, d.open["two"])
	}
}

// TestControlTrust (M16.3): a candidate the active configuration does not trust is
// neither prepared nor activated, a check says so, and a rollback is not asked.
func TestControlTrust(t *testing.T) {
	d, c := newDesk()
	c.o.Trusts = func(active, next string) error {
		if active == "one" && next == "two" {
			return nil
		}

		return errors.New("not signed for " + active)
	}

	ctx, stop := context.WithCancel(t.Context())
	defer stop()

	go c.Run(ctx, nil)

	d.disk = "two"
	_, err := c.Activate(ctx, "1")
	d.expect(t, c, "trusted", "two", 2, err, "")

	d.disk = "three"

	for what, f := range map[string]func() (ConfigPlan, error){
		"check": func() (ConfigPlan, error) { return c.Check(ctx) }, "prepare": func() (ConfigPlan, error) { return c.Prepare(ctx) },
		"activate": func() (ConfigPlan, error) { return c.Activate(ctx, "2") },
	} {
		p, err := f()
		d.expect(t, c, what, "two", 2, err, "not signed for two")

		if p.Revision != "rev-three" {
			t.Errorf("%s: plan %+v", what, p)
		}
	}

	_, err = c.Rollback(ctx, "2")
	d.expect(t, c, "rollback", "one", 3, err, "")
}

// TestControlExpired (M16.3): what was trusted when it was prepared is not published
// once it no longer is, and stays refused.
func TestControlExpired(t *testing.T) {
	d, c := newDesk()

	var expired atomic.Bool

	c.o.Trusts = func(string, string) error {
		if expired.Load() {
			return errors.New("the manifest expired")
		}

		return nil
	}

	ctx, stop := context.WithCancel(t.Context())
	defer stop()

	go c.Run(ctx, nil)

	d.disk = "two"
	_, err := c.Prepare(ctx)
	d.expect(t, c, "prepare", "one", 1, err, "")
	expired.Store(true)

	_, err = c.Publish(ctx, "1", "rev-two")
	d.expect(t, c, "publish", "one", 1, err, "expired")

	if id, rev := c.Serving(); id != 1 || rev != "rev-one" {
		t.Errorf("serving %d %s", id, rev)
	}
}

// TestControlBounds (M18): a change waits for room among the generations in use and
// is refused with the reason once its time is over; what serves on beyond the
// drain time is shown and reported once.
func TestControlBounds(t *testing.T) {
	d, c := newDesk()

	var (
		mu   sync.Mutex
		old  []generation.Draining
		logs bytes.Buffer
	)

	inUse := func(list ...generation.Draining) {
		mu.Lock()
		defer mu.Unlock()

		old = list
	}

	c.log = slog.New(slog.NewTextHandler(&logs, nil))
	c.o.Bounds = func(string) config.ReloadBounds {
		return config.ReloadBounds{Generations: 3, Reload: 200 * time.Millisecond, Drain: time.Minute}
	}
	c.o.Draining = func() []generation.Draining {
		mu.Lock()
		defer mu.Unlock()

		return old
	}

	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() { c.Run(ctx, nil); close(done) }()

	d.disk = "two"

	inUse(generation.Draining{ID: 1, Since: time.Now(), Users: 2})

	if _, err := c.Activate(t.Context(), "1"); err != nil {
		t.Fatalf("with room for one more: %v", err)
	}

	d.disk = "three"

	inUse(generation.Draining{ID: 1, Since: time.Now().Add(-time.Hour), Users: 2}, generation.Draining{ID: 2, Since: time.Now(), Users: 1})

	if _, err := c.Activate(t.Context(), "2"); !errors.Is(err, ErrReloaderBusy) || !strings.Contains(err.Error(), "generation 1 still has 2 users") || d.serving != "two" || d.open["three"] != 0 {
		t.Errorf("without room: %v, serving %s", err, d.serving)
	}

	if got := c.Draining(); len(got) != 2 || !got[0].Overdue || got[1].Overdue || got[0].Generation != "1" || got[0].Users != 2 {
		t.Errorf("draining %+v", got)
	}

	time.AfterFunc(80*time.Millisecond, func() { inUse(generation.Draining{ID: 2, Since: time.Now(), Users: 1}) })

	if _, err := c.Activate(t.Context(), "2"); err != nil || d.serving != "three" {
		t.Errorf("once the oldest ended: %v, serving %s", err, d.serving)
	}

	stop()
	<-done

	inUse(generation.Draining{ID: 1, Since: time.Now().Add(-time.Hour), Users: 2})
	c.watchDraining()
	c.watchDraining()

	if n := strings.Count(logs.String(), "still in use after core.drain_timeout"); n != 1 {
		t.Errorf("reported %d times:\n%s", n, logs.String())
	}
}

// TestSlowLoad: core.reload_timeout counts the time to load a candidate.
func TestSlowLoad(t *testing.T) {
	d, c := newDesk()
	c.o.Bounds = func(string) config.ReloadBounds { return config.ReloadBounds{Reload: 50 * time.Millisecond} }
	c.o.Load = func() (string, error) {
		time.Sleep(100 * time.Millisecond)

		return "slow", nil
	}

	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})

	go func() { c.Run(ctx, nil); close(done) }()

	if _, err := c.Activate(t.Context(), "1"); !errors.Is(err, context.DeadlineExceeded) || d.serving != "one" || d.open["slow"] != 0 {
		t.Errorf("a slow load: %v, serving %s", err, d.serving)
	}

	stop()
	<-done
}
