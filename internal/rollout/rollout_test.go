//go:build unix

package rollout

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/manage"
)

// fake is a role that remembers what it serves.
type fake struct {
	disk, serves, was, ready string
	gen                      int
	fail                     map[string]error // by step
	// lose applies a publication and loses its answer; dead answers nothing after.
	lose, dead bool
}

func (f *fake) number() string { return fmt.Sprint(f.gen) }

func (f *fake) Status(context.Context) (manage.Status, error) {
	if f.dead {
		return manage.Status{}, errors.New("no answer")
	}

	return manage.Status{Generation: f.number(), Revision: f.serves}, f.fail["status"]
}

func (f *fake) Prepare(context.Context) (manage.ConfigPlan, error) {
	if err := f.fail["prepare"]; err != nil {
		return manage.ConfigPlan{}, err
	}

	f.ready = f.disk

	return manage.ConfigPlan{Generation: f.number(), Revision: f.disk}, nil
}

func (f *fake) Publish(_ context.Context, _, expected, revision string) (manage.ConfigPlan, error) {
	if err := f.fail["publish"]; err != nil {
		return manage.ConfigPlan{}, err
	}

	if expected != f.number() || revision != f.ready {
		return manage.ConfigPlan{}, errors.New("stale")
	}

	f.was, f.serves, f.ready = f.serves, f.ready, ""
	f.gen++

	if f.lose {
		f.dead = f.dead || f.fail["after"] != nil

		return manage.ConfigPlan{}, errors.New("connection lost")
	}

	return manage.ConfigPlan{Generation: f.number(), Revision: f.serves, Activated: true}, nil
}

func (f *fake) Rollback(_ context.Context, reason, expected string) (manage.ConfigPlan, error) {
	if n := len([]rune(reason)); n > maxReason {
		return manage.ConfigPlan{}, fmt.Errorf("a reason of %d characters", n)
	}

	if err := f.fail["rollback"]; err != nil {
		return manage.ConfigPlan{}, err
	}

	if expected != f.number() {
		return manage.ConfigPlan{}, errors.New("stale")
	}

	f.serves = f.was
	f.gen++

	return manage.ConfigPlan{Generation: f.number(), Revision: f.serves}, nil
}

func (f *fake) Discard(context.Context) (manage.ConfigHistory, error) {
	f.ready = ""

	return manage.ConfigHistory{}, f.fail["discard"]
}

func cluster(n int) ([]Node, map[string]*fake) {
	all := map[string]*fake{}

	var nodes []Node

	for i := range n {
		node := Node{Name: fmt.Sprintf("n%d", i+1), Roles: map[string]Role{}}

		for _, r := range Order {
			f := &fake{disk: "new", serves: "old", gen: 1, fail: map[string]error{}}
			node.Roles[r], all[node.Name+"/"+r] = f, f
		}

		nodes = append(nodes, node)
	}

	return nodes, all
}

// TestApply (M16.3): every node ends with the new configuration, or every node with
// the one it had.
func TestApply(t *testing.T) {
	boom := errors.New("boom")

	for name, tc := range map[string]struct {
		edit       func(map[string]*fake)
		o          Options
		want       string // the error, empty for none
		incomplete bool
		serves     string
	}{
		"all":              {func(map[string]*fake) {}, Options{}, "", false, "new"},
		"allowed revision": {func(map[string]*fake) {}, Options{Revisions: []string{"x", "new"}}, "", false, "new"},
		"other revision":   {func(map[string]*fake) {}, Options{Revisions: []string{"x"}}, "not to be rolled out", false, "old"},
		"mixed node":       {func(m map[string]*fake) { m["n2/queue"].disk = "newer" }, Options{}, "another role of the node", false, "old"},
		"prepare fails":    {func(m map[string]*fake) { m["n3/receive"].fail["prepare"] = boom }, Options{}, "prepare at receive of n3: boom", false, "old"},
		"publish fails":    {func(m map[string]*fake) { m["n2/cleanup"].fail["publish"] = boom }, Options{}, "publish at cleanup of n2: boom", false, "old"},
		"answer lost":      {func(m map[string]*fake) { m["n2/queue"].lose = true }, Options{}, "connection lost", false, "old"},
		"node dies": {func(m map[string]*fake) { m["n2/deliver"].fail["status"] = boom }, Options{Settle: time.Second}, "verify at deliver of n2: boom",
			false, "old"},
		"long reason": {func(m map[string]*fake) { m["n2/receive"].fail["publish"] = boom }, Options{Reason: strings.Repeat("ü", maxReason)}, "publish at receive of n2: boom", false, "old"},
		"nobody knows": {func(m map[string]*fake) {
			m["n2/queue"].lose, m["n2/queue"].fail["after"] = true, boom
		}, Options{}, "nobody knows whether", true, ""},
		"rollback fails": {func(m map[string]*fake) {
			m["n2/receive"].fail["publish"], m["n1/queue"].fail["rollback"] = boom, boom
		}, Options{}, "rollback at queue of n1: boom", true, ""},
	} {
		nodes, all := cluster(3)
		tc.edit(all)

		// Waiting for an answer that never comes ends with the time for it.
		turns := 0
		tc.o.Sleep = func(context.Context, time.Duration) error {
			if turns++; turns > 20 {
				return errors.New("time is up")
			}

			return nil
		}

		err := Apply(t.Context(), nodes, tc.o)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) || errors.Is(err, ErrIncomplete) != tc.incomplete {
			t.Errorf("%s: %v", name, err)
		}

		for at, f := range all {
			if tc.serves != "" && f.serves != tc.serves || f.ready != "" {
				t.Errorf("%s: %s serves %q, prepared %q", name, at, f.serves, f.ready)
			}
		}
	}
}

// TestApplyStops (M16.3): a node is not touched before the one ahead of it has
// settled, and an interruption takes back what was done.
func TestApplyStops(t *testing.T) {
	nodes, all := cluster(2)
	ctx, stop := context.WithCancel(t.Context())

	err := Apply(ctx, nodes, Options{Settle: time.Hour, Sleep: func(ctx context.Context, _ time.Duration) error {
		if all["n1/receive"].serves != "new" || all["n2/deliver"].serves != "old" {
			t.Errorf("n1 serves %s, n2 %s while n1 settles", all["n1/receive"].serves, all["n2/deliver"].serves)
		}

		stop()

		return ctx.Err()
	}})
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrIncomplete) {
		t.Errorf("interrupted: %v", err)
	}

	for at, f := range all {
		if f.serves != "old" || f.ready != "" {
			t.Errorf("%s serves %q, prepared %q", at, f.serves, f.ready)
		}
	}

	if err := Apply(t.Context(), nil, Options{}); err == nil {
		t.Error("a rollout to nobody")
	}
}
