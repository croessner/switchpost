//go:build unix

// Package rollout brings one configuration to several nodes (M16.3; docs/reload-lua.md
// "Multiple nodes"). It asks every role of every node to prepare it, and changes
// nothing unless all of them can. Then it goes node by node, and takes everything back
// where one fails.
package rollout

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/croessner/switchpost/internal/manage"
)

// Order is the order of the roles on one node: a role that hands work on follows the
// ones it hands it to, so that nobody gets work for a route it does not know.
var Order = []string{"deliver", "queue", "cleanup", "receive"}

// Role is the management of one role on one node (manage.Client).
type Role interface {
	Status(ctx context.Context) (manage.Status, error)
	Prepare(ctx context.Context) (manage.ConfigPlan, error)
	Publish(ctx context.Context, reason, expected, revision string) (manage.ConfigPlan, error)
	Rollback(ctx context.Context, reason, expected string) (manage.ConfigPlan, error)
	Discard(ctx context.Context) (manage.ConfigHistory, error)
}

// Node is an instance on a host.
type Node struct {
	Name  string
	Roles map[string]Role
}

// Options say what is rolled out and how carefully.
type Options struct {
	// Revisions are the acceptable names of the settings; empty accepts what the
	// nodes have, as long as the roles of a node agree.
	Revisions []string
	Reason    string
	// Settle is how long a node runs the new configuration before the next one
	// follows; its roles have to answer then and still run it.
	Settle time.Duration
	// Cleanup bounds what is done after a failure or an interruption.
	Cleanup time.Duration
	// Note tells what happens; nil tells nobody.
	Note func(Event)
	// Sleep waits; nil uses the clock.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Event is one step at one role.
type Event struct {
	Node string `json:"node"`
	Role string `json:"role"`
	// Step is prepare, publish, verify, rollback or discard.
	Step       string `json:"step"`
	Generation string `json:"generation,omitempty"`
	Revision   string `json:"revision,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ErrIncomplete means that a role may still run the new configuration although the
// rollout was taken back: somebody has to look at it.
var ErrIncomplete = errors.New("the rollout was not taken back everywhere")

// target is a role under change.
type target struct {
	node, role string
	api        Role
	plan       manage.ConfigPlan // of its preparation
	generation string            // that it serves after its change
	unknown    bool              // whether it changed could not be found out
}

type run struct {
	o   Options
	all []*target
}

// Apply rolls out what the nodes have on disk. An error leaves every node with the
// configuration it had, or is ErrIncomplete.
func Apply(ctx context.Context, nodes []Node, o Options) error {
	if o.Cleanup <= 0 {
		o.Cleanup = time.Minute
	}

	if o.Sleep == nil {
		o.Sleep = sleep
	}

	r := &run{o: o}

	for _, n := range nodes {
		for _, role := range Order {
			api, ok := n.Roles[role]
			if !ok {
				return fmt.Errorf("node %s has no %s role", n.Name, role)
			}

			r.all = append(r.all, &target{node: n.Name, role: role, api: api})
		}
	}

	if len(r.all) == 0 {
		return errors.New("no nodes")
	}

	if err := r.prepare(ctx); err != nil {
		return errors.Join(err, r.discard(ctx, r.all))
	}

	for i := 0; i < len(r.all); i += len(Order) {
		if err := r.node(ctx, r.all[i:i+len(Order)]); err != nil {
			return errors.Join(err, r.back(ctx))
		}
	}

	return nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (r *run) note(t *target, step, generation, revision string, err error) error {
	e := Event{Node: t.node, Role: t.role, Step: step, Generation: generation, Revision: revision}

	if err != nil {
		e.Error = err.Error()
		err = fmt.Errorf("%s at %s of %s: %w", step, t.role, t.node, err)
	}

	if r.o.Note != nil {
		r.o.Note(e)
	}

	return err
}

// prepare builds the configuration at every role.
func (r *run) prepare(ctx context.Context) error {
	revision := map[string]string{} // by node

	for _, t := range r.all {
		p, err := t.api.Prepare(ctx)
		if t.plan = p; err == nil {
			err = r.agrees(revision, t, p.Revision)
		}

		if err := r.note(t, "prepare", p.Generation, p.Revision, err); err != nil {
			return err
		}
	}

	return nil
}

func (r *run) agrees(revision map[string]string, t *target, got string) error {
	if len(r.o.Revisions) > 0 && !slices.Contains(r.o.Revisions, got) {
		return fmt.Errorf("it has revision %s, which is not to be rolled out", got)
	}

	if one, ok := revision[t.node]; ok && one != got {
		return fmt.Errorf("it has revision %s, another role of the node %s", got, one)
	}

	revision[t.node] = got

	return nil
}

// node changes one node and looks at it again after a while.
func (r *run) node(ctx context.Context, roles []*target) error {
	for _, t := range roles {
		p, err := t.api.Publish(ctx, r.o.Reason, t.plan.Generation, t.plan.Revision)
		if err == nil {
			t.generation = p.Generation
		} else {
			r.reconcile(ctx, t, err)
		}

		if err := r.note(t, "publish", p.Generation, t.plan.Revision, err); err != nil {
			return err
		}
	}

	if r.o.Settle > 0 {
		if err := r.o.Sleep(ctx, r.o.Settle); err != nil {
			return err
		}
	}

	for _, t := range roles {
		s, err := t.api.Status(ctx)
		if err == nil && (s.Revision != t.plan.Revision || s.Generation != t.generation) {
			err = fmt.Errorf("it runs generation %s with revision %s", s.Generation, s.Revision)
		}

		if err := r.note(t, "verify", s.Generation, s.Revision, err); err != nil {
			return err
		}
	}

	return nil
}

// reconcile finds out what a publication without an answer did. A role does one step
// at a time, so once it has answered a discard, the publication is over: either it
// served the new configuration, or nothing is left to serve.
func (r *run) reconcile(ctx context.Context, t *target, cause error) {
	var refused *manage.APIError
	if errors.As(cause, &refused) && refused.Status < http.StatusInternalServerError {
		return // it said no
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.o.Cleanup)
	defer cancel()

	t.unknown = true

	for ctx.Err() == nil {
		if _, err := t.api.Discard(ctx); err == nil {
			if s, err := t.api.Status(ctx); err == nil {
				if t.unknown = false; s.Generation != t.plan.Generation && s.Revision == t.plan.Revision {
					t.generation = s.Generation
				}

				return
			}
		}

		if r.o.Sleep(ctx, time.Second) != nil {
			return
		}
	}
}

// maxReason is the longest reason the management API takes, in characters.
const maxReason = 200

// takenBack is the reason of a rollback.
func takenBack(reason string) string {
	out := []rune("rollout failed: " + reason)

	return string(out[:min(len(out), maxReason)])
}

// back returns every role that changed to its earlier configuration, the last one
// first, and drops what the others prepared. An interruption does not end it.
func (r *run) back(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.o.Cleanup)
	defer cancel()

	var failed error

	for _, t := range slices.Backward(r.all) {
		if t.unknown {
			failed = errors.Join(failed, r.note(t, "rollback", "", "", errors.New("nobody knows whether it runs the new configuration")))
		}

		if t.generation == "" {
			continue
		}

		p, err := t.api.Rollback(ctx, takenBack(r.o.Reason), t.generation)
		if err := r.note(t, "rollback", p.Generation, p.Revision, err); err != nil {
			failed = errors.Join(failed, err)
		}
	}

	var rest []*target

	for _, t := range r.all {
		if t.generation == "" && !t.unknown {
			rest = append(rest, t)
		}
	}

	// A preparation that is left holds a few resources for an hour, no more.
	_ = r.discard(ctx, rest)

	if failed != nil {
		return fmt.Errorf("%w: %w", ErrIncomplete, failed)
	}

	return nil
}

// discard drops what roles prepared.
func (r *run) discard(ctx context.Context, ts []*target) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.o.Cleanup)
	defer cancel()

	for _, t := range ts {
		if t.plan.Revision == "" {
			continue
		}

		_, err := t.api.Discard(ctx)
		_ = r.note(t, "discard", "", "", err)
	}

	return nil
}
