//go:build unix

package manage

import (
	"context"
	"log/slog"
	"slices"
	"sync"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
)

// RoleOptions are what a role other than the queue manager needs to be managed.
type RoleOptions struct {
	Role, Instance, Directory string
	Roles                     map[string]config.AdminRole
	Log, Audit                *slog.Logger
}

// Watch serves the role's control, on signal and over its management socket, until
// ctx ends. setup adds the role's own operations.
func Watch[C any](ctx context.Context, wg *sync.WaitGroup, o RoleOptions, c *Control[C], signal <-chan struct{}, setup func(*Server)) {
	s := &Server{
		Instance: o.Instance, Role: o.Role, Generation: c.Generation, Revision: c.Revision, Config: c,
		Grants: Grants(o.Roles, o.Instance, o.Log), Log: o.Log, Audit: o.Audit,
	}

	if setup != nil {
		setup(s)
	}

	wg.Go(func() { c.Run(ctx, signal) })
	wg.Go(func() { _ = s.ServeLocal(ctx, o.Directory) })
}

// Revision names the settings of g, empty for a role that knows none.
func Revision(g *config.Generation) string {
	if g == nil {
		return ""
	}

	return g.Revision()
}

// Compare lists what a candidate changes in role's view and, on top of the restart
// reasons found, what of it needs a restart. Restart-class values compare with the
// generation the role started with: only a restart can change them.
func Compare(start, active, next *config.Generation, role, instance string, restart []string) ConfigPlan {
	p := ConfigPlan{Restart: restart}

	if start != nil && next != nil {
		p.Restart = append(p.Restart, config.RestartChanges(start, next, role, instance)...)
	}

	if active != nil && next != nil {
		p.Changed = config.Changes(active, next, role, instance)
	}

	slices.Sort(p.Restart)
	p.Restart = slices.Compact(p.Restart)

	return p
}

// Answered is a map's result as the API shows it.
func Answered(r lookup.Result, live bool) MapAnswer {
	switch {
	case r.Kind == lookup.Miss:
		return MapAnswer{Result: MapMiss, Live: live}
	case r.Failed():
		return MapAnswer{Result: MapFailed, Live: live, Detail: r.Detail}
	case r.List != nil:
		return MapAnswer{Result: MapHit, Live: live, Values: r.List}
	}

	return MapAnswer{Result: MapHit, Live: live, Values: []string{string(r.Value)}}
}

// LogLevel is the logging.level of g, which a role applies again when it returns to
// the configuration it started with.
func LogLevel(g *config.Generation, role string) string {
	if g == nil {
		return ""
	}

	return g.View(role).LogLevel
}
