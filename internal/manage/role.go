//go:build unix

package manage

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/lookup"
)

// RoleOptions are what a role other than the queue manager needs to be managed.
type RoleOptions struct {
	Role, Instance, Directory string
	Roles                     map[string]config.AdminRole
	// QueueUID is the user of the instance's queue manager (core.queue_uid), which
	// passes on what remote operators ask where Remote has an entry for the instance.
	QueueUID   int64
	Remote     map[string]config.AdminRemote
	Log, Audit *slog.Logger
}

// Watch serves the role's control, on signal and over its management socket, until
// ctx ends. setup adds the role's own operations.
func Watch[C any](ctx context.Context, wg *sync.WaitGroup, o RoleOptions, c *Control[C], signal <-chan struct{}, setup func(*Server)) {
	s := &Server{
		Instance: o.Instance, Role: o.Role, Generation: c.Generation, Revision: c.Revision, Config: c,
		Grants: Grants(o.Roles, o.Instance, o.Log), Log: o.Log, Audit: o.Audit,
	}

	if _, ok := o.Remote[o.Instance]; ok {
		uid := ipc.ServerUID(o.QueueUID)
		s.Agent = &uid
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
// generation the role started with: only a restart can change them, but for the
// paths the role renews with each generation.
func Compare(start, active, next *config.Generation, role, instance string, restart []string, renews func(path string) bool) ConfigPlan {
	p := ConfigPlan{Restart: restart}

	if start != nil && next != nil {
		for _, c := range config.RestartChanges(start, next, role, instance) {
			if renews == nil || !renews(c) {
				p.Restart = append(p.Restart, c)
			}
		}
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

// RenewsTLS reports the paths of tls.profiles that a role builds anew with each
// generation: all of them but the profiles of the scrape listener, of telemetry and
// the ones named, whose users live as long as the role.
func RenewsTLS(start *config.Generation, fixed ...string) func(path string) bool {
	if start != nil {
		for name := range start.ScrapeProfiles() {
			fixed = append(fixed, name)
		}

		for name := range start.OTelProfiles() {
			fixed = append(fixed, name)
		}
	}

	return func(path string) bool {
		if !strings.HasPrefix(path, "tls.profiles/") {
			return false
		}

		return !slices.ContainsFunc(fixed, func(name string) bool {
			p := config.Path{"tls.profiles", name}.String()

			return name != "" && (path == p || strings.HasPrefix(path, p+"/"))
		})
	}
}
