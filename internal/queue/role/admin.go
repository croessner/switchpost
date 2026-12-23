package role

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/admin"
)

// grants resolves the management roles that cover instance to the
// permissions of each user ID (M4.5 WP-2). A user name the system does not
// know is skipped with a warning: it gets no rights, and the queue still
// serves mail.
func grants(roles map[string]config.AdminRole, instance string, log *slog.Logger) map[uint32][]string {
	out := map[uint32][]string{}

	for name, r := range roles {
		if len(r.Instances) > 0 && !slices.Contains(r.Instances, instance) {
			continue
		}

		for _, u := range r.Users {
			uid, err := lookupUID(u)
			if err != nil {
				log.Warn("admin user not found, no rights granted", "role", name, "user", u)

				continue
			}

			for _, p := range r.Permissions {
				if !slices.Contains(out[uid], p) {
					out[uid] = append(out[uid], p)
				}
			}
		}
	}

	for uid := range out {
		slices.Sort(out[uid])
	}

	return out
}

func lookupUID(u string) (uint32, error) {
	if n, err := strconv.ParseUint(u, 10, 32); err == nil {
		return uint32(n), nil
	}

	usr, err := user.Lookup(u)
	if err != nil {
		return 0, err
	}

	n, err := strconv.ParseUint(usr.Uid, 10, 32)

	return uint32(n), err
}

// principals resolves the roles that cover instance to the permissions
// of each client certificate name, limited to the remote listener's cap;
// an empty cap is inspect only (M4.5 WP-2d).
func principals(roles map[string]config.AdminRole, instance string, limit []string) map[string][]string {
	if len(limit) == 0 {
		limit = []string{admin.PermInspect}
	}

	out := map[string][]string{}

	for _, r := range roles {
		if len(r.Instances) > 0 && !slices.Contains(r.Instances, instance) {
			continue
		}

		for _, n := range r.Principals {
			n = strings.ToLower(n) // names match without case, as DNS names do

			for _, p := range r.Permissions {
				if slices.Contains(limit, p) && !slices.Contains(out[n], p) {
					out[n] = append(out[n], p)
				}
			}

			if _, ok := out[n]; !ok {
				out[n] = []string{} // known, but capped to nothing
			}
		}
	}

	for n := range out {
		slices.Sort(out[n])
	}

	return out
}

// serveAdmin serves the management socket and, with admin.remote for the
// instance, the remote listener until ctx ends; without a granted user
// or principal there is neither. Each listener fails on its own.
func serveAdmin(ctx context.Context, o Options, st queue.Store, generation func() uint64, control admin.ConfigControl, explain admin.Explainer) error {
	g := grants(o.AdminRoles, o.Instance, o.Log)

	rc, remote := o.AdminRemote[o.Instance]

	var pr map[string][]string
	if remote {
		pr = principals(o.AdminRoles, o.Instance, rc.Permissions)
		if len(pr) == 0 {
			o.Log.Warn("remote management listener not started: no admin.principals of a role cover the instance", "listen", rc.Listen)
		}
	}

	if len(g) == 0 && len(pr) == 0 {
		return nil
	}

	s := &admin.Server{Store: st, Instance: o.Instance, Generation: generation, Config: control, Explain: explain, Route: func(name string) bool { _, ok := o.Routes[name]; return ok }, Grants: g, Principals: pr, Log: o.Log, Audit: o.Audit}

	var (
		wg   sync.WaitGroup
		errs = make([]error, 2)
	)

	// Each failure is logged when it happens, so a failed listener is
	// visible while the other one still serves.
	if len(g) > 0 {
		wg.Go(func() {
			if errs[0] = serveLocal(ctx, o, s, g); errs[0] != nil {
				errs[0] = fmt.Errorf("management socket: %w", errs[0])
				o.Log.Error("management listener failed", "error", errs[0])
			}
		})
	}

	if len(pr) > 0 {
		wg.Go(func() {
			if errs[1] = serveRemote(ctx, o, s, rc); errs[1] != nil {
				errs[1] = fmt.Errorf("remote management listener: %w", errs[1])
				o.Log.Error("management listener failed", "listen", rc.Listen, "error", errs[1])
			}
		})
	}

	wg.Wait()

	return errors.Join(errs...)
}

func serveLocal(ctx context.Context, o Options, s *admin.Server, g map[uint32][]string) error {
	uids := make([]uint32, 0, len(g))
	for uid := range g {
		uids = append(uids, uid)
	}

	l, err := ipc.Listen(ipc.ListenConfig{Path: filepath.Join(o.Config.RuntimeDirectory, admin.Socket), AllowedUIDs: uids})
	if err != nil {
		return err
	}

	o.Log.Info("management socket ready", "users", len(g))

	return s.Serve(ctx, l)
}

func serveRemote(ctx context.Context, o Options, s *admin.Server, rc config.AdminRemote) error {
	cfg, err := credfile.ServerTLS(o.TLS[string(rc.TLSProfile)])
	if err != nil {
		return err
	}

	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", rc.Listen)
	if err != nil {
		return err
	}

	o.Log.Info("remote management listener ready", "listen", l.Addr().String(), "principals", len(s.Principals))

	return s.ServeRemote(ctx, l, cfg)
}

// configControl serves the management API's check and activate calls
// through the role's reloader; stop ends a wait when the role stops.
type configControl struct {
	r    *reloader
	stop context.Context
}

func (c configControl) Check(ctx context.Context) (admin.ConfigPlan, error) {
	return c.r.call(ctx, c.stop, true, "")
}

func (c configControl) Activate(ctx context.Context, expected string) (admin.ConfigPlan, error) {
	return c.r.call(ctx, c.stop, false, expected)
}
