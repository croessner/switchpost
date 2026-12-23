package role

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/admin"
)

// serveAdmin serves the management socket and, with admin.remote for the
// instance, the remote listener until ctx ends; without a granted user
// or principal there is neither. Each listener fails on its own.
func serveAdmin(ctx context.Context, o Options, st queue.Store, control *manage.Control[Candidate], explain admin.Explainer) error {
	g := manage.Grants(o.AdminRoles, o.Instance, o.Log)

	rc, remote := o.AdminRemote[o.Instance]

	var pr map[string][]string
	if remote {
		pr = manage.Principals(o.AdminRoles, o.Instance, rc.Permissions)
		if len(pr) == 0 {
			o.Log.Warn("remote management listener not started: no admin.principals of a role cover the instance", "listen", rc.Listen)
		}
	}

	if len(g) == 0 && len(pr) == 0 {
		return nil
	}

	s := &admin.Server{Store: st, Instance: o.Instance, Generation: control.Generation, Revision: control.Revision, Config: control, Explain: explain, Route: func(name string) bool { _, ok := control.Active().Config.Routes[name]; return ok }, Grants: g, Principals: pr, Log: o.Log, Audit: o.Audit}

	if remote {
		s.Roles = func(role string) *manage.Client { return roleClient(o, role) }
	}

	var (
		wg   sync.WaitGroup
		errs = make([]error, 2)
	)

	// Each failure is logged when it happens, so a failed listener is
	// visible while the other one still serves.
	if len(g) > 0 {
		wg.Go(func() { errs[0] = s.ServeLocal(ctx, o.Config.RuntimeDirectory) })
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

// roleClient reaches another role of the instance on its management socket. The
// socket has to belong to the user the IPC configuration gives that role.
func roleClient(o Options, role string) *manage.Client {
	uid := int64(-1)

	first := func(uids []int64) {
		if len(uids) > 0 {
			uid = uids[0]
		}
	}

	switch role {
	case "cleanup":
		uid = o.Config.IPC.CleanupUID
	case "receive":
		first(o.Config.IPC.Cleanup)
	case "deliver":
		first(o.Config.IPC.QueueDeliver)
	}

	return &manage.Client{Socket: filepath.Join(o.Config.RuntimeDirectory, manage.Socket(role)), Server: ipc.ServerUID(uid), Instance: o.Instance}
}
