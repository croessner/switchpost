//go:build unix

package manage

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
)

// Socket is the management socket of a role's program in the instance's runtime
// directory. The queue manager's keeps the name it had alone.
func Socket(role string) string {
	if role == "queue" {
		return "admin.sock"
	}

	return "admin-" + role + ".sock"
}

// ServeLocal serves the role's socket in dir until ctx ends, for the users that the
// server's Grants name and its Agent; without any there is no socket. A failure is logged: mail
// goes on without management.
func (s *Server) ServeLocal(ctx context.Context, dir string) error {
	uids := slices.Collect(maps.Keys(s.Grants))
	if s.Agent != nil && !slices.Contains(uids, *s.Agent) {
		uids = append(uids, *s.Agent)
	}

	if len(uids) == 0 {
		return nil
	}

	l, err := ipc.Listen(ipc.ListenConfig{Path: filepath.Join(dir, Socket(s.Role)), AllowedUIDs: uids})
	if err == nil {
		s.Log.Info("management socket ready", "users", len(uids))

		err = s.Serve(ctx, l)
	}

	if err != nil {
		err = fmt.Errorf("management socket: %w", err)
		s.Log.Error("management listener failed", "error", err)
	}

	return err
}

// Grants resolves the management roles that cover instance to the
// permissions of each user ID (M4.5 WP-2). A user name the system does not
// know is skipped with a warning: it gets no rights, and the queue still
// serves mail.
func Grants(roles map[string]config.AdminRole, instance string, log *slog.Logger) map[uint32][]string {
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

// Principals resolves the roles that cover instance to the permissions
// of each client certificate name, limited to the remote listener's cap;
// an empty cap is inspect only (M4.5 WP-2d).
func Principals(roles map[string]config.AdminRole, instance string, limit []string) map[string][]string {
	if len(limit) == 0 {
		limit = []string{PermInspect}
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
