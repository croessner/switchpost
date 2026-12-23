//go:build unix

package manage

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// The headers in which the queue manager names the remote operator it asks for, and
// the rights that one has. A role believes them from the queue manager's user only.
const (
	principalHeader   = "SwitchPost-Principal"
	permissionsHeader = "SwitchPost-Permissions"
)

// ForwardedRoles are the roles whose management the queue manager passes on.
var ForwardedRoles = []string{"receive", "cleanup", "deliver"}

// forwarded are the operations every role has.
var forwarded = []struct{ method, path, name, perm string }{
	{"GET", "status", "status", PermInspect},
	{"POST", "config/check", "config_check", PermSimulate},
	{"POST", "config/prepare", "config_prepare", PermActivate},
	{"POST", "config/activate", "config_activate", PermActivate},
	{"POST", "config/rollback", "config_rollback", PermActivate},
	{"POST", "config/discard", "config_discard", PermActivate},
	{"GET", "config/history", "config_history", PermInspect},
}

// forwardTime bounds a request to another role. Building a candidate may take some
// seconds.
const forwardTime = 25 * time.Second

// AddForward passes requests for the other roles of the instance on to their
// management sockets, so that one remote listener reaches all of them (M16.3). dial
// returns the client of a role.
func (s *Server) AddForward(dial func(role string) *Client) {
	for _, f := range forwarded {
		s.Add(f.method+" /v1/roles/{role}/"+f.path, "role_"+f.name, f.perm, func(w http.ResponseWriter, r *http.Request, p Peer) {
			role := r.PathValue("role")
			if !slices.Contains(ForwardedRoles, role) {
				Refuse(w, http.StatusNotFound, CodeNotFound, "no such role")

				return
			}

			by := p.Principal
			if !p.Remote {
				by = p.Attr().String()
			}

			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
			if err != nil {
				Refuse(w, http.StatusBadRequest, CodeInvalid, "the body is too large")

				return
			}

			s.Log.Debug("admin request passed on", p.Attr(), "role", role, "operation", f.name)

			if err := dial(role).pass(r.Context(), w, f.method, "/v1/"+f.path, body, by, p.Perms); err != nil {
				s.Log.Warn("a role did not answer a management request", "role", role, "operation", f.name, "error", err)
				Refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "the "+role+" role did not answer")
			}
		})
	}
}

// pass sends a request for a remote operator and copies the answer to w. An error
// means that nothing was written.
func (c *Client) pass(ctx context.Context, w http.ResponseWriter, method, path string, body []byte, by string, perms []string) error {
	ctx, cancel := context.WithTimeout(ctx, forwardTime)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, "http://switchpost-admin"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}

	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	req.Header.Set(InstanceHeader, c.Instance)
	req.Header.Set(principalHeader, by)
	req.Header.Set(permissionsHeader, strings.Join(perms, ","))

	resp, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return err
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(b)

	return nil
}
