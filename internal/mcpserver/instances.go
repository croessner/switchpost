//go:build unix

package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/manage"
)

// perSocket bounds the requests at one management socket, so that at least half
// of its manage.MaxInflight stay free for the operator's commands.
const perSocket = manage.MaxInflight / 2

// Codes the endpoint adds to those of the management API.
const (
	codeTimeout  = "timeout"
	codeTooLarge = "response_too_large"
	// codeClientLeft stands in the access record alone.
	codeClientLeft = "client_left"
)

// socket is one role of one instance.
type socket struct {
	client *manage.Client
	slots  chan struct{}
}

// backend asks the roles of the configured instances.
type backend struct {
	sockets map[[2]string]*socket // by instance and role
	log     *slog.Logger
}

func newBackend(instances map[string]config.MCPInstance, timeout time.Duration, log *slog.Logger) *backend {
	b := &backend{sockets: map[[2]string]*socket{}, log: log}

	for name, in := range instances {
		uids := map[string]int64{"receive": in.ReceiveUID, "cleanup": in.CleanupUID, "queue": in.QueueUID, "deliver": in.DeliverUID}

		for _, role := range roleNames {
			b.sockets[[2]string{name, role}] = &socket{
				// The role refuses a request meant for another instance.
				client: &manage.Client{Socket: filepath.Join(in.RuntimeDirectory, manage.Socket(role)), Server: ipc.ServerUID(uids[role]), Instance: name, Timeout: timeout},
				slots:  make(chan struct{}, perSocket),
			}
		}
	}

	return b
}

// get asks one role and returns its answer, or a refusal in the form of the
// management API.
func (b *backend) get(ctx context.Context, instance, role, target string) (json.RawMessage, *manage.ProblemDetail) {
	s := b.sockets[[2]string{instance, role}]

	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return nil, problem(codeTimeout, "the role was busy for the whole time of the call; try again later")
	}

	var answer json.RawMessage

	err := s.client.Call(ctx, http.MethodGet, target, nil, &answer)

	var refused *manage.APIError

	switch {
	case err == nil:
		return answer, nil
	case errors.As(err, &refused):
		return nil, problem(refused.Code, refused.Message)
	case ctx.Err() != nil:
		return nil, problem(codeTimeout, "the role did not answer in the time of the call; ask for less or try again later")
	}

	// The error names the socket, which is the operator's business. The URL in it
	// holds the arguments of the call.
	var asked *url.Error
	if errors.As(err, &asked) {
		err = asked.Err
	}

	b.log.Warn("mcp request to a role failed", "instance", instance, "target_role", role, "error", err)

	return nil, problem(manage.CodeUnavailable, "the role "+role+" of instance "+instance+" does not answer on its management socket")
}

func problem(code, message string) *manage.ProblemDetail {
	return &manage.ProblemDetail{Code: code, Message: message}
}

// roleState is a role in the answer of instances_list: its status or why there
// is none.
type roleState struct {
	Role   string                `json:"role"`
	Status json.RawMessage       `json:"status,omitempty"`
	Error  *manage.ProblemDetail `json:"error,omitempty"`
}

type instanceState struct {
	Instance string      `json:"instance"`
	Roles    []roleState `json:"roles"`
}

// overview asks every role of the instances sees admits for its status.
func (b *backend) overview(ctx context.Context, sees func(string) bool) []instanceState {
	names := []string{}

	for k := range b.sockets {
		if sees(k[0]) && !slices.Contains(names, k[0]) {
			names = append(names, k[0])
		}
	}

	slices.SortFunc(names, strings.Compare)

	out := make([]instanceState, len(names))

	var wg sync.WaitGroup

	for i, name := range names {
		out[i] = instanceState{Instance: name, Roles: make([]roleState, len(roleNames))}

		for j, role := range roleNames {
			wg.Go(func() {
				answer, refused := b.get(ctx, name, role, "/v1/status")
				out[i].Roles[j] = roleState{Role: role, Status: answer, Error: refused}
			})
		}
	}

	wg.Wait()

	return out
}
