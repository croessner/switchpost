package cleanup

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/internal/luareg"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/internal/metrics"
)

// Socket names in the instance's runtime directory.
const (
	Socket      = "cleanup.sock"
	QueueSocket = "queue-ingest.sock"
)

// RoleOptions start the cleanup role.
type RoleOptions struct {
	Instance   string
	Config     config.Instance
	Generation string
	Log        *slog.Logger
	// Ready is called once the socket serves.
	Ready func()
	// Reload requests a reload (SIGHUP, M3.6 WP-1); Candidates compiles
	// the configuration again. Gen is the compiled generation of Config:
	// with it, a changed reload=restart value is refused.
	Reload     <-chan struct{}
	Candidates func() (Candidate, error)
	Gen        *config.Generation
	// Reloaded reports each reload's outcome with the active generation.
	Reloaded func(id uint64, err error)
	// Activated is called with each activated candidate.
	Activated func(Candidate)
	// AdminRoles grant users rights on the role's management socket (M16.3);
	// Audit receives its records past every logging.level.
	AdminRoles  map[string]config.AdminRole
	AdminRemote map[string]config.AdminRemote
	Audit       *slog.Logger
	// Metrics receives the role's metric families (M4.5 WP-4b).
	Metrics *metrics.Registry
}

// Candidate is a configuration offered for reload.
type Candidate struct {
	Config config.Instance
	Gen    *config.Generation
	// LogLevel is logging.level; Activated applies it.
	LogLevel string
}

// prepareStaging creates the staging directory and removes what a crash
// left there: staged files are never a queue, and no job derives from
// them (ARCHITECTURE "Pre-queue cleanup").
func prepareStaging(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	// The literal directory, not a pattern: its name may hold glob
	// metacharacters.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}

	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "msg-") || e.IsDir() {
			continue
		}

		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}

	return nil
}

// RunRole serves the cleanup socket until ctx ends.
func RunRole(ctx context.Context, o RoleOptions) error {
	ic := o.Config
	if ic.RuntimeDirectory == "" {
		return errors.New("core.runtime_directory is required to run the cleanup role")
	}

	peers := make([]uint32, 0, len(ic.IPC.Cleanup))

	for _, u := range ic.IPC.Cleanup {
		if u < 0 || u > math.MaxUint32 {
			return errors.New("core.cleanup_peer_uids: a user ID is out of range")
		}

		peers = append(peers, uint32(u))
	}

	rt, err := luahost.Open(o.Instance, ic, nil, luareg.RoleCleanup)
	if err != nil {
		return fmt.Errorf("cleanup: %w", err)
	}

	keys, err := newSigning(ic.Signing)
	if err != nil {
		rt.Close()

		return err
	}

	policy := NewPolicy(ic, rt, o.Log)
	if policy == nil {
		rt.Close()
	}

	// Always prepared: a reload may add a before_queue stage.
	if err := prepareStaging(ic.Staging.Directory); err != nil {
		policy.Close()

		return fmt.Errorf("cleanup.staging: %w", err)
	}

	// The queue manager submits its reports on the same socket (M3.5
	// WP-2); its user is admitted there for the queue role only, unless
	// it is a configured receive peer too.
	if len(peers) == 0 {
		peers = append(peers, ipc.ServerUID(-1)) // the default: this user
	}

	queueUID := ipc.ServerUID(ic.IPC.QueueUID)
	queueOnly := !slices.Contains(peers, queueUID)

	if queueOnly {
		peers = append(peers, queueUID)
	}

	svc, err := New(Config{
		QueueOnly: queueOnly, Metrics: o.Metrics,
		Instance: o.Instance, Generation: o.Generation, Hostname: ic.Hostname,
		QueueSocket: filepath.Join(ic.RuntimeDirectory, QueueSocket), QueueUID: ipc.ServerUID(ic.IPC.QueueUID),
		Parallel: int(ic.CleanupParallel), Waiting: int(ic.CleanupWaiting), Wait: ic.CleanupWait.Std(),
		MaxConcurrent: int(ic.Staging.MaxConcurrent), MaxRecipients: int(ic.MaxFinalRecipient),
		HandoffTimeout: ic.HandoffTimeout.Std(), BeforeQueue: ic.Timeouts.BeforeQueue.Std(),
		Policy: policy, StagingDir: ic.Staging.Directory, StagingMax: ic.Staging.MaxBytes,
		StagingMinFree: ic.Staging.MinFreeBytes,
		Signing:        keys,
		OnUnsealed: func(qid string) {
			o.Log.Info("message passed on without an ARC set, its chain cannot go on", "queue_id", qid)
		},
		OnError: func(component string, err error) {
			o.Log.Warn("cleanup connection failed", "component", component, "error", err)
		},
	})
	if err != nil {
		policy.Close()

		return err
	}

	defer svc.Close()

	l, err := ipc.Listen(ipc.ListenConfig{Path: filepath.Join(ic.RuntimeDirectory, Socket), AllowedUIDs: peers})
	if err != nil {
		return fmt.Errorf("cleanup socket: %w", err)
	}

	if o.Ready != nil {
		o.Ready()
	}

	o.Log.Info("cleanup role ready", "instance", o.Instance)

	// The control ends before the service closes its generation.
	stop, err := startControl(ctx, o, svc)
	if err != nil {
		return err
	}
	defer stop()

	err = svc.Run(ctx, l)

	o.Log.Info("cleanup role stopped", "instance", o.Instance)

	return err
}

// startControl serves SIGHUP and the role's management socket until ctx ends; stop
// waits for both.
func startControl(ctx context.Context, o RoleOptions, svc *Service) (stop func(), err error) {
	if o.Reload == nil && len(o.AdminRoles)+len(o.AdminRemote) == 0 {
		return func() {}, nil
	}

	review, err := luahost.NewReviewer(o.Instance, o.Config, o.Gen, o.Log)
	if err != nil {
		return nil, fmt.Errorf("cleanup: lua: %w", err)
	}

	r := &reloader{o: o, svc: svc, review: review}

	var wg sync.WaitGroup

	manage.Watch(ctx, &wg, manage.RoleOptions{Role: "cleanup", Instance: o.Instance, Directory: o.Config.RuntimeDirectory, Roles: o.AdminRoles, Remote: o.AdminRemote, QueueUID: o.Config.IPC.QueueUID, Log: o.Log, Audit: o.Audit}, r.control(), o.Reload, nil)

	return func() {
		wg.Wait()
		r.review.Close()
	}, nil
}

// reloader is the role's part of a configuration change (manage.Control); the
// active generation stays on any failure (POLICY "Preserve the last valid
// generation").
type reloader struct {
	o   RoleOptions
	svc *Service
	// review runs the active generation's config.check bindings over a
	// candidate (M7.1).
	review *luahost.Reviewer
}

func (r *reloader) control() *manage.Control[Candidate] {
	var c *manage.Control[Candidate]

	c = manage.NewControl(manage.Loader[Candidate]{
		Load: func() (Candidate, error) {
			if r.o.Candidates == nil {
				return Candidate{}, errors.New("no configuration source for reload")
			}

			return r.o.Candidates()
		},
		Revision: func(c Candidate) string { return manage.Revision(c.Gen) },
		Trusts:   func(active, next Candidate) error { return active.Gen.AllowsNext(next.Gen, time.Now()) },
		Judge: func(ctx context.Context, n Candidate) (manage.ConfigPlan, error) {
			bound := fixedChanges(r.o.Config, n.Config)
			// The scrape listener's TLS profile is outside the cleanup view
			// but serves this process: a change to it needs a restart too.
			if r.o.Gen != nil && n.Gen != nil && scrapeTLSChanged(r.o.Gen.ScrapeProfiles(), n.Gen.ScrapeProfiles()) {
				bound = append(bound, "prometheus.tls_profile_ref")
			}

			plan := manage.Compare(r.o.Gen, c.Active().Gen, n.Gen, "cleanup", r.o.Instance, bound, nil)
			findings, err := r.review.Findings(ctx, n.Config, n.Gen, strconv.FormatUint(r.svc.Generation(), 10))
			plan.Findings = manage.Findings(findings)

			return plan, err
		},
		Build: r.build, Changed: r.o.Reloaded, Draining: r.svc.gens.Draining,
		Bounds: func(c Candidate) config.ReloadBounds { return manage.Bounds(c.Gen) },
	}, Candidate{Config: r.o.Config, Gen: r.o.Gen, LogLevel: manage.LogLevel(r.o.Gen, "cleanup")}, r.o.Log)

	return c
}

func (r *reloader) build(ctx context.Context, c Candidate, id uint64) (*manage.Ready, error) {
	review, err := r.review.Next(ctx, c.Config, c.Gen, r.svc.Generation())
	if err != nil {
		return nil, err
	}

	rt, err := luahost.Open(r.o.Instance, c.Config, nil, luareg.RoleCleanup)
	if err != nil {
		review.Close()

		return nil, fmt.Errorf("cleanup: %w", err)
	}

	keys, err := newSigning(c.Config.Signing)
	if err != nil {
		review.Close()
		rt.Close()

		return nil, err
	}

	policy := NewPolicy(c.Config, rt, r.o.Log)

	return &manage.Ready{Drop: func() { review.Close(); rt.Close() }, Publish: func() {
		if policy == nil {
			rt.Close()
		}

		r.svc.Activate(Update{ID: id, Policy: policy, Signing: keys, MaxRecipients: int(c.Config.MaxFinalRecipient), StagingMax: c.Config.Staging.MaxBytes, Handoff: c.Config.HandoffTimeout.Std(), BeforeQueue: c.Config.Timeouts.BeforeQueue.Std()})

		r.review.Close()
		r.review = review

		if r.o.Activated != nil {
			r.o.Activated(c)
		}
	}}, nil
}

// fixedChanges lists values the running service cannot take over although
// their class is not restart: its limiters are sized at start.
func fixedChanges(old, next config.Instance) []string {
	var out []string

	if old.Staging.MaxConcurrent != next.Staging.MaxConcurrent {
		out = append(out, "cleanup.max_concurrent_messages")
	}

	if old.CleanupWait != next.CleanupWait {
		out = append(out, "cleanup.wait_timeout")
	}

	return out
}

// scrapeTLSChanged reports whether the scrape listener's TLS profile,
// its name or any of its values, differs between two generations.
func scrapeTLSChanged(old, next map[string]config.TLSProfile) bool {
	if len(old) == 0 && len(next) == 0 {
		return false
	}

	return !reflect.DeepEqual(old, next)
}
