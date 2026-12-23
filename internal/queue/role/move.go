package role

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/croessner/switchpost/internal/clock"
	"github.com/croessner/switchpost/internal/pgpool"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/queue/pgstore"
)

// Moving an instance's queue to another store (M15.5). The queue roles of both
// configurations are stopped: each store admits one owner, and the move is it.

// side is one end of a move.
type side struct {
	name     string
	phase    func(context.Context) (queue.MovePhase, error)
	source   func(context.Context) (queue.Movable, error)
	target   func(ctx context.Context, from, discard string) (queue.MoveTarget, error)
	activate func(context.Context) error
}

// moveSide describes the store that o configures.
func moveSide(o Options) (side, error) {
	sc, policy := o.Config.Store, retryPolicy(o.Config.Retry)

	if sc.Type == "file" {
		cfg := filestore.Config{Dir: sc.Directory, Retry: policy, MaxMessages: sc.MaxMessages, MaxBytes: sc.MaxBytes, Tuning: tuning(o.Config), Quotas: quotas(o)}

		return side{
			name:   sc.Directory,
			phase:  func(context.Context) (queue.MovePhase, error) { return filestore.Phase(cfg.Dir) },
			source: func(context.Context) (queue.Movable, error) { return filestore.Source(cfg) },
			target: func(_ context.Context, from, discard string) (queue.MoveTarget, error) {
				return filestore.Target(cfg, from, discard)
			},
			activate: func(context.Context) error { return filestore.Activate(cfg) },
		}, nil
	}

	cfg, err := pgConfig(o, policy)
	if err != nil {
		return side{}, err
	}

	return side{
		name:   "namespace " + sc.Namespace + " in " + cfg.Conn.Database + " at " + cfg.Conn.Endpoint(),
		phase:  func(ctx context.Context) (queue.MovePhase, error) { return pgstore.Phase(ctx, cfg) },
		source: func(ctx context.Context) (queue.Movable, error) { return pgstore.Source(ctx, cfg) },
		target: func(ctx context.Context, from, discard string) (queue.MoveTarget, error) {
			return pgstore.Target(ctx, cfg, from, discard)
		},
		activate: func(ctx context.Context) error { return pgstore.Activate(ctx, cfg) },
	}, nil
}

func sameStore(a, b Options) bool {
	x, y := a.Config.Store, b.Config.Store
	if x.Type != y.Type {
		return false
	}

	return x.Type == "file" && x.Directory == y.Directory ||
		x.Type != "file" && x.Namespace == y.Namespace && a.Profiles[string(x.ProfileRef)].Endpoint == b.Profiles[string(y.ProfileRef)].Endpoint &&
			a.Profiles[string(x.ProfileRef)].Database == b.Profiles[string(y.ProfileRef)].Database
}

// MoveStore moves the queue from the store of one configuration to that of another
// and accounts for it on out. Run again after an interruption, it starts over or,
// once the source was closed, only opens the target. discard names a move that was
// given up, whose complete copy in the target may go.
func MoveStore(ctx context.Context, from, to Options, discard string, out io.Writer) error {
	if sameStore(from, to) {
		return errors.New("both configurations name the same queue store")
	}

	src, err := moveSide(from)
	if err != nil {
		return err
	}

	dst, err := moveSide(to)
	if err != nil {
		return err
	}

	left, err := src.phase(ctx)
	if err != nil {
		return err
	}

	if left.Phase == queue.PhaseMoved {
		arrived, err := dst.phase(ctx)
		if err != nil {
			return err
		}

		if arrived.Phase != queue.PhaseComplete || arrived.ID != left.ID {
			return fmt.Errorf("the queue of %s was moved away already", src.name)
		}

		_, _ = fmt.Fprintf(out, "the queue had arrived at %s\n", dst.name)

		return dst.activate(ctx)
	}

	if err := moveJobs(ctx, src, dst, discard, out); err != nil {
		return err
	}

	if err := dst.activate(ctx); err != nil {
		return err
	}

	_, err = fmt.Fprintf(out, "%s now holds the queue; %s stays closed\n", dst.name, src.name)

	return err
}

// moveJobs fills the target and closes the source.
func moveJobs(ctx context.Context, src, dst side, discard string, out io.Writer) (err error) {
	s, err := src.source(ctx)
	if err != nil {
		return fmt.Errorf("source %s: %w", src.name, err)
	}

	defer func() { err = errors.Join(err, s.Close()) }()

	d, err := dst.target(ctx, src.name, discard)
	if err != nil {
		return fmt.Errorf("target %s: %w", dst.name, err)
	}

	defer func() { err = errors.Join(err, d.Close()) }()

	id := string(queue.NewAcceptanceID())

	n, err := queue.Move(ctx, s, d, id, src.name)
	if err != nil {
		return fmt.Errorf("nothing was moved, %s still holds the queue: %w", src.name, err)
	}

	_, _ = fmt.Fprintf(out, "jobs: %d (%d finished), recipients: %d (%d open, %d held), content: %d bytes, damaged before: %d; every job and its content compared\n",
		n.Jobs, n.Finished, n.Recipients, n.Open, n.Held, n.Bytes, n.Damaged)

	return s.Retire(ctx, id)
}

// pgConfig is the PostgreSQL store that o configures.
func pgConfig(o Options, policy queue.RetryPolicy) (pgstore.Config, error) {
	sc := o.Config.Store

	p, ok := o.Profiles[string(sc.ProfileRef)]
	if !ok {
		return pgstore.Config{}, fmt.Errorf("postgresql profile %q not found", sc.ProfileRef)
	}

	conn, err := pgpool.FromProfile(p, o.TLS)
	if err != nil {
		return pgstore.Config{}, err
	}

	return pgstore.Config{
		Conn: conn, Namespace: sc.Namespace, Shared: sc.Shared, Durability: p.Durability, AcceptTimeline: sc.AcceptTimeline, ReservedDispatch: int(p.ReservedDispatch),
		Clock: clock.System{}, Retry: policy, MaxMessages: sc.MaxMessages, MaxBytes: sc.MaxBytes, Tuning: tuning(o.Config), Hold: holdLimits(o.Config), Quotas: quotas(o),
	}, nil
}
