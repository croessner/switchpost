package lookuphelper

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
)

// RunRole serves lookup.helper until ctx is done.
func RunRole(ctx context.Context, c config.Config, log *slog.Logger) error {
	h := c.LookupHelper
	if h.Socket == "" {
		return errors.New("lookup.helper.lookup.socket is required to run the lookup helper")
	}

	pools := map[string]*pgxpool.Pool{}

	defer func() {
		for _, p := range pools {
			p.Close()
		}
	}()

	maps := map[string]Provider{}

	for name, pc := range h.Providers {
		ref := string(pc.ProfileRef)

		pool, ok := pools[ref]
		if !ok {
			prof := c.PostgreSQL[ref]

			dir, port, err := config.PostgreSQLSocket(prof.Endpoint)
			if err != nil {
				return fmt.Errorf("lookup helper map %s: %w", name, err)
			}

			pool, err = OpenPostgreSQL(ctx, PostgreSQLConfig{
				SocketDir: dir, Port: port, Database: prof.Database, User: prof.Username,
				ConnectTimeout: prof.ConnectTimeout.Std(), StatementTimeout: prof.StatementTimeout.Std(),
				PoolSize: int32(prof.PoolSize), //nolint:gosec // bounded to 1000
			})
			if err != nil {
				return fmt.Errorf("lookup helper map %s: %w", name, err)
			}

			pools[ref] = pool
		}

		maps[name] = PostgreSQLMap{DB: pool, Query: pc.Query, Timeout: pc.Timeout.Std(), MaxRows: int(pc.MaxRows), MaxBytes: int(h.MaxReplyBytes) - len("OK ")}
	}

	peers := make([]uint32, 0, len(h.PeerUIDs))

	for _, u := range h.PeerUIDs {
		if u < 0 || u > math.MaxUint32 {
			return errors.New("lookup.peer_uids: a user ID is out of range")
		}

		peers = append(peers, uint32(u))
	}

	l, err := ipc.Listen(ipc.ListenConfig{Path: h.Socket, AllowedUIDs: peers})
	if err != nil {
		return fmt.Errorf("lookup helper: %w", err)
	}

	srv := &Server{Maps: maps, Log: log, Limits: Limits{
		MaxQuery: int(h.MaxQueryBytes), MaxReply: int(h.MaxReplyBytes), MaxDigits: int(h.MaxLengthDigits),
		IdleTimeout: h.IdleTimeout.Std(), MaxConnections: int(h.MaxConnections),
	}}

	log.Info("lookup helper serving", "maps", len(maps))

	return Accept(ctx, l, srv, log)
}

// Accept serves connections of l until ctx is done, then waits for the
// open ones.
func Accept(ctx context.Context, l *ipc.Listener, srv *Server, log *slog.Logger) error {
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()

	var wg sync.WaitGroup
	defer wg.Wait()

	failures := 0

	for {
		conn, uid, err := l.Accept()

		switch {
		case errors.Is(err, net.ErrClosed) || ctx.Err() != nil:
			return nil
		case errors.Is(err, ipc.ErrPeerRefused):
			log.Warn("lookup helper peer refused", "uid", uid)

			continue
		case err != nil:
			// A transient failure such as running out of descriptors
			// pauses instead of ending the program.
			// Logged once per hundred, like refused connections.
			if failures++; failures%100 == 1 {
				log.Warn("lookup helper accept failed", "error", err, "failures", failures)
			}

			select {
			case <-ctx.Done():
				return nil
			case <-time.After(100 * time.Millisecond):
			}

			continue
		}

		wg.Go(func() { srv.Serve(ctx, conn.NetConn()) })
	}
}
