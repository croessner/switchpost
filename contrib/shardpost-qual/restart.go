//go:build ignore

package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"sync/atomic"
	"time"

	"shardpost/internal/cephstore"
	"shardpost/internal/model"
	"shardpost/internal/sendqueue"
)

// openCeph opens ShardPost's RADOS store on the test cluster.
func openCeph(log *slog.Logger) (*cephstore.Store, error) {
	return cephstore.Open(cephstore.Config{MonHost: os.Getenv("SHARDPOST_TEST_CEPH_MON"), User: "admin", Key: os.Getenv("SHARDPOST_TEST_CEPH_KEY"),
		IndexPool: os.Getenv("SHARDPOST_TEST_CEPH_INDEX_POOL"), DataPool: os.Getenv("SHARDPOST_TEST_CEPH_DATA_POOL"),
		// The store applies its defaults to the connection only: the
		// sizes of ShardPost's own defaults (4 MiB chunks, 16 FTS
		// shards, server.mbox_shard_size).
		ChunkSize: cephstore.DefaultChunkSize, FTSShards: cephstore.DefaultFTSShards, ShardSize: 100000, KVIndex: model.KVIndexWrite}, log)
}

// settled notes which submissions ended, and how.
type settled struct {
	*book
	n atomic.Int32
}

func (s *settled) Settle(rec *sendqueue.Record) error {
	s.n.Add(1)

	return s.book.Settle(rec)
}

// runOwner is one life of the process that owns the scheduled submissions, whose
// records are on RADOS. The first one ("owner-first") schedules a submission for
// later, one it cancels, one the next life cancels, and one that is due at once; it
// serves until it is killed. The second one ("owner-second") cancels its part and
// serves until every submission has ended and the times of all have passed.
func runOwner(args []string, second bool) {
	f := parseSubmit(args)
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	cs, err := openCeph(log)
	if err != nil {
		panic(err)
	}

	kv, err := cs.AdminKV()
	if err != nil {
		panic(err)
	}

	accounts := cephUsers{cs}

	u, err := accounts.User("jmapowner")
	if err != nil {
		panic(err)
	}

	relay := &counting{r: &f.relay}
	bk := &settled{book: &book{recs: map[string]queued{}}}

	q, err := sendqueue.New(sendqueue.Options{KV: kv, Accounts: accounts, Relay: relay, Book: bk, Log: log, Poll: 100 * time.Millisecond, SendingTimeout: 5 * time.Second})
	if err != nil {
		panic(err)
	}

	if !second {
		first(q, u, f)
		q.Run(context.Background())

		return
	}

	if _, err := q.Cancel("jmapowner", "S0b2", "jmapowner"); err != nil {
		panic(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})

	go func() { defer close(stopped); q.Run(ctx) }()

	// The later one, the open one and the one cancelled here end in this life. The
	// leases of the killed process have to run out first.
	for deadline := time.Now().Add(6 * time.Minute); bk.n.Load() < 3 && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
	}

	// Long enough for a second dispatch, or that of a cancelled one, to show.
	time.Sleep(5 * time.Second)
	cancel()
	<-stopped

	out := map[string]any{"dispatches": relay.to, "records": bk.recs}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}

func first(q *sendqueue.Service, u model.User, f submitFlags) {
	now := time.Now()

	for id, s := range map[string]struct {
		to  string
		due time.Duration
	}{"S0a1": {"later@example.test", 20 * time.Second}, "S0b1": {"undone@example.test", 20 * time.Second}, "S0b2": {"undone-late@example.test", 25 * time.Second}, "S0c1": {"open@example.test", 0}} {
		if _, err := q.Schedule(u, sendqueue.Spec{Account: "jmapowner", ID: id, Release: now.Add(s.due), MailFrom: f.from, RcptTo: []string{s.to}, Raw: f.raw}); err != nil {
			panic(err)
		}
	}

	if _, err := q.Cancel("jmapowner", "S0b1", "jmapowner"); err != nil {
		panic(err)
	}
}
