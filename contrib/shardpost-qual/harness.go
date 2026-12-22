//go:build ignore

// Command spqual is the M4.1 WP-2 qualification server: ShardPost's own
// LMTP front-end (internal/lmtpd) and delivery service (internal/delivery)
// on its in-memory store, built inside an exported ShardPost tree by
// run.sh. It is not part of SwitchPost's build.
//
// Users: ok, box, other (stored), full (quota exhausted, 552 5.2.2),
// reject (Sieve reject, 550 5.7.1), temp (storage failure, 451 4.3.0)
// and flaky (storage failure at the first delivery only, then stored).
// GET /messages?user=NAME on the -dump socket returns the user's INBOX
// as a JSON array of raw messages.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"shardpost/internal/auth"
	"shardpost/internal/cephstore"
	"shardpost/internal/delivery"
	"shardpost/internal/lmtpd"
	"shardpost/internal/memstore"
	"shardpost/internal/model"
)

// users is the store as the delivery service and the dump see it.
type users interface {
	User(name string) (model.User, error)
}

// cephUsers is ShardPost's RADOS store behind the same interface, as its
// server adapts it.
type cephUsers struct{ *cephstore.Store }

func (s cephUsers) User(name string) (model.User, error) {
	u, err := s.Store.User(name)
	if err != nil {
		return nil, err
	}

	return u, nil
}

// failing makes the users temp and late fail at storage, and flaky once.
type failing struct {
	users
	flaky *atomic.Int32
	late  string
}

var errUnavailable = errors.New("spqual: storage unavailable")

func (f failing) User(name string) (model.User, error) {
	if name == "temp" || name != "" && name == f.late || (name == "flaky" && f.flaky.Add(1) == 1) {
		return nil, errUnavailable
	}

	return f.users.User(name)
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "submit":
			runSubmit(os.Args[2:])

			return
		case "race":
			runRace(os.Args[2:])

			return
		case "migrate":
			runMigrate(os.Args[2:])

			return
		case "sendqueue":
			runSendqueue(os.Args[2:])

			return
		}
	}

	sock := flag.String("socket", "", "LMTP Unix socket")
	dump := flag.String("dump", "", "dump Unix socket")
	deliveredTo := flag.String("delivered-to", delivery.DeliveredToFinal, "server.lmtp_delivered_to: final or none")
	failUser := flag.String("fail-user", "", "a user whose storage fails for the life of this process")
	returnPath := flag.Bool("return-path", true, "server.lmtp_return_path")
	ceph := flag.Bool("ceph", false, "keep mail in the RADOS store of the test cluster (SHARDPOST_TEST_CEPH_*) instead of memory")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	var store users

	if *ceph {
		cs, err := cephstore.Open(cephstore.Config{MonHost: os.Getenv("SHARDPOST_TEST_CEPH_MON"), User: "admin", Key: os.Getenv("SHARDPOST_TEST_CEPH_KEY"),
			IndexPool: os.Getenv("SHARDPOST_TEST_CEPH_INDEX_POOL"), DataPool: os.Getenv("SHARDPOST_TEST_CEPH_DATA_POOL"),
			// The store applies its defaults to the connection only: the
			// sizes of ShardPost's own defaults (4 MiB chunks, 16 FTS
			// shards, server.mbox_shard_size).
			ChunkSize: cephstore.DefaultChunkSize, FTSShards: cephstore.DefaultFTSShards, ShardSize: 100000}, log)
		if err != nil {
			panic(err)
		}

		defer func() {
			if cs.Drain(10 * time.Second) {
				cs.Close()
			}
		}()

		store = cephUsers{cs}
	} else {
		mem := memstore.New()
		store = mem

		full, _ := mem.User("full")
		if err := full.SetQuotaLimit(model.Quota{Bytes: 5}); err != nil {
			panic(err)
		}

		rej, _ := mem.User("reject")
		if err := rej.PutScript("s", `require "reject"; reject "not wanted";`); err != nil {
			panic(err)
		}

		if err := rej.SetActiveScript("s"); err != nil {
			panic(err)
		}
	}

	users := auth.Static{"ok": "x", "box": "x", "other": "x", "full": "x", "reject": "x", "temp": "x", "flaky": "x", "cephbox": "x", "cephok": "x", "cephlate": "x"}
	srv := lmtpd.NewServer("", &lmtpd.Backend{Delivery: &delivery.Service{Store: failing{store, &atomic.Int32{}, *failUser}, Log: log,
		ReturnPath: *returnPath, DeliveredTo: *deliveredTo}, Log: log, Host: "store.example.test", Auth: users}, nil, true)

	ln, err := net.Listen("unix", *sock)
	if err != nil {
		panic(err)
	}

	dl, err := net.Listen("unix", *dump)
	if err != nil {
		panic(err)
	}

	go func() { _ = srv.Serve(ln) }()

	go func() {
		_ = http.Serve(dl, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, err := store.User(r.URL.Query().Get("user"))
			if err != nil {
				http.Error(w, err.Error(), http.StatusNotFound)

				return
			}

			defer u.Close()

			out := []string{}

			if mb, err := u.Lookup("INBOX"); err == nil {
				metas, _ := u.ListMessages(mb.ID)
				for i := range metas {
					raw, _ := u.Read(&metas[i])
					out = append(out, string(raw))
				}
			}

			_ = json.NewEncoder(w).Encode(out)
		}))
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	<-stop

	_ = srv.Close()
	_, _ = io.Discard.Write(nil)
}
