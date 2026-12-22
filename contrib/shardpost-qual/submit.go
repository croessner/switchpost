//go:build ignore

// The M4.2 WP-3 commands of spqual: ShardPost's own SMTP submission
// client (internal/outbound.Relay, as its JMAP front-end and its send
// queue use it) and its send queue (internal/sendqueue) on the in-memory
// store, driven against a SwitchPost submission listener. Each command
// prints one JSON object; it never prints credentials or content.
//
//	spqual submit -addr A -server-name N -user U -pass-file F [-xclient L [-delegate]] [-client-addr IP] [-no-client-addr] -from S -to R1,R2 -msg FILE
//	spqual sendqueue (same flags): one due and one cancelled submission
//	spqual race (same flags): submissions cancelled as they become due, with two workers on one queue
//	spqual migrate (same flags): submissions queued for an XCLIENT relay, sent by the relay the flags describe
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"shardpost/internal/memstore"
	"shardpost/internal/outbound"
	"shardpost/internal/sendqueue"
)

type submitFlags struct {
	relay   outbound.Relay
	xclient string
	addr    string
	from    string
	to      []string
	raw     []byte
}

func parseSubmit(args []string) submitFlags {
	fs := flag.NewFlagSet("submit", flag.ExitOnError)
	addr := fs.String("addr", "", "host:port of the submission listener")
	name := fs.String("server-name", "", "TLS server name")
	user := fs.String("user", "", "service login")
	passFile := fs.String("pass-file", "", "file with the service password")
	xclient := fs.String("xclient", "", "XCLIENT LOGIN to send, or with -delegate the PLAIN authorization identity")
	delegate := fs.Bool("delegate", false, "name the user as PLAIN authorization identity instead of XCLIENT LOGIN (jmap.submission.delegate)")
	clientAddr := fs.String("client-addr", "", "the JMAP client's address")
	noClientAddr := fs.Bool("no-client-addr", false, "keep the client's address from the relay (jmap.submission.xclient_addr: false)")
	from := fs.String("from", "", "envelope sender")
	to := fs.String("to", "", "recipients, comma-separated")
	msg := fs.String("msg", "", "message file")
	_ = fs.Parse(args)

	pass, err := os.ReadFile(*passFile)
	if err != nil {
		panic(err)
	}

	raw, err := os.ReadFile(*msg)
	if err != nil {
		panic(err)
	}

	f := submitFlags{
		relay: outbound.Relay{Addr: *addr, HELO: "shardpost.example.test", StartTLS: true, ServerName: *name,
			User: *user, Password: strings.TrimSpace(string(pass)), Timeout: 10 * time.Second, DataTimeout: 20 * time.Second,
			Delegate: *delegate, NoClientAddr: *noClientAddr},
		xclient: *xclient, addr: *clientAddr, from: *from, to: strings.Split(*to, ","), raw: raw,
	}

	return f
}

// result is what a submission ended with, in the terms ShardPost's
// JMAP front-end uses.
type result struct {
	Stage     string         `json:"stage,omitempty"`
	Code      int            `json:"code,omitempty"`
	Accepted  bool           `json:"accepted"`
	Refused   map[string]int `json:"refused,omitempty"`
	Error     string         `json:"error,omitempty"`
	InData    bool           `json:"in_data,omitempty"`
	NoXClient bool           `json:"no_xclient,omitempty"`
}

func describe(rep *outbound.Report, err error) result {
	if err != nil {
		return result{Error: err.Error(), InData: errors.Is(err, outbound.ErrInData), NoXClient: errors.Is(err, outbound.ErrNoXClient)}
	}

	r := result{Stage: rep.Stage, Code: rep.Final.Code, Accepted: rep.Accepted(), Refused: map[string]int{}}
	for rc, rp := range rep.Refused {
		r.Refused[rc] = rp.Code
	}

	return r
}

func runSubmit(args []string) {
	f := parseSubmit(args)

	var as *outbound.XClient
	if f.xclient != "" {
		as = &outbound.XClient{Login: f.xclient, Addr: f.addr}
	}

	rep, err := f.relay.Submit(context.Background(), as, f.from, f.to, f.raw)
	_ = json.NewEncoder(os.Stdout).Encode(describe(rep, err))
}

// counting counts the relay conversations the workers start, in total and
// per first recipient.
type counting struct {
	r *outbound.Relay
	n atomic.Int32

	mu sync.Mutex
	to map[string]int
}

func (c *counting) Submit(ctx context.Context, as *outbound.XClient, from string, to []string, raw []byte) (*outbound.Report, error) {
	c.n.Add(1)

	c.mu.Lock()
	if c.to == nil {
		c.to = map[string]int{}
	}

	c.to[to[0]]++
	c.mu.Unlock()

	return c.r.Submit(ctx, as, from, to, raw)
}

// book records each submission as it ends (sendqueue.Book), because
// the worker removes ended records.
type book struct {
	mu   sync.Mutex
	recs map[string]queued
}

func (b *book) Settle(rec *sendqueue.Record) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.recs[rec.ID] = queued{State: string(rec.State), Unknown: rec.Unknown, Delivery: rec.Delivery}

	return nil
}

func (b *book) get(id string) (queued, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	r, ok := b.recs[id]

	return r, ok
}

type queued struct {
	State    string                        `json:"state"`
	Unknown  bool                          `json:"unknown,omitempty"`
	Delivery map[string]sendqueue.Delivery `json:"delivery,omitempty"`
}

func runSendqueue(args []string) {
	f := parseSubmit(args)
	store := memstore.New()

	u, err := store.User("jmap")
	if err != nil {
		panic(err)
	}

	relay := &counting{r: &f.relay}

	bk := &book{recs: map[string]queued{}}

	q, err := sendqueue.New(sendqueue.Options{KV: memstore.NewAdminKV(), Accounts: store, Relay: relay, Book: bk, Poll: 100 * time.Millisecond})
	if err != nil {
		panic(err)
	}

	now := time.Now()
	spec := sendqueue.Spec{Account: "jmap", MailFrom: f.from, RcptTo: f.to, Raw: f.raw}

	due, cancelled := spec, spec
	due.ID, due.Release = "S0d1", now
	cancelled.ID, cancelled.Release = "S0c1", now.Add(2*time.Second)

	for _, s := range []sendqueue.Spec{due, cancelled} {
		if _, err := q.Schedule(u, s); err != nil {
			panic(err)
		}
	}

	if _, err := q.Cancel("jmap", "S0c1", "jmap"); err != nil {
		panic(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})

	go func() { defer close(stopped); q.Run(ctx) }()

	// Past the cancelled one's release time, so a second dispatch would
	// show.
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := bk.get("S0d1"); ok && time.Since(now) > 4*time.Second {
			break
		}

		time.Sleep(100 * time.Millisecond)
	}

	// The undo window closed with the dispatch: a cancel now is refused
	// and changes nothing (no second cancellation window).
	lateCancel := "accepted"
	if _, err := q.Cancel("jmap", "S0d1", "jmap"); err != nil {
		lateCancel = "refused"
	}

	cancel()
	<-stopped

	out := map[string]any{"dispatches": relay.n.Load(), "late_cancel": lateCancel}

	for _, id := range []string{"S0d1", "S0c1"} {
		r, ok := bk.get(id)
		if !ok {
			r.State = "not settled"
		}

		out[id] = r
	}

	_ = json.NewEncoder(os.Stdout).Encode(out)
}

// raceCount is the number of submissions of the race.
const raceCount = 80

// runRace schedules submissions that fall due over two seconds and
// cancels each at its own due time, while two workers share the queue: a
// submission is either cancelled and never sent or sent once.
func runRace(args []string) {
	f := parseSubmit(args)
	store := memstore.New()

	u, err := store.User("jmap")
	if err != nil {
		panic(err)
	}

	relay := &counting{r: &f.relay}
	bk := &book{recs: map[string]queued{}}
	kv := memstore.NewAdminKV()
	services := make([]*sendqueue.Service, 2)

	for i := range services {
		if services[i], err = sendqueue.New(sendqueue.Options{KV: kv, Accounts: store, Relay: relay, Book: bk, Poll: 20 * time.Millisecond}); err != nil {
			panic(err)
		}
	}

	start := time.Now().Add(500 * time.Millisecond)
	due := func(i int) time.Time { return start.Add(time.Duration(i) * 25 * time.Millisecond) }
	id := func(i int) string { return fmt.Sprintf("S0a%02x", i) }
	rcpt := func(i int) string { return fmt.Sprintf("race%d@example.test", i) }

	for i := range raceCount {
		if _, err := services[0].Schedule(u, sendqueue.Spec{Account: "jmap", ID: id(i), Release: due(i), MailFrom: f.from, RcptTo: []string{rcpt(i)}, Raw: f.raw}); err != nil {
			panic(err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())

	var workers, cancels sync.WaitGroup

	for _, s := range services {
		workers.Add(1)

		go func() { defer workers.Done(); s.Run(ctx) }()
	}

	accepted := make([]bool, raceCount)

	for i := range raceCount {
		cancels.Add(1)

		go func() {
			defer cancels.Done()

			// From 60 ms before to 60 ms after the due time.
			time.Sleep(time.Until(due(i).Add(time.Duration(i%7-3) * 20 * time.Millisecond)))

			_, err := services[i%2].Cancel("jmap", id(i), "jmap")
			accepted[i] = err == nil
		}()
	}

	cancels.Wait()

	settled := func() int {
		n := 0

		for i := range raceCount {
			if _, ok := bk.get(id(i)); ok {
				n++
			}
		}

		return n
	}

	for deadline := time.Now().Add(30 * time.Second); settled() < raceCount && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}

	// Long enough for a second dispatch to show.
	time.Sleep(2 * time.Second)
	cancel()
	workers.Wait()

	out := struct {
		Cancelled, Sent int
		Wrong           []string
	}{}

	relay.mu.Lock()
	defer relay.mu.Unlock()

	for i := range raceCount {
		r, _ := bk.get(id(i))
		n := relay.to[rcpt(i)]

		switch {
		case accepted[i] && r.State == "canceled" && n == 0:
			out.Cancelled++
		case !accepted[i] && r.State == "final" && !r.Unknown && n == 1:
			out.Sent++
		default:
			out.Wrong = append(out.Wrong, fmt.Sprintf("%s: cancel accepted %t, state %q, %d dispatches", id(i), accepted[i], r.State, n))
		}
	}

	_ = json.NewEncoder(os.Stdout).Encode(out)
}

// runMigrate queues submissions as the XCLIENT path did, with the user
// and the client's address, and lets the relay of the flags send them:
// the change of the path meets old submissions.
func runMigrate(args []string) {
	f := parseSubmit(args)
	store := memstore.New()

	u, err := store.User("jmap")
	if err != nil {
		panic(err)
	}

	relay := &counting{r: &f.relay}
	bk := &book{recs: map[string]queued{}}

	q, err := sendqueue.New(sendqueue.Options{KV: memstore.NewAdminKV(), Accounts: store, Relay: relay, Book: bk, Poll: 50 * time.Millisecond})
	if err != nil {
		panic(err)
	}

	spec := sendqueue.Spec{Account: "jmap", ID: "S0e1", Release: time.Now(), MailFrom: f.from, RcptTo: f.to, Raw: f.raw,
		XClient: true, Login: f.xclient, ClientAddr: "192.0.2.7"}
	if _, err := q.Schedule(u, spec); err != nil {
		panic(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})

	go func() { defer close(stopped); q.Run(ctx) }()

	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if _, ok := bk.get("S0e1"); ok {
			break
		}
	}

	cancel()
	<-stopped

	r, _ := bk.get("S0e1")
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"dispatches": relay.n.Load(), "state": r.State, "unknown": r.Unknown})
}
