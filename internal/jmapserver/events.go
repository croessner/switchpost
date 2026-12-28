package jmapserver

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/metrics"
)

const (
	typeIdentity   = "Identity"
	typeSubmission = "EmailSubmission"

	eventPoll = 2 * time.Second
	// streamTime ends a stream, so that the credentials of its client are
	// checked again and an address changed at Nauthilus shows.
	streamTime = time.Hour
	// maxAccountStreams bounds one account's share of jmap.max_event_streams.
	maxAccountStreams = 16
	minPing           = 5 * time.Second
	maxPing           = 5 * time.Minute
	eventWrite        = 10 * time.Second
)

// events tells the open event streams (RFC 8620 §7.3) of changed states. One
// query per interval covers all accounts with streams.
type events struct {
	srv  *Server
	open *metrics.Gauge
	poke chan struct{}

	mu       sync.Mutex
	count    int
	accounts map[string]*watched
}

type watched struct {
	seen    revision
	known   bool
	streams map[chan revision]struct{} // each holds the latest one
}

func newEvents(s *Server, reg *metrics.Registry) *events {
	e := &events{srv: s, poke: make(chan struct{}, 1), accounts: map[string]*watched{}, open: reg.Gauge("switchpost_jmap_event_streams", "Open event streams of the JMAP submission server.")}
	e.open.Set(0)

	return e
}

// wake reads the states at once after a change by this process.
func (e *events) wake(string) {
	select {
	case e.poke <- struct{}{}:
	default:
	}
}

func (e *events) run(ctx context.Context) {
	tick := time.NewTicker(eventPoll)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-e.poke:
		}

		e.look(ctx)
	}
}

func (e *events) look(ctx context.Context) {
	e.mu.Lock()
	names := slices.Collect(maps.Keys(e.accounts))
	e.mu.Unlock()

	if len(names) == 0 {
		return
	}

	list, err := e.srv.store.revisions(ctx, names)
	if err != nil {
		if ctx.Err() == nil {
			e.srv.log.Warn("states for event streams not read", "error", err)
		}

		return
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	for _, r := range list {
		w := e.accounts[r.Account]
		if w == nil || w.known && w.seen == r {
			continue
		}

		w.seen, w.known = r, true

		for c := range w.streams {
			select {
			case <-c:
			default:
			}

			c <- r
		}
	}
}

func (e *events) join(account string) (<-chan revision, func(), bool) {
	e.mu.Lock()
	defer e.mu.Unlock()

	w := e.accounts[account]
	if e.count >= int(e.srv.settings.Limits.EventStreams) || w != nil && len(w.streams) >= maxAccountStreams {
		return nil, nil, false
	}

	if w == nil {
		w = &watched{streams: map[chan revision]struct{}{}}
		e.accounts[account] = w
	}

	c := make(chan revision, 1)
	w.streams[c] = struct{}{}
	e.count++
	e.open.Set(float64(e.count))

	return c, func() {
		e.mu.Lock()
		defer e.mu.Unlock()

		if delete(w.streams, c); len(w.streams) == 0 {
			delete(e.accounts, account)
		}

		e.count--
		e.open.Set(float64(e.count))
	}, true
}

// states are those of the types at a revision. Those of identities need
// Nauthilus and are read again only when the stored ones changed.
func (e *events) states(ctx context.Context, u *user, types []string, now revision, last map[string]string, seen revision) (map[string]string, error) {
	out := map[string]string{}

	for _, t := range types {
		switch {
		case t == typeSubmission:
			out[t] = stateString(now.State)
		case last != nil && now.IdentityRev == seen.IdentityRev:
			out[t] = last[t]
		default:
			ids, merr := (&turn{user: u, srv: e.srv}).identities(ctx)
			if merr != nil {
				return nil, merr
			}

			out[t] = ids.state()
		}
	}

	return out, nil
}

func eventID(states map[string]string) string {
	return states[typeSubmission] + "." + states[typeIdentity]
}

func pingOf(v string) (time.Duration, bool) {
	n, err := strconv.ParseUint(v, 10, 31)

	switch {
	case v == "" || err == nil && n == 0:
		return 0, true
	case err != nil:
		return 0, false
	}

	return min(max(time.Duration(n)*time.Second, minPing), maxPing), true
}

// subscription is what a client asks of the event source.
type subscription struct {
	types   []string
	ping    time.Duration
	closing bool // after the first change
}

func subscriptionOf(r *http.Request) (subscription, bool) {
	q := r.URL.Query()
	ping, ok := pingOf(q.Get("ping"))
	after := q.Get("closeafter")

	return subscription{types: wants(q.Get("types")), ping: ping, closing: after == "state"},
		ok && q.Get("types") != "" && (after == "" || after == "no" || after == "state")
}

// serve answers the event source.
func (e *events) serve(w http.ResponseWriter, r *http.Request, u *user) {
	sub, ok := subscriptionOf(r)
	if !ok {
		fail(w, &problem{Status: http.StatusBadRequest, Detail: "types, closeafter (state or no) and ping (seconds) are needed"})

		return
	}

	// The server would wait for a body before it answers.
	if r.ContentLength != 0 {
		fail(w, &problem{Status: http.StatusBadRequest, Detail: "the request has a body"})

		return
	}

	changed, leave, ok := e.join(u.account)
	if !ok {
		unavailableNow(w, "too many event streams")

		return
	}
	defer leave()

	s := &stream{events: e, subscription: sub, user: u, w: w, c: http.NewResponseController(w)}

	if err := s.begin(r.Context()); err != nil {
		e.srv.log.Warn("event stream not opened", "account", u.account, "error", err)
		unavailableNow(w, "the states cannot be read now")

		return
	}

	_ = s.c.SetReadDeadline(time.Time{}) // the request is complete; its deadline would end the stream

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")

	if s.write(": open\n\n") != nil {
		return
	}

	// A client that comes back learns at once what it missed.
	if id := r.Header.Get("Last-Event-ID"); id != "" && id != eventID(s.states) {
		if s.change(s.states) != nil || s.closing {
			return
		}
	}

	s.follow(r.Context(), changed)
}

// stream is one open event stream with the states its client knows.
type stream struct {
	subscription

	events *events
	user   *user
	w      http.ResponseWriter
	c      *http.ResponseController
	states map[string]string
	seen   revision
}

func (s *stream) begin(ctx context.Context) error {
	err := s.events.srv.identify(ctx, s.user, false)
	if err != nil {
		return err
	}

	list, err := s.events.srv.store.revisions(ctx, []string{s.user.account})
	if err != nil || len(list) != 1 {
		return errors.Join(errStoreUnavailable, err)
	}

	s.seen = list[0]
	s.states, err = s.events.states(ctx, s.user, s.types, s.seen, nil, revision{})

	return err
}

func (s *stream) follow(ctx context.Context, changed <-chan revision) {
	var pings <-chan time.Time

	if s.ping > 0 {
		t := time.NewTicker(s.ping)
		defer t.Stop()

		pings = t.C
	}

	end := time.NewTimer(streamTime)
	defer end.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-end.C:
			return
		case <-pings:
			if s.write(fmt.Sprintf("event: ping\ndata: {\"interval\":%d}\n\n", s.ping/time.Second)) != nil {
				return
			}
		case now := <-changed:
			// After an error the client connects again.
			if sent, err := s.update(ctx, now); err != nil || sent && s.closing {
				return
			}
		}
	}
}

// update announces the types whose state changed.
func (s *stream) update(ctx context.Context, now revision) (sent bool, _ error) {
	// It may have been read before the stream began.
	if now.State < s.seen.State || now.IdentityRev < s.seen.IdentityRev {
		return false, nil
	}

	next, err := s.events.states(ctx, s.user, s.types, now, s.states, s.seen)
	if err != nil {
		return false, err
	}

	news := map[string]string{}

	for t, st := range next {
		if st != s.states[t] {
			news[t] = st
		}
	}

	if s.states, s.seen = next, now; len(news) == 0 {
		return false, nil
	}

	return true, s.change(news)
}

func (s *stream) write(text string) error {
	_ = s.c.SetWriteDeadline(time.Now().Add(eventWrite))

	if _, err := strings.NewReader(text).WriteTo(s.w); err != nil {
		return err
	}

	return s.c.Flush()
}

func (s *stream) change(news map[string]string) error {
	raw, err := json.Marshal(map[string]any{"@type": "StateChange", "changed": map[string]any{s.user.id: news}}, json.Deterministic(true))
	if err != nil {
		return err
	}

	return s.write("event: state\nid: " + eventID(s.states) + "\ndata: " + string(raw) + "\n\n")
}
