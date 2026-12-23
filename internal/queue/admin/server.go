//go:build unix

package admin

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/timing"
)

// Store is what the management API needs of the queue store; only the
// queue manager, which owns the store, serves it. HoldChecked compares
// the expected version in the same step as the write.
type Store interface {
	Job(ctx context.Context, qid queue.QueueID) (queue.Job, bool, error)
	HoldChecked(ctx context.Context, qid queue.QueueID, rcpts []int, lock string, release bool, version string) ([]int, string, error)
	ChangeChecked(ctx context.Context, qid queue.QueueID, rcpts []int, c queue.Change, version string) ([]int, string, error)
	Jobs(ctx context.Context, after queue.QueueID, limit int) ([]queue.QueueID, error)
	Events(ctx context.Context, qid queue.QueueID, from, count int) ([]queue.Event, error)
	CopyFailures(ctx context.Context, after int64, limit int, pending bool) ([]queue.CopyFailure, error)
}

// ConfigControl plans (Check) and activates (Activate) the configuration
// candidate on disk through the role's reloader, the same path SIGHUP
// takes (M4.5 WP-2b). An error refuses the candidate; the plan says why.
// Activate compares expected with the active generation in the
// reloader's own step and refuses a mismatch with ErrStaleGeneration.
type ConfigControl interface {
	Check(ctx context.Context) (ConfigPlan, error)
	Activate(ctx context.Context, expected string) (ConfigPlan, error)
}

// ErrStaleGeneration refuses an activation planned against another
// generation than the active one.
var ErrStaleGeneration = errors.New("the active generation changed since the plan; check again")

// ErrReloaderBusy reports that no candidate was judged: the reloader did
// not answer in time or the queue manager is stopping.
var ErrReloaderBusy = errors.New("the reloader did not take the request")

// Explainer runs the active generation's ops.explain bindings over the
// events of one job (M4.5 WP-3); ErrNoExplainer means none is bound.
type Explainer interface {
	Explain(ctx context.Context, qid string, events []Event, question string) ([]Explanation, error)
}

// ErrNoExplainer reports that no ops.explain binding is active.
var ErrNoExplainer = errors.New("no ops.explain binding is active")

// maxBody bounds a request body.
const maxBody = 4 << 10

// Server serves the management API of one instance.
type Server struct {
	Store    Store
	Instance string
	// Generation reports the active configuration generation; it moves
	// with each activated reload.
	Generation func() uint64
	// Config serves check and activate; nil answers unavailable.
	Config ConfigControl
	// Explain answers GET /v1/jobs/{qid}/explain; nil answers not found.
	Explain Explainer
	// Route reports a route of the active configuration, to which an operator
	// may move recipients; nil knows none.
	Route func(name string) bool
	// Now is the clock of the age filters; nil is the host's.
	Now func() time.Time
	// Grants are the permissions of each admitted user ID.
	Grants map[uint32][]string
	// Principals are the permissions of each client certificate name on
	// the remote listener, already limited to its cap (M4.5 WP-2d).
	Principals map[string][]string
	Log        *slog.Logger
	// Audit receives every mutation record at a level no logging.level
	// filters; nil uses Log.
	Audit *slog.Logger
	// Timeout bounds one store call; default 10s.
	Timeout time.Duration

	// inflight counts running handlers, so Serve returns only after the
	// last one left the store; closed, set under closeMu before the wait,
	// refuses a handler that arrives later.
	inflight sync.WaitGroup
	closeMu  sync.Mutex
	closed   bool
	// listeners counts the serving listeners; the last one to end closes
	// the server and joins its handlers, also after an accept error.
	listeners atomic.Int32
	// busy bounds concurrent requests to MaxInflight.
	busy     chan struct{}
	busyOnce sync.Once
}

// MaxInflight bounds concurrent management requests per instance.
const MaxInflight = 4

func (s *Server) slots() chan struct{} {
	s.busyOnce.Do(func() { s.busy = make(chan struct{}, MaxInflight) })

	return s.busy
}

type uidKey struct{}

// remoteKey marks a connection of the remote listener, whose peer is its
// verified client certificate.
type remoteKey struct{}

// Peer is a verified caller: a local user ID or a remote certificate.
type Peer struct {
	UID       uint32
	Remote    bool
	Principal string
	Perms     []string
}

// attr is the peer's identity for a log line.
func (p Peer) attr() slog.Attr {
	if p.Remote {
		return slog.String("principal", p.Principal)
	}

	return slog.Any("uid", p.UID)
}

// peer identifies the caller of r. A remote caller's names are the common
// name and DNS names of its verified certificate, as the TLS reporting
// service reads them, in lower case (Principals keys are lower case); its
// rights are those of every matching principal.
func (s *Server) peer(r *http.Request) (Peer, bool) {
	if r.Context().Value(remoteKey{}) != nil {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
			return Peer{Remote: true}, false
		}

		leaf := r.TLS.VerifiedChains[0][0]
		p := Peer{Remote: true}

		var names []string

		for _, n := range append([]string{leaf.Subject.CommonName}, leaf.DNSNames...) {
			n = strings.ToLower(n)

			perms, ok := s.Principals[n]
			if !ok || n == "" || slices.Contains(names, n) {
				continue
			}

			names = append(names, n)

			for _, perm := range perms {
				if !slices.Contains(p.Perms, perm) {
					p.Perms = append(p.Perms, perm)
				}
			}
		}

		slices.Sort(p.Perms)
		p.Principal = strings.Join(names, ",")

		if p.Principal == "" {
			p.Principal = bounded(leaf.Subject.CommonName)
		}

		return p, len(names) > 0
	}

	uid, ok := r.Context().Value(uidKey{}).(uint32)

	return Peer{UID: uid, Perms: slices.Clone(s.Grants[uid])}, ok
}

// uidConn carries the peer's user ID the socket verified.
type uidConn struct {
	net.Conn
	uid uint32
}

// listener adapts an ipc.Listener: a refused peer is logged and closed
// there, and accepting goes on.
type listener struct {
	l   *ipc.Listener
	log *slog.Logger
}

func (a listener) Accept() (net.Conn, error) {
	for {
		c, uid, err := a.l.Accept()
		if errors.Is(err, ipc.ErrPeerRefused) {
			a.log.Warn("admin peer refused", "uid", uid)

			continue
		}

		if err != nil {
			return nil, err
		}

		return &uidConn{Conn: c.NetConn(), uid: uid}, nil
	}
}

func (a listener) Close() error   { return a.l.Close() }
func (a listener) Addr() net.Addr { return &net.UnixAddr{Net: "unix"} }

// Serve answers requests on l until ctx ends; it closes l.
func (s *Server) Serve(ctx context.Context, l *ipc.Listener) error {
	return s.serve(ctx, listener{l: l, log: s.Log}, func(ctx context.Context, c net.Conn) context.Context {
		if uc, ok := c.(*uidConn); ok {
			return context.WithValue(ctx, uidKey{}, uc.uid)
		}

		return ctx
	})
}

// ServeRemote answers requests over mutual TLS on l until ctx ends (M4.5
// WP-2d); cfg must require and verify client certificates. It closes l.
func (s *Server) ServeRemote(ctx context.Context, l net.Listener, cfg *tls.Config) error {
	if cfg == nil || cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		_ = l.Close()

		return errors.New("remote administration needs verified client certificates")
	}

	// Bound the connections that may hold a handshake before a
	// certificate is checked.
	return s.serve(ctx, tls.NewListener(limit(l, MaxRemoteConns), cfg), func(ctx context.Context, _ net.Conn) context.Context {
		return context.WithValue(ctx, remoteKey{}, true)
	})
}

// limitListener admits at most cap(sem) open connections; Accept waits
// for a free one (the standard library has no such bound).
type limitListener struct {
	net.Listener
	sem  chan struct{}
	done chan struct{}
	once sync.Once
}

func limit(l net.Listener, n int) net.Listener {
	return &limitListener{Listener: l, sem: make(chan struct{}, n), done: make(chan struct{})}
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}

	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem

		return nil, err
	}

	return &limitConn{Conn: c, release: sync.OnceFunc(func() { <-l.sem })}, nil
}

func (l *limitListener) Close() error {
	l.once.Do(func() { close(l.done) })

	return l.Listener.Close()
}

// limitConn frees its slot once when closed.
type limitConn struct {
	net.Conn
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.release()

	return err
}

func (s *Server) serve(ctx context.Context, l net.Listener, connCtx func(context.Context, net.Conn) context.Context) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute,
		MaxHeaderBytes: 8 << 10,
		ErrorLog:       slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug),
		ConnContext:    connCtx,
	}

	s.listeners.Add(1)

	served := make(chan error, 1)

	go func() { served <- srv.Serve(l) }()

	var err error

	select {
	case <-ctx.Done():
	case err = <-served:
	}

	// Shutdown waits for idle connections; the handlers themselves are
	// joined below, bounded by the store timeout, so the store is never
	// closed under a running mutation.
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	if srv.Shutdown(sctx) != nil {
		_ = srv.Close()
	}

	// A stop or the end of the last listener closes the server; a failed
	// listener leaves the other one serving.
	if last := s.listeners.Add(-1) == 0; ctx.Err() != nil || last {
		s.closeMu.Lock()
		s.closed = true
		s.closeMu.Unlock()

		s.inflight.Wait()
	}

	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}

	return nil
}

// Handler is the API's routes; a request without a verified peer user ID
// is refused.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", timed("status", s.guard(PermInspect, s.status)))
	mux.HandleFunc("GET /v1/jobs", timed("list", s.guard(PermInspect, s.list)))
	mux.HandleFunc("GET /v1/jobs/{qid}", timed("inspect", s.guard(PermInspect, s.job)))
	mux.HandleFunc("GET /v1/jobs/{qid}/events", timed("history", s.guard(PermInspect, s.events)))
	mux.HandleFunc("GET /v1/jobs/{qid}/explain", timed("explain", s.guard(PermInspect, s.explain)))
	mux.HandleFunc("GET /v1/copy-failures", timed("copy_failures", s.guard(PermInspect, s.copyFailures)))
	mux.HandleFunc("POST /v1/config/check", timed("config_check", s.guard(PermSimulate, s.configCheck)))
	mux.HandleFunc("POST /v1/config/activate", timed("config_activate", s.guard(PermActivate, s.configActivate)))
	mux.HandleFunc("POST /v1/jobs/{qid}/hold", timed("hold", s.guard(PermMutate, s.mutate("hold"))))
	mux.HandleFunc("POST /v1/jobs/{qid}/release", timed("release", s.guard(PermMutate, s.mutate("release"))))
	mux.HandleFunc("POST /v1/jobs/{qid}/retry", timed("retry", s.guard(PermMutate, s.mutate("retry"))))
	mux.HandleFunc("POST /v1/jobs/{qid}/cancel", timed("cancel", s.guard(PermCancel, s.mutate("cancel"))))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		problem(w, http.StatusNotFound, CodeNotFound, "no such operation")
	})

	return mux
}

// timed records an operation's requests by reply class.
func timed(operation string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, op := timing.Start(r.Context(), timing.API, operation)
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}

		defer func() { op.End(timing.ReplyClass(sw.code)) }()

		h(sw, r.WithContext(ctx))
	}
}

// statusWriter remembers the status of an answer.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	w.code = code
	w.ResponseWriter.WriteHeader(code)
}

// guard checks the peer's permission before h runs.
func (s *Server) guard(perm string, h func(http.ResponseWriter, *http.Request, Peer)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.closeMu.Lock()
		if s.closed {
			s.closeMu.Unlock()
			problem(w, http.StatusServiceUnavailable, CodeUnavailable, "the queue manager is stopping")

			return
		}

		s.inflight.Add(1)
		s.closeMu.Unlock()

		defer s.inflight.Done()

		p, ok := s.peer(r)
		if want := r.Header.Get(InstanceHeader); want != "" && want != s.Instance {
			s.Log.Warn("admin request refused", p.attr(), "verified", ok, "operation", r.Method+" "+r.Pattern, "instance", bounded(want))
			problem(w, http.StatusForbidden, CodeForbidden, "this queue manager serves instance "+s.Instance)

			return
		}

		if !ok || !slices.Contains(p.Perms, perm) {
			s.Log.Warn("admin request refused", p.attr(), "verified", ok, "operation", r.Method+" "+r.Pattern, "permission", perm)
			problem(w, http.StatusForbidden, CodeForbidden, "the peer lacks the "+perm+" permission")

			return
		}

		// A few requests at a time: management never takes the store
		// connections mail flow needs.
		select {
		case s.slots() <- struct{}{}:
			defer func() { <-s.slots() }()
		default:
			problem(w, http.StatusServiceUnavailable, CodeUnavailable, "too many management requests; try again")

			return
		}

		h(w, r, p)
	}
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request, p Peer) {
	var gen string
	if s.Generation != nil {
		gen = strconv.FormatUint(s.Generation(), 10)
	}

	st := Status{Instance: s.Instance, Generation: gen, Principal: p.Principal, Permissions: p.Perms}
	if !p.Remote {
		st.UID = &p.UID
	}

	answer(w, http.StatusOK, st)
}

func (s *Server) job(w http.ResponseWriter, r *http.Request, p Peer) {
	j, ok := s.load(w, r)
	if !ok {
		return
	}

	s.Log.Debug("admin query", p.attr(), "operation", "inspect", "qid", j.QID)
	answer(w, http.StatusOK, view(j))
}

// events answers one page of a job's attempt history (M4.5 WP-2c): the
// recorded outcomes of up to limit recipients from the from-th, each
// with its evidence ID, by recipient and oldest first; next names the
// first recipient of the following page.
func (s *Server) events(w http.ResponseWriter, r *http.Request, p Peer) {
	out, ok := s.history(w, r)
	if !ok {
		return
	}

	s.Log.Debug("admin query", p.attr(), "operation", "history", "qid", out.QueueID, "events", len(out.Events))
	answer(w, http.StatusOK, out)
}

// history reads one page of a job's recorded events; it answers the
// error itself.
func (s *Server) history(w http.ResponseWriter, r *http.Request) (History, bool) {
	from, limit, msg := historyQuery(r)
	if msg != "" {
		problem(w, http.StatusBadRequest, CodeInvalid, msg)

		return History{}, false
	}

	j, ok := s.load(w, r)
	if !ok {
		return History{}, false
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.timeout())
	defer cancel()

	ev, err := s.Store.Events(ctx, queue.QueueID(j.QID), from, limit)

	switch {
	case errors.Is(err, queue.ErrNoJob):
		problem(w, http.StatusNotFound, CodeNotFound, "no such queue ID")

		return History{}, false
	case err != nil:
		problem(w, http.StatusServiceUnavailable, CodeUnavailable, "the queue store did not answer")

		return History{}, false
	}

	out := History{QueueID: j.QID, Events: make([]Event, 0, len(ev))}
	if from+limit < len(j.Rcpts) {
		out.Next = from + limit
	}

	for _, e := range ev {
		out.Events = append(out.Events, Event{
			ID: e.ID(), Recipient: e.Recipient, Attempt: e.Attempt, At: e.At, Route: e.Route,
			State: e.State, Code: e.Code, Enhanced: e.Enhanced, Reason: e.Reason, Evidence: e.Evidence,
		})
	}

	return out, true
}

// explain answers what the ops.explain bindings infer from one page of a
// job's history (M4.5 WP-3); the question is optional free text the
// bindings read, at most MaxQuestion printable characters. It changes
// nothing.
func (s *Server) explain(w http.ResponseWriter, r *http.Request, p Peer) {
	question := r.URL.Query().Get("question")
	if utf8.RuneCountInString(question) > MaxQuestion || !printable(question) {
		problem(w, http.StatusBadRequest, CodeInvalid, "question must be at most "+strconv.Itoa(MaxQuestion)+" printable characters")

		return
	}

	if s.Explain == nil {
		problem(w, http.StatusNotFound, CodeNotFound, ErrNoExplainer.Error())

		return
	}

	h, ok := s.history(w, r)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.timeout())
	defer cancel()

	ex, err := s.Explain.Explain(ctx, h.QueueID, h.Events, question)

	switch {
	case errors.Is(err, ErrNoExplainer):
		problem(w, http.StatusNotFound, CodeNotFound, err.Error())

		return
	case err != nil:
		problem(w, http.StatusServiceUnavailable, CodeUnavailable, "the explanation is unavailable")

		return
	}

	s.Log.Debug("admin query", p.attr(), "operation", "explain", "qid", h.QueueID, "events", len(h.Events), "explanations", len(ex))
	answer(w, http.StatusOK, Explained{QueueID: h.QueueID, Inferred: true, Explanations: ex, Next: h.Next})
}

// historyQuery reads the history's from (default 0) and limit (recipients
// per page, default DefaultPage, at most MaxPage).
func historyQuery(r *http.Request) (from, limit int, msg string) {
	q := r.URL.Query()
	limit = DefaultPage

	if v := q.Get("from"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 1<<30 {
			return 0, 0, "from must be a recipient index"
		}

		from = n
	}

	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxPage {
			return 0, 0, "limit must be 1 to " + strconv.Itoa(MaxPage)
		}

		limit = n
	}

	return from, limit, ""
}

// list answers one page of the job listing: the store's next page of
// queue IDs after the cursor, filtered by state and hold. A page may hold
// fewer matches than scanned; next continues the scan.
func (s *Server) list(w http.ResponseWriter, r *http.Request, p Peer) {
	lq, msg := listQuery(r)
	if msg != "" {
		problem(w, http.StatusBadRequest, CodeInvalid, msg)

		return
	}

	after, limit := lq.After, lq.Limit

	ctx, cancel := context.WithTimeout(r.Context(), s.timeout())
	defer cancel()

	qids, err := s.Store.Jobs(ctx, queue.QueueID(after), limit)
	if err != nil {
		problem(w, http.StatusServiceUnavailable, CodeUnavailable, "the queue store did not answer")

		return
	}

	out := JobList{Jobs: []JobSummary{}}

	for _, qid := range qids {
		j, ok, err := s.Store.Job(ctx, qid)
		if err != nil {
			problem(w, http.StatusServiceUnavailable, CodeUnavailable, "the queue store did not answer")

			return
		}

		// A job may end, or its content be released, between the listing
		// and its read.
		if !ok || j.ContentReleased {
			continue
		}

		if rcpts, ok := lq.matches(j, s.now()); ok {
			m := summary(j)
			m.Matched = rcpts
			out.Jobs = append(out.Jobs, m)
		}
	}

	if len(qids) == limit {
		out.Next = string(qids[len(qids)-1])
	}

	s.Log.Debug("admin query", p.attr(), "operation", "list", "scanned", len(qids), "matched", len(out.Jobs))
	answer(w, http.StatusOK, out)
}

// copyFailures lists the durable failure records of automatic copies.
func (s *Server) copyFailures(w http.ResponseWriter, r *http.Request, p Peer) {
	q := r.URL.Query()
	after, limit := int64(0), DefaultPage

	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxPage {
			problem(w, http.StatusBadRequest, CodeInvalid, "limit must be 1 to "+strconv.Itoa(MaxPage))

			return
		}

		limit = n
	}

	if v := q.Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			problem(w, http.StatusBadRequest, CodeInvalid, "after must be a sequence number")

			return
		}

		after = n
	}

	pending := q.Get("pending")
	if pending != "" && pending != "true" && pending != "false" {
		problem(w, http.StatusBadRequest, CodeInvalid, "pending must be true or false")

		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.timeout())
	defer cancel()

	list, err := s.Store.CopyFailures(ctx, after, limit, pending == "true")
	if err != nil {
		problem(w, http.StatusServiceUnavailable, CodeUnavailable, "the queue store did not answer")

		return
	}

	out := CopyFailureList{Failures: []CopyFailure{}}

	for _, f := range list {
		out.Failures = append(out.Failures, CopyFailure{
			Sequence: f.Seq, QueueID: f.QID, Recipient: f.Recipient, Route: f.Route, At: f.At.UTC(),
			Code: f.Code, Enhanced: f.Enhanced, Reason: f.Reason, Escalated: f.Escalated,
		})
	}

	if len(list) == limit {
		out.Next = list[len(list)-1].Seq
	}

	s.Log.Debug("admin query", p.attr(), "operation", "copy_failures", "listed", len(out.Failures))
	answer(w, http.StatusOK, out)
}

// listQuery reads the listing's query parameters; a message reports the
// first invalid one.
func listQuery(r *http.Request) (ListOptions, string) {
	q := r.URL.Query()
	o := ListOptions{After: q.Get("after"), State: q.Get("state"), Held: q.Get("held"), Route: q.Get("route"), Domain: q.Get("domain"), Limit: DefaultPage}

	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxPage {
			return o, "limit must be 1 to " + strconv.Itoa(MaxPage)
		}

		o.Limit = n
	}

	switch {
	case o.After != "" && !validQID(o.After):
		return o, "malformed cursor"
	case o.State != "" && !slices.Contains(states, queue.State(o.State)):
		return o, "unknown recipient state"
	case o.Held != "" && o.Held != "true" && o.Held != "false":
		return o, "held must be true or false"
	}

	msg := o.moreFilters(q)

	return o, msg
}

// moreFilters reads the filters by route, domain and age.
func (o *ListOptions) moreFilters(q url.Values) string {
	switch {
	case !validName(o.Route):
		return "malformed route name"
	case len(o.Domain) > 255 || !printable(o.Domain):
		return "malformed domain"
	}

	for name, d := range map[string]*time.Duration{"older_than": &o.OlderThan, "newer_than": &o.NewerThan} {
		if v := q.Get(name); v != "" {
			var err error
			if *d, err = time.ParseDuration(v); err != nil || *d <= 0 {
				return name + " must be a duration such as 36h"
			}
		}
	}

	return ""
}

// matches applies the filters. With one that selects recipients it returns those
// that match all of them.
func (o ListOptions) matches(j queue.Job, now time.Time) ([]int, bool) {
	age := now.Sub(j.AcceptedAt)

	if o.Held != "" && j.Held != (o.Held == "true") || o.OlderThan > 0 && age < o.OlderThan || o.NewerThan > 0 && age > o.NewerThan {
		return nil, false
	}

	if o.State == "" && o.Route == "" && o.Domain == "" {
		return nil, true
	}

	var out []int

	for i := range j.Rcpts {
		if o.selects(j, i) {
			out = append(out, i)
		}
	}

	return out, len(out) > 0
}

// selects reports that recipient i matches the state, route and domain.
func (o ListOptions) selects(j queue.Job, i int) bool {
	return (o.State == "" || j.Rcpts[i].State == queue.State(o.State)) && (o.Route == "" || j.RouteOf(i) == o.Route) &&
		(o.Domain == "" || queue.Domain(j.Env.Recipients[i].Effective) == config.DomainKey(o.Domain))
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}

	return time.Now()
}

// states are the recipient states a listing filters by.
var states = []queue.State{
	queue.StateReady, queue.StateActive, queue.StateDeferred, queue.StateUncertain,
	queue.StateDelivered, queue.StateRelayed, queue.StateFailed,
}

func (s *Server) configCheck(w http.ResponseWriter, r *http.Request, p Peer) {
	if s.Config == nil {
		problem(w, http.StatusServiceUnavailable, CodeUnavailable, "this queue manager does not reload")

		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.timeout())
	defer cancel()

	plan, err := s.Config.Check(ctx)
	s.Log.Info("admin query", p.attr(), "operation", "config check", "changed", len(plan.Changed), "restart", plan.Restart, "error", errText(err))

	if errors.Is(err, ErrReloaderBusy) {
		problem(w, http.StatusServiceUnavailable, CodeUnavailable, "the reloader is busy or stopping; try again")

		return
	}

	if err != nil && len(plan.Restart) == 0 {
		problem(w, http.StatusConflict, CodeRefused, bounded(err.Error()))

		return
	}

	// A candidate that needs a restart is a valid plan: it lists why.
	answer(w, http.StatusOK, plan)
}

func (s *Server) configActivate(w http.ResponseWriter, r *http.Request, p Peer) {
	audit := func(reason, outcome string, plan ConfigPlan) {
		s.audit().Info("admin audit", p.attr(), "operation", "activate", "reason", reason, "outcome", outcome,
			"generation", plan.Generation, "changed", len(plan.Changed), "restart", plan.Restart)
	}

	var a Activation

	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBody))
	dec.DisallowUnknownFields()

	if err := dec.Decode(&a); err != nil || !ended(dec) || !validReason(a.Reason) || a.ExpectedGeneration == "" {
		audit("", CodeInvalid, ConfigPlan{})
		problem(w, http.StatusBadRequest, CodeInvalid, "a reason of 1 to 200 printable characters and the expected generation are required")

		return
	}

	if s.Config == nil {
		audit(a.Reason, CodeUnavailable, ConfigPlan{})
		problem(w, http.StatusServiceUnavailable, CodeUnavailable, "this queue manager does not reload")

		return
	}

	// The activation completes once started: a client that goes away
	// does not leave it half applied.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), s.timeout())
	defer cancel()

	plan, err := s.Config.Activate(ctx, a.ExpectedGeneration)

	switch {
	case errors.Is(err, ErrReloaderBusy):
		audit(a.Reason, CodeUnavailable, plan)
		problem(w, http.StatusServiceUnavailable, CodeUnavailable, "the reloader is busy or stopping; nothing was activated")

		return
	case errors.Is(err, ErrStaleGeneration):
		audit(a.Reason, CodeStale, plan)
		problem(w, http.StatusConflict, CodeStale, "generation "+plan.Generation+" is active, not "+a.ExpectedGeneration+"; check again")

		return
	case err != nil:
		audit(a.Reason, CodeRefused, plan)
		problem(w, http.StatusConflict, CodeRefused, bounded(err.Error()))

		return
	}

	audit(a.Reason, "activated", plan)
	answer(w, http.StatusOK, plan)
}

func errText(err error) string {
	if err == nil {
		return ""
	}

	return err.Error()
}

// bounded cuts a refusal message to 1000 bytes.
func bounded(s string) string {
	if len(s) > 1000 {
		return s[:1000] + "..."
	}

	return s
}

// load reads the job the path names; it answers the error itself.
func (s *Server) load(w http.ResponseWriter, r *http.Request) (queue.Job, bool) {
	qid := r.PathValue("qid")
	if !validQID(qid) {
		problem(w, http.StatusBadRequest, CodeInvalid, "malformed queue ID")

		return queue.Job{}, false
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.timeout())
	defer cancel()

	j, ok, err := s.Store.Job(ctx, queue.QueueID(qid))

	switch {
	case err != nil:
		problem(w, http.StatusServiceUnavailable, CodeUnavailable, "the queue store did not answer")

		return queue.Job{}, false
	case !ok:
		problem(w, http.StatusNotFound, CodeNotFound, "no such queue ID")

		return queue.Job{}, false
	}

	return j, true
}

// mutate serves one operation on a job's recipients. Every request leaves an audit
// record, refused ones too.
func (s *Server) mutate(op string) func(http.ResponseWriter, *http.Request, Peer) {
	return func(w http.ResponseWriter, r *http.Request, p Peer) {
		qid := r.PathValue("qid")
		if !validQID(qid) {
			qid = "" // only a validated ID reaches the audit line
		}

		audit := func(m Mutation, outcome string, changed []int) {
			attrs := []any{p.attr(), "operation", op, "qid", qid, "recipients", m.Recipients, "lock", m.Lock, "reason", m.Reason, "expected_version", m.ExpectedVersion, "outcome", outcome, "changed", changed}

			if m.Route != "" {
				attrs = append(attrs, "route", m.Route)
			}

			if m.Report != nil {
				attrs = append(attrs, "report", *m.Report)
			}

			s.audit().Info("admin audit", attrs...)
		}

		m, msg := decode(r)
		if msg != "" {
			m = Mutation{} // nothing of it was checked
		} else if msg = s.unfit(op, qid, m); msg == "" && (op == "hold" || op == "release") {
			m.Lock = cmp.Or(m.Lock, Lock)
		}

		if msg != "" {
			audit(m, CodeInvalid, nil)
			problem(w, http.StatusBadRequest, CodeInvalid, msg)

			return
		}

		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), s.timeout())
		defer cancel()

		changed, version, err := s.change(ctx, op, queue.QueueID(qid), m)
		if err != nil {
			code, status := mutationError(err)
			audit(m, code, nil)
			problem(w, status, code, mutationMessage(code, m.ExpectedVersion))

			return
		}

		audit(m, "applied", changed)
		answer(w, http.StatusOK, Result{Changed: nonNil(changed), Version: version})
	}
}

// unfit is why a well-formed mutation does not fit its operation.
func (s *Server) unfit(op, qid string, m Mutation) string {
	holds := op == "hold" || op == "release"

	switch {
	case qid == "":
		return "malformed queue ID"
	case op == "hold" && m.Lock != "" && m.Lock != Lock:
		return "a hold sets the operator lock"
	case m.Lock != "" && !holds:
		return "lock belongs to a hold or a release"
	case (m.Report != nil) != (op == "cancel"):
		return "report belongs to a cancellation, which has to say whether the sender gets a failure report"
	case m.Route == "":
		return ""
	case op != "retry":
		return "route belongs to a retry"
	case s.Route == nil || !s.Route(m.Route):
		return "no such route in the active configuration"
	}

	return ""
}

func (s *Server) change(ctx context.Context, op string, qid queue.QueueID, m Mutation) ([]int, string, error) {
	switch op {
	case "retry":
		return s.Store.ChangeChecked(ctx, qid, m.Recipients, queue.Change{Route: m.Route}, m.ExpectedVersion)
	case "cancel":
		return s.Store.ChangeChecked(ctx, qid, m.Recipients, queue.Change{Cancel: true, Report: *m.Report}, m.ExpectedVersion)
	}

	return s.Store.HoldChecked(ctx, qid, m.Recipients, m.Lock, op == "release", m.ExpectedVersion)
}

func (s *Server) audit() *slog.Logger {
	if s.Audit != nil {
		return s.Audit
	}

	return s.Log
}

func mutationError(err error) (string, int) {
	switch {
	case errors.Is(err, queue.ErrStale):
		return CodeStale, http.StatusConflict
	case errors.Is(err, queue.ErrInvalid):
		return CodeInvalid, http.StatusBadRequest
	case errors.Is(err, queue.ErrNoJob):
		return CodeNotFound, http.StatusNotFound
	case errors.Is(err, queue.ErrFull):
		return CodeLocksFull, http.StatusConflict
	}

	return CodeUnavailable, http.StatusServiceUnavailable
}

// mutationMessage is the human text of a refused mutation; store errors
// are not passed on verbatim.
func mutationMessage(code, version string) string {
	switch code {
	case CodeStale:
		return "the job changed since version " + version + "; inspect it again"
	case CodeInvalid:
		return "a recipient index is out of range or repeated"
	case CodeNotFound:
		return "no such queue ID"
	case CodeLocksFull:
		return "a recipient holds the maximum number of locks"
	}

	return "the queue store did not answer"
}

// decode reads a Mutation strictly; it returns a message for the caller
// when the body is refused.
func decode(r *http.Request) (Mutation, string) {
	var m Mutation

	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBody))
	dec.DisallowUnknownFields()

	var raw struct {
		Reason          string          `json:"reason"`
		ExpectedVersion string          `json:"expected_version"`
		Recipients      json.RawMessage `json:"recipients"`
		Lock            string          `json:"lock"`
		Route           string          `json:"route"`
		Report          *bool           `json:"report"`
	}

	if err := dec.Decode(&raw); err != nil || !ended(dec) {
		return m, "malformed body"
	}

	if !validVersion(raw.ExpectedVersion) {
		return m, "expected_version must be the 16 hex digits inspect shows"
	}

	rcpts, ok := indexes(raw.Recipients)
	if !ok {
		return m, "recipients must be an array of recipient indexes"
	}

	m = Mutation{Reason: raw.Reason, ExpectedVersion: raw.ExpectedVersion, Recipients: rcpts, Lock: raw.Lock, Route: raw.Route, Report: raw.Report}

	switch {
	case !validReason(m.Reason):
		return m, "reason must be 1 to 200 printable characters"
	case m.ExpectedVersion == "":
		return m, "expected_version is required"
	case m.Lock != "" && m.Lock != Lock && m.Lock != queue.LockQuarantine:
		return m, "lock must be operator or quarantine"
	case len(m.Recipients) > 10000:
		return m, "too many recipients"
	case !validName(m.Route):
		return m, "malformed route name"
	}

	return m, ""
}

// validVersion admits the form HoldVersion produces.
func validVersion(v string) bool {
	if len(v) != 16 {
		return false
	}

	for _, c := range v {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

// ended reports that nothing but white space follows the decoded value:
// More only looks inside an array or object, so a stray "]" would pass
// it.
func ended(dec *json.Decoder) bool {
	var extra json.RawMessage

	return errors.Is(dec.Decode(&extra), io.EOF)
}

// indexes reads an omitted recipients field as every recipient and
// otherwise only an array of non-negative integers: null, a null item or
// any other type is refused, never read as "all" or as index 0.
func indexes(raw json.RawMessage) ([]int, bool) {
	if len(raw) == 0 {
		return nil, true
	}

	var items []json.RawMessage
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &items) != nil {
		return nil, false
	}

	out := make([]int, 0, len(items))

	for _, it := range items {
		n, err := strconv.Atoi(string(bytes.TrimSpace(it)))
		if err != nil || n < 0 {
			return nil, false
		}

		out = append(out, n)
	}

	return out, true
}

// printable admits an empty string or valid UTF-8 without control or
// format characters.
func printable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}

func validReason(s string) bool {
	if s == "" || utf8.RuneCountInString(s) > MaxReason || !utf8.ValidString(s) || strings.TrimSpace(s) == "" {
		return false
	}

	// Format characters such as U+202E would reorder the audit line on
	// display.
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}

// validName admits an omitted name or the characters of a route's.
func validName(s string) bool { return s == "" || len(s) <= 64 && validQID(s) }

// validQID admits the characters queue IDs use.
func validQID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}

	for _, c := range s {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}

	return s != "." && s != ".."
}

func (s *Server) timeout() time.Duration {
	if s.Timeout > 0 {
		return s.Timeout
	}

	return 10 * time.Second
}

func nonNil(v []int) []int {
	if v == nil {
		return []int{}
	}

	return v
}

func answer(w http.ResponseWriter, status int, v any) {
	var b bytes.Buffer

	_ = json.NewEncoder(&b).Encode(v)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}

func problem(w http.ResponseWriter, status int, code, msg string) {
	answer(w, status, Problem{Error: ProblemDetail{Code: code, Message: msg}})
}
