//go:build unix

package admin

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/internal/queue"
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

// Explainer runs the active generation's ops.explain bindings over the
// events of one job (M4.5 WP-3); ErrNoExplainer means none is bound.
type Explainer interface {
	Explain(ctx context.Context, qid string, events []Event, question string) ([]Explanation, error)
}

// ErrNoExplainer reports that no ops.explain binding is active.
var ErrNoExplainer = errors.New("no ops.explain binding is active")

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

	// Roles dials another role of the instance, for the requests that are passed on;
	// nil passes none.
	Roles func(role string) *manage.Client

	// Revision names the active settings (config.Generation.Revision).
	Revision func() string

	once   sync.Once
	shared *manage.Server
}

// common is the part every role shares, with the queue's operations added.
func (s *Server) common() *manage.Server {
	s.once.Do(func() {
		m := &manage.Server{
			Instance: s.Instance, Role: "queue", Revision: s.Revision, Generation: s.Generation, Config: s.Config, Grants: s.Grants, Principals: s.Principals,
			Log: s.Log, Audit: s.Audit, Timeout: s.Timeout,
		}
		m.Add("GET /v1/jobs", "list", PermInspect, s.list)
		m.Add("GET /v1/jobs/{qid}", "inspect", PermInspect, s.job)
		m.Add("GET /v1/jobs/{qid}/events", "history", PermInspect, s.events)
		m.Add("GET /v1/jobs/{qid}/explain", "explain", PermInspect, s.explain)
		m.Add("GET /v1/copy-failures", "copy_failures", PermInspect, s.copyFailures)
		m.Add("POST /v1/jobs/{qid}/hold", "hold", PermMutate, s.mutate("hold"))
		m.Add("POST /v1/jobs/{qid}/release", "release", PermMutate, s.mutate("release"))
		m.Add("POST /v1/jobs/{qid}/retry", "retry", PermMutate, s.mutate("retry"))
		m.Add("POST /v1/jobs/{qid}/cancel", "cancel", PermCancel, s.mutate("cancel"))

		if s.Roles != nil {
			m.AddForward(s.Roles)
		}

		s.shared = m
	})

	return s.shared
}

// Handler is the API's routes.
func (s *Server) Handler() http.Handler { return s.common().Handler() }

// Serve answers requests on l until ctx ends; it closes l.
func (s *Server) Serve(ctx context.Context, l *ipc.Listener) error { return s.common().Serve(ctx, l) }

// ServeLocal answers requests on the instance's management socket.
func (s *Server) ServeLocal(ctx context.Context, dir string) error {
	return s.common().ServeLocal(ctx, dir)
}

// ServeRemote answers requests over mutual TLS (M4.5 WP-2d).
func (s *Server) ServeRemote(ctx context.Context, l net.Listener, cfg *tls.Config) error {
	return s.common().ServeRemote(ctx, l, cfg)
}

func (s *Server) job(w http.ResponseWriter, r *http.Request, p Peer) {
	j, ok := s.load(w, r)
	if !ok {
		return
	}

	s.Log.Debug("admin query", p.Attr(), "operation", "inspect", "qid", j.QID)
	manage.Answer(w, http.StatusOK, view(j))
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

	s.Log.Debug("admin query", p.Attr(), "operation", "history", "qid", out.QueueID, "events", len(out.Events))
	manage.Answer(w, http.StatusOK, out)
}

// history reads one page of a job's recorded events; it answers the
// error itself.
func (s *Server) history(w http.ResponseWriter, r *http.Request) (History, bool) {
	from, limit, msg := historyQuery(r)
	if msg != "" {
		manage.Refuse(w, http.StatusBadRequest, CodeInvalid, msg)

		return History{}, false
	}

	j, ok := s.load(w, r)
	if !ok {
		return History{}, false
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.common().CallTimeout())
	defer cancel()

	ev, err := s.Store.Events(ctx, queue.QueueID(j.QID), from, limit)

	switch {
	case errors.Is(err, queue.ErrNoJob):
		manage.Refuse(w, http.StatusNotFound, CodeNotFound, "no such queue ID")

		return History{}, false
	case err != nil:
		manage.Refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "the queue store did not answer")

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
	if utf8.RuneCountInString(question) > MaxQuestion || !manage.Printable(question) {
		manage.Refuse(w, http.StatusBadRequest, CodeInvalid, "question must be at most "+strconv.Itoa(MaxQuestion)+" printable characters")

		return
	}

	if s.Explain == nil {
		manage.Refuse(w, http.StatusNotFound, CodeNotFound, ErrNoExplainer.Error())

		return
	}

	h, ok := s.history(w, r)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.common().CallTimeout())
	defer cancel()

	ex, err := s.Explain.Explain(ctx, h.QueueID, h.Events, question)

	switch {
	case errors.Is(err, ErrNoExplainer):
		manage.Refuse(w, http.StatusNotFound, CodeNotFound, err.Error())

		return
	case err != nil:
		manage.Refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "the explanation is unavailable")

		return
	}

	s.Log.Debug("admin query", p.Attr(), "operation", "explain", "qid", h.QueueID, "events", len(h.Events), "explanations", len(ex))
	manage.Answer(w, http.StatusOK, Explained{QueueID: h.QueueID, Inferred: true, Explanations: ex, Next: h.Next})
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
		manage.Refuse(w, http.StatusBadRequest, CodeInvalid, msg)

		return
	}

	after, limit := lq.After, lq.Limit

	ctx, cancel := context.WithTimeout(r.Context(), s.common().CallTimeout())
	defer cancel()

	qids, err := s.Store.Jobs(ctx, queue.QueueID(after), limit)
	if err != nil {
		manage.Refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "the queue store did not answer")

		return
	}

	out := JobList{Jobs: []JobSummary{}}

	for _, qid := range qids {
		j, ok, err := s.Store.Job(ctx, qid)
		if err != nil {
			manage.Refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "the queue store did not answer")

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

	s.Log.Debug("admin query", p.Attr(), "operation", "list", "scanned", len(qids), "matched", len(out.Jobs))
	manage.Answer(w, http.StatusOK, out)
}

// copyFailures lists the durable failure records of automatic copies.
func (s *Server) copyFailures(w http.ResponseWriter, r *http.Request, p Peer) {
	q := r.URL.Query()
	after, limit := int64(0), DefaultPage

	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxPage {
			manage.Refuse(w, http.StatusBadRequest, CodeInvalid, "limit must be 1 to "+strconv.Itoa(MaxPage))

			return
		}

		limit = n
	}

	if v := q.Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			manage.Refuse(w, http.StatusBadRequest, CodeInvalid, "after must be a sequence number")

			return
		}

		after = n
	}

	pending := q.Get("pending")
	if pending != "" && pending != "true" && pending != "false" {
		manage.Refuse(w, http.StatusBadRequest, CodeInvalid, "pending must be true or false")

		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.common().CallTimeout())
	defer cancel()

	list, err := s.Store.CopyFailures(ctx, after, limit, pending == "true")
	if err != nil {
		manage.Refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "the queue store did not answer")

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

	s.Log.Debug("admin query", p.Attr(), "operation", "copy_failures", "listed", len(out.Failures))
	manage.Answer(w, http.StatusOK, out)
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
	case len(o.Domain) > 255 || !manage.Printable(o.Domain):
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

// load reads the job the path names; it answers the error itself.
func (s *Server) load(w http.ResponseWriter, r *http.Request) (queue.Job, bool) {
	qid := r.PathValue("qid")
	if !validQID(qid) {
		manage.Refuse(w, http.StatusBadRequest, CodeInvalid, "malformed queue ID")

		return queue.Job{}, false
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.common().CallTimeout())
	defer cancel()

	j, ok, err := s.Store.Job(ctx, queue.QueueID(qid))

	switch {
	case err != nil:
		manage.Refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "the queue store did not answer")

		return queue.Job{}, false
	case !ok:
		manage.Refuse(w, http.StatusNotFound, CodeNotFound, "no such queue ID")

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
			attrs := []any{p.Attr(), "operation", op, "qid", qid, "recipients", m.Recipients, "lock", m.Lock, "reason", m.Reason, "expected_version", m.ExpectedVersion, "outcome", outcome, "changed", changed}

			if m.Route != "" {
				attrs = append(attrs, "route", m.Route)
			}

			if m.Report != nil {
				attrs = append(attrs, "report", *m.Report)
			}

			s.common().AuditLog().Info("admin audit", attrs...)
		}

		m, msg := decode(r)
		if msg != "" {
			m = Mutation{} // nothing of it was checked
		} else if msg = s.unfit(op, qid, m); msg == "" && (op == "hold" || op == "release") {
			m.Lock = cmp.Or(m.Lock, Lock)
		}

		if msg != "" {
			audit(m, CodeInvalid, nil)
			manage.Refuse(w, http.StatusBadRequest, CodeInvalid, msg)

			return
		}

		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), s.common().CallTimeout())
		defer cancel()

		changed, version, err := s.change(ctx, op, queue.QueueID(qid), m)
		if err != nil {
			code, status := mutationError(err)
			audit(m, code, nil)
			manage.Refuse(w, status, code, mutationMessage(code, m.ExpectedVersion))

			return
		}

		audit(m, "applied", changed)
		manage.Answer(w, http.StatusOK, Result{Changed: nonNil(changed), Version: version})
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

	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, manage.MaxBody))
	dec.DisallowUnknownFields()

	var raw struct {
		Reason          string          `json:"reason"`
		ExpectedVersion string          `json:"expected_version"`
		Recipients      json.RawMessage `json:"recipients"`
		Lock            string          `json:"lock"`
		Route           string          `json:"route"`
		Report          *bool           `json:"report"`
	}

	if err := dec.Decode(&raw); err != nil || !manage.Ended(dec) {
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
	case !manage.ValidReason(m.Reason):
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

func nonNil(v []int) []int {
	if v == nil {
		return []int{}
	}

	return v
}
