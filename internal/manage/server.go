//go:build unix

package manage

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/timing"
)

// Server is what every role's management API has in common: who may ask, status,
// planning and activating a configuration, audit records and orderly ends. A role
// adds operations of its own (Add) before it serves.
type Server struct {
	Instance string
	// Role is the serving program's role, Revision its active settings
	// (config.Generation.Revision).
	Role     string
	Revision func() string
	// Generation reports the active configuration generation; it moves
	// with each activated reload.
	Generation func() uint64
	// Config serves check and activate; nil answers unavailable.
	Config ConfigControl
	// Grants are the permissions of each admitted user ID.
	Grants map[uint32][]string
	// Agent is the user ID of the instance's queue manager, whose requests carry the
	// remote operator they come from and the rights it found (Forward); nil trusts
	// nobody to do so.
	Agent *uint32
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

	ops []operation
}

// operation is one a role adds.
type operation struct {
	pattern, name, perm string
	handle              func(http.ResponseWriter, *http.Request, Peer)
}

// Add serves handle at pattern for peers with perm; name labels its metrics.
func (s *Server) Add(pattern, name, perm string, handle func(http.ResponseWriter, *http.Request, Peer)) {
	s.ops = append(s.ops, operation{pattern, name, perm, handle})
}

// Handler is the API's routes; a request without a verified peer is refused.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	for _, o := range append([]operation{
		{"GET /v1/status", "status", PermInspect, s.status},
		{"POST /v1/config/check", "config_check", PermSimulate, s.configCheck},
		{"POST /v1/config/prepare", "config_prepare", PermActivate, s.configPrepare},
		{"POST /v1/config/activate", "config_activate", PermActivate, s.configChange("activate")},
		{"POST /v1/config/rollback", "config_rollback", PermActivate, s.configChange("rollback")},
		{"POST /v1/config/discard", "config_discard", PermActivate, s.configDiscard},
		{"GET /v1/config/history", "config_history", PermInspect, s.configHistory},
	}, s.ops...) {
		mux.HandleFunc(o.pattern, timed(o.name, s.guard(o.perm, o.handle)))
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		Refuse(w, http.StatusNotFound, CodeNotFound, "no such operation")
	})

	return mux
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

// ConfigStager is a ConfigControl that also prepares, publishes and takes back
// (Control, M16.3).
type ConfigStager interface {
	ConfigControl
	Prepare(ctx context.Context) (ConfigPlan, error)
	Publish(ctx context.Context, expected, revision string) (ConfigPlan, error)
	Rollback(ctx context.Context, expected string) (ConfigPlan, error)
	Discard(ctx context.Context) error
	Changes() []ConfigChange
}

// ErrStaleGeneration refuses an activation planned against another
// generation than the active one.
var ErrStaleGeneration = errors.New("the active generation changed since the plan; check again")

// ErrReloaderBusy reports that no candidate was judged: the reloader did
// not answer in time or the server is stopping.
var ErrReloaderBusy = errors.New("the reloader did not take the request")

// MaxBody bounds a request body.
const MaxBody = 4 << 10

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

// Attr is the peer's identity for a log line.
func (p Peer) Attr() slog.Attr {
	if p.Remote {
		return slog.String("principal", p.Principal)
	}

	return slog.Any("uid", p.UID)
}

// Name is the peer's identity for a record.
func (p Peer) Name() string {
	if p.Remote {
		return p.Principal
	}

	return "uid " + strconv.FormatUint(uint64(p.UID), 10)
}

// peer identifies the caller of r. A remote caller's names are the common
// name and DNS names of its verified certificate, as the TLS reporting
// service reads them, in lower case (Principals keys are lower case); its
// rights are those of every matching principal.
func (s *Server) peer(r *http.Request) (Peer, bool) {
	if r.Context().Value(remoteKey{}) != nil {
		return s.remotePeer(r)
	}

	uid, ok := r.Context().Value(uidKey{}).(uint32)

	if by := r.Header.Get(principalHeader); ok && by != "" {
		if s.Agent == nil || uid != *s.Agent {
			return Peer{UID: uid}, false
		}

		return Peer{Remote: true, Principal: Bounded(by), Perms: strings.Split(r.Header.Get(permissionsHeader), ",")}, true
	}

	return Peer{UID: uid, Perms: slices.Clone(s.Grants[uid])}, ok
}

// remotePeer is the operator a verified client certificate names.
func (s *Server) remotePeer(r *http.Request) (Peer, bool) {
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
		p.Principal = Bounded(leaf.Subject.CommonName)
	}

	return p, len(names) > 0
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
			Refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "the server is stopping")

			return
		}

		s.inflight.Add(1)
		s.closeMu.Unlock()

		defer s.inflight.Done()

		p, ok := s.peer(r)
		if want := r.Header.Get(InstanceHeader); want != "" && want != s.Instance {
			s.Log.Warn("admin request refused", p.Attr(), "verified", ok, "operation", r.Method+" "+r.Pattern, "instance", Bounded(want))
			Refuse(w, http.StatusForbidden, CodeForbidden, "this server is of instance "+s.Instance)

			return
		}

		if !ok || !slices.Contains(p.Perms, perm) {
			s.Log.Warn("admin request refused", p.Attr(), "verified", ok, "operation", r.Method+" "+r.Pattern, "permission", perm)
			Refuse(w, http.StatusForbidden, CodeForbidden, "the peer lacks the "+perm+" permission")

			return
		}

		// A few requests at a time: management never takes the store
		// connections mail flow needs.
		select {
		case s.slots() <- struct{}{}:
			defer func() { <-s.slots() }()
		default:
			Refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "too many management requests; try again")

			return
		}

		h(w, r, p)
	}
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request, p Peer) {
	st := Status{Instance: s.Instance, Role: s.Role, Principal: p.Principal, Permissions: p.Perms}

	if c, ok := s.Config.(interface{ Serving() (uint64, string) }); ok {
		var id uint64

		id, st.Revision = c.Serving()
		st.Generation = strconv.FormatUint(id, 10)
	}

	if c, ok := s.Config.(interface{ Draining() []DrainingGeneration }); ok {
		st.Draining = c.Draining()
	} else {
		if s.Generation != nil {
			st.Generation = strconv.FormatUint(s.Generation(), 10)
		}

		if s.Revision != nil {
			st.Revision = s.Revision()
		}
	}

	if !p.Remote {
		st.UID = &p.UID
	}

	Answer(w, http.StatusOK, st)
}

func (s *Server) configCheck(w http.ResponseWriter, r *http.Request, p Peer) {
	if s.Config == nil {
		Refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "this role does not reload")

		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.CallTimeout())
	defer cancel()

	plan, err := s.Config.Check(ctx)
	s.Log.Info("admin query", p.Attr(), "operation", "config check", "changed", len(plan.Changed), "restart", plan.Restart, "error", errText(err))

	if errors.Is(err, ErrReloaderBusy) {
		Refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "the reloader is busy or stopping; try again")

		return
	}

	if err != nil && len(plan.Restart) == 0 {
		Refuse(w, http.StatusConflict, CodeRefused, Bounded(err.Error()))

		return
	}

	// A candidate that needs a restart is a valid plan: it lists why.
	Answer(w, http.StatusOK, plan)
}

// configChange serves activation, of the candidate on disk or the prepared one, and
// the return to the configuration before the active one.
func (s *Server) configChange(op string) func(http.ResponseWriter, *http.Request, Peer) {
	return func(w http.ResponseWriter, r *http.Request, p Peer) {
		audit := func(a Activation, outcome string, plan ConfigPlan) {
			s.AuditLog().Info("admin audit", p.Attr(), "operation", op, "reason", a.Reason, "outcome", outcome,
				"generation", plan.Generation, "revision", plan.Revision, "changed", len(plan.Changed), "restart", plan.Restart)
		}

		var a Activation

		dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, MaxBody))
		dec.DisallowUnknownFields()

		if err := dec.Decode(&a); err != nil || !Ended(dec) || !ValidReason(a.Reason) || a.ExpectedGeneration == "" || !validRevision(a.Revision) || op == "rollback" && a.Revision != "" {
			audit(Activation{}, CodeInvalid, ConfigPlan{})
			Refuse(w, http.StatusBadRequest, CodeInvalid, "a reason of 1 to 200 printable characters and the expected generation are required")

			return
		}

		// The activation completes once started: a client that goes away
		// does not leave it half applied.
		ctx, cancel := context.WithTimeout(withOrigin(context.WithoutCancel(r.Context()), p.Name(), a.Reason), s.CallTimeout())
		defer cancel()

		plan, err := s.changeConfig(ctx, op, a)
		if err != nil {
			code, status, msg := configRefusal(err, plan, a)
			audit(a, code, plan)
			Refuse(w, status, code, msg)

			return
		}

		audit(a, "activated", plan)
		Answer(w, http.StatusOK, plan)
	}
}

var errNoReload = fmt.Errorf("%w: this role does not reload", ErrReloaderBusy)

func (s *Server) changeConfig(ctx context.Context, op string, a Activation) (ConfigPlan, error) {
	st, staged := s.Config.(ConfigStager)

	switch {
	case s.Config == nil || (op == "rollback" || a.Revision != "") && !staged:
		return ConfigPlan{}, errNoReload
	case op == "rollback":
		return st.Rollback(ctx, a.ExpectedGeneration)
	case a.Revision != "":
		return st.Publish(ctx, a.ExpectedGeneration, a.Revision)
	}

	return s.Config.Activate(ctx, a.ExpectedGeneration)
}

func configRefusal(err error, plan ConfigPlan, a Activation) (code string, status int, msg string) {
	switch {
	case errors.Is(err, errNoReload):
		return CodeUnavailable, http.StatusServiceUnavailable, "this role does not reload"
	case errors.Is(err, ErrReloaderBusy):
		return CodeUnavailable, http.StatusServiceUnavailable, "the reloader is busy or stopping; nothing was activated"
	case errors.Is(err, ErrStaleGeneration) && a.Revision != "" && plan.Generation == a.ExpectedGeneration:
		return CodeStale, http.StatusConflict, "no candidate of revision " + a.Revision + " is prepared; prepare it again"
	case errors.Is(err, ErrStaleGeneration):
		return CodeStale, http.StatusConflict, "generation " + plan.Generation + " is active, not " + a.ExpectedGeneration + "; check again"
	}

	return CodeRefused, http.StatusConflict, Bounded(err.Error())
}

// validRevision admits an omitted revision or the form config.Generation.Revision
// has.
func validRevision(v string) bool {
	return v == "" || len(v) == 12 && strings.Trim(v, "0123456789abcdef") == ""
}

func (s *Server) stager(w http.ResponseWriter) (ConfigStager, bool) {
	st, ok := s.Config.(ConfigStager)
	if !ok {
		Refuse(w, http.StatusServiceUnavailable, CodeUnavailable, "this role does not reload")
	}

	return st, ok
}

func (s *Server) configPrepare(w http.ResponseWriter, r *http.Request, p Peer) {
	st, ok := s.stager(w)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(withOrigin(context.WithoutCancel(r.Context()), p.Name(), ""), s.CallTimeout())
	defer cancel()

	plan, err := st.Prepare(ctx)
	s.AuditLog().Info("admin audit", p.Attr(), "operation", "prepare", "revision", plan.Revision, "changed", len(plan.Changed), "restart", plan.Restart, "error", errText(err))

	if err != nil {
		code, status, msg := configRefusal(err, plan, Activation{})
		Refuse(w, status, code, msg)

		return
	}

	Answer(w, http.StatusOK, plan)
}

func (s *Server) configDiscard(w http.ResponseWriter, r *http.Request, p Peer) {
	st, ok := s.stager(w)
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(withOrigin(context.WithoutCancel(r.Context()), p.Name(), ""), s.CallTimeout())
	defer cancel()

	if err := st.Discard(ctx); err != nil {
		code, status, msg := configRefusal(err, ConfigPlan{}, Activation{})
		Refuse(w, status, code, msg)

		return
	}

	s.AuditLog().Info("admin audit", p.Attr(), "operation", "discard")
	Answer(w, http.StatusOK, ConfigHistory{Changes: st.Changes()})
}

func (s *Server) configHistory(w http.ResponseWriter, _ *http.Request, p Peer) {
	st, ok := s.stager(w)
	if !ok {
		return
	}

	s.Log.Debug("admin query", p.Attr(), "operation", "config history")
	Answer(w, http.StatusOK, ConfigHistory{Changes: st.Changes()})
}

func errText(err error) string {
	if err == nil {
		return ""
	}

	return err.Error()
}

// Bounded cuts a refusal message to 1000 bytes.
func Bounded(s string) string {
	if len(s) > 1000 {
		return s[:1000] + "..."
	}

	return s
}

// AuditLog receives audit records.
func (s *Server) AuditLog() *slog.Logger {
	if s.Audit != nil {
		return s.Audit
	}

	return s.Log
}

// Ended reports that nothing but white space follows the decoded value:
// More only looks inside an array or object, so a stray "]" would pass
// it.
func Ended(dec *json.Decoder) bool {
	var extra json.RawMessage

	return errors.Is(dec.Decode(&extra), io.EOF)
}

// Printable admits an empty string or valid UTF-8 without control or
// format characters.
func Printable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}

// ValidReason admits an audited reason.
func ValidReason(s string) bool {
	if s == "" || utf8.RuneCountInString(s) > MaxReason || !utf8.ValidString(s) || strings.TrimSpace(s) == "" {
		return false
	}

	// Format characters such as U+202E would reorder the audit line on
	// display.
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}

// CallTimeout bounds one call of an operation.
func (s *Server) CallTimeout() time.Duration {
	if s.Timeout > 0 {
		return s.Timeout
	}

	return 10 * time.Second
}

// Answer writes v as JSON.
func Answer(w http.ResponseWriter, status int, v any) {
	var b bytes.Buffer

	_ = json.NewEncoder(&b).Encode(v)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}

// Refuse writes a refusal with its stable code.
func Refuse(w http.ResponseWriter, status int, code, msg string) {
	Answer(w, status, Problem{Error: ProblemDetail{Code: code, Message: msg}})
}

// WithUID marks ctx as a request of a local user, for a server's own tests.
func WithUID(ctx context.Context, uid uint32) context.Context {
	return context.WithValue(ctx, uidKey{}, uid)
}
