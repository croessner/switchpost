package jmapserver

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/gate"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/nauthilus"
	"github.com/croessner/switchpost/internal/timing"
)

// The resources of the server.
const (
	pathWellKnown = "/.well-known/jmap"
	pathSession   = "/jmap/session"
	pathAPI       = "/jmap/api/"
	pathEvents    = "/jmap/eventsource/"
	pathUpload    = "/jmap/upload/"
	pathDownload  = "/jmap/download/"
	pathHealth    = "/healthz"
	// pathJMAPHealth is where a proxy that sees only the JMAP paths asks.
	pathJMAPHealth = "/jmap/healthz"
)

const (
	maxRequestBytes = 4 << 20
	// slotWait is the longest wait for one of jmap.max_concurrent.
	slotWait = 5 * time.Second
	// startTime is how long after its start a request may begin to send another
	// message; the rest of its creations fail without an effect.
	startTime = time.Minute
	// refetch is the least age of a mail store session that an unknown account
	// ID makes the server read again.
	refetch = 30 * time.Second
)

// passwords and tokens are the Nauthilus paths.
type passwords interface {
	Check(ctx context.Context, username, password string, f nauthilus.Facts) nauthilus.Verdict
	Identity(ctx context.Context, username string, f nauthilus.Facts) (nauthilus.Verdict, map[string][]string)
}

type tokens interface {
	Check(ctx context.Context, token, authzid string) nauthilus.Verdict
}

// peers are the clients of the services behind the server, which a reload
// replaces.
type peers struct {
	password passwords
	token    tokens // nil without an OAuth path
	mail     *mailStore
	conn     *grpc.ClientConn
	closers  []func()
}

func (p *peers) close() {
	for _, c := range p.closers {
		c()
	}
}

// Server answers the JMAP requests.
type Server struct {
	settings   config.JMAPService
	log        *slog.Logger
	store      *store
	dispatcher *dispatcher
	events     *events
	peers      atomic.Pointer[peers]

	asking, gate *gate.Gate
	requests     *metrics.Counter
	handler      http.Handler
}

// user is the authenticated user of one request.
type user struct {
	// account is the canonical name at Nauthilus, id the account's JMAP ID.
	account, id   string
	authorization string
	facts         nauthilus.Facts
}

func newServer(c config.JMAPService, st *store, p *peers, log *slog.Logger, reg *metrics.Registry) *Server {
	l := c.Limits
	s := &Server{
		settings: c, log: log, store: st,
		asking:   gate.New(int(l.Concurrent), int(l.Concurrent+1)/2, slotWait),
		gate:     gate.New(int(l.Concurrent), int(l.PerAccount), slotWait),
		requests: reg.Counter("switchpost_jmap_requests_total", "HTTP requests of the JMAP submission server.", "resource", "status"),
	}
	s.peers.Store(p)
	s.events = newEvents(s, reg)
	s.dispatcher = newDispatcher(s)

	mux := http.NewServeMux()
	for _, path := range []string{pathHealth, pathJMAPHealth} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	}

	mux.Handle("GET "+pathWellKnown, s.serve("session", s.session))
	mux.Handle("GET "+pathSession, s.serve("session", s.session))
	mux.Handle("POST "+pathAPI+"{$}", s.serve("api", s.api))
	mux.Handle("GET "+pathEvents+"{$}", s.serve("events", s.events.serve))
	s.handler = mux

	return s
}

func (s *Server) mail() *mailStore { return s.peers.Load().mail }

// written notes the status of a response for the counter.
type written struct {
	http.ResponseWriter

	status int
}

func (w *written) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}

	w.ResponseWriter.WriteHeader(status)
}

func (w *written) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// serve authenticates a request and gives it to next.
func (s *Server) serve(resource string, next func(http.ResponseWriter, *http.Request, *user)) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w := &written{ResponseWriter: rw}

		ctx, span := timing.Root(r.Context(), "jmap "+resource)
		r = r.WithContext(ctx)

		defer func() {
			if w.status == 0 {
				w.status = http.StatusOK
			}

			span.End(w.status >= http.StatusInternalServerError)
			s.requests.Inc(resource, strconv.Itoa(w.status))
		}()

		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		if u := s.login(w, r); u != nil {
			next(w, r, u)
		}
	})
}

func fail(w http.ResponseWriter, p *problem) {
	if p.Type == "" {
		p.Type = "about:blank"
	}

	raw, _ := json.Marshal(p)

	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.Status)
	_, _ = w.Write(raw)
}

func unavailableNow(w http.ResponseWriter, detail string) {
	w.Header().Set("Retry-After", "10")
	fail(w, &problem{Status: http.StatusServiceUnavailable, Detail: detail})
}

func peerAddr(r *http.Request) netip.AddrPort {
	a, _ := netip.ParseAddrPort(r.RemoteAddr)

	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

// login checks the credentials of a request; nil means that it is answered.
func (s *Server) login(w http.ResponseWriter, r *http.Request) *user {
	client := peerAddr(r)
	u := &user{authorization: r.Header.Get("Authorization"), facts: nauthilus.Facts{Protocol: "jmap", SessionID: randomID("")}}

	if client.IsValid() {
		u.facts.ClientIP, u.facts.ClientPort = client.Addr().String(), strconv.Itoa(int(client.Port()))
	}

	if r.TLS != nil {
		u.facts.TLSProtocol, u.facts.TLSCipher, u.facts.ClientVerify = strings.Replace(tls.VersionName(r.TLS.Version), " ", "v", 1), tls.CipherSuiteName(r.TLS.CipherSuite), "NONE"
	}

	scheme, value, _ := strings.Cut(u.authorization, " ")

	refuse := func(reason string) *user {
		s.log.Info("jmap login refused", "client_ip", u.facts.ClientIP, "reason", reason)
		w.Header().Add("WWW-Authenticate", `Basic realm="JMAP", charset="UTF-8"`)
		w.Header().Add("WWW-Authenticate", `Bearer realm="JMAP"`)
		fail(w, &problem{Status: http.StatusUnauthorized})

		return nil
	}

	if u.authorization == "" || len(r.Header.Values("Authorization")) != 1 {
		return refuse("no_credentials")
	}

	release, ok := s.asking.Acquire(r.Context(), u.facts.ClientIP)
	if !ok {
		unavailableNow(w, "too many logins at once")

		return nil
	}
	defer release()

	ctx, cancel := context.WithTimeout(r.Context(), s.settings.Authentication.Timeout.Std())
	defer cancel()

	v, p := nauthilus.Verdict{Result: nauthilus.Invalid, Cause: "scheme"}, s.peers.Load()

	switch value = strings.TrimSpace(value); {
	case strings.EqualFold(scheme, "Basic"):
		if name, password, ok := basic(value); ok {
			u.facts.Method = "plain"
			v = p.password.Check(ctx, name, password, u.facts)
		}
	case strings.EqualFold(scheme, "Bearer") && p.token != nil && value != "":
		v = p.token.Check(ctx, value, "")
	}

	switch v.Result {
	case nauthilus.OK:
		u.account = v.Account

		return u
	case nauthilus.Invalid:
		return refuse(v.Cause)
	default:
		s.log.Warn("jmap login not decided", "cause", v.Cause)
		unavailableNow(w, "logins cannot be checked now")

		return nil
	}
}

func basic(v string) (name, password string, ok bool) {
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return "", "", false
	}

	name, password, ok = strings.Cut(string(b), ":")

	return name, password, ok && name != "" && password != ""
}

// identify finds the account's JMAP ID, the one the mail store uses. current
// asks the store unless it was asked within minutes; what was last seen serves
// while it does not answer.
func (s *Server) identify(ctx context.Context, u *user, current bool) error {
	known, err := s.store.accountID(ctx, u.account)
	if err != nil {
		return err
	}

	if u.id = known; known != "" && !current {
		return nil
	}

	return s.adopt(ctx, u, known, false)
}

func (s *Server) adopt(ctx context.Context, u *user, known string, fresh bool) error {
	sess, err := s.mail().open(ctx, u, fresh)

	switch {
	case err != nil && known == "":
		return err
	case err != nil || sess.account == known:
		return nil
	}

	if err := s.store.setAccountID(ctx, u.account, sess.account); err != nil {
		return err
	}

	u.id = sess.account

	return nil
}

// knows checks the account a method call names. Only the user's own is served.
func (s *Server) knows(ctx context.Context, t *turn, account string) *methodError {
	if account != t.id && time.Since(s.mail().age(t.account)) > refetch {
		if err := s.adopt(ctx, t.user, t.id, true); err != nil {
			return s.storeError(err)
		}
	}

	if account != t.id {
		return &methodError{Type: errAccountNotFound}
	}

	return nil
}

// addresses are the addresses an account may send from.
func (s *Server) addresses(ctx context.Context, account string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, s.settings.Authentication.Timeout.Std())
	defer cancel()

	v, attrs := s.peers.Load().password.Identity(ctx, account, nauthilus.Facts{Protocol: "jmap"})

	switch {
	case v.Result == nauthilus.OK && v.Account != account:
		s.log.Warn("the name of an account now belongs to another one", "account", account)

		return nil, nil
	case v.Result == nauthilus.OK:
		return addressesOf(attrs, s.settings.Authentication.EffectiveAddressAttributes()), nil
	case v.Result == nauthilus.Invalid:
		return nil, nil // the account is gone, and so are its addresses
	default:
		s.log.Warn("addresses not available", "account", account, "cause", v.Cause)

		return nil, errors.New("nauthilus: " + v.Cause)
	}
}

// storeError is the method error for a failed step at the database.
func (s *Server) storeError(err error) *methodError {
	var me *methodError

	switch {
	case errors.As(err, &me):
		return me
	case errors.Is(err, errTooOld):
		return &methodError{Type: errCannotCalculate}
	}

	s.log.Error("jmap request failed", "error", err)

	return &methodError{Type: errServerUnavailable, Description: "the service cannot answer now; try again later"}
}

// The session resource (RFC 8620 §2).
type session struct {
	Capabilities    map[string]any            `json:"capabilities"`
	Accounts        map[string]sessionAccount `json:"accounts"`
	PrimaryAccounts map[string]string         `json:"primaryAccounts"`
	Username        string                    `json:"username"`
	APIURL          string                    `json:"apiUrl"`
	DownloadURL     string                    `json:"downloadUrl"`
	UploadURL       string                    `json:"uploadUrl"`
	EventSourceURL  string                    `json:"eventSourceUrl"`
	State           string                    `json:"state"`
}

type sessionAccount struct {
	Name         string         `json:"name"`
	IsPersonal   bool           `json:"isPersonal"`
	IsReadOnly   bool           `json:"isReadOnly"`
	Capabilities map[string]any `json:"accountCapabilities"`
}

func (s *Server) describe(u *user, now time.Time) session {
	l := s.settings.Limits
	base := strings.TrimRight(s.settings.PublicURL, "/")

	extensions := map[string][]string{}
	most := s.settings.MaxDelay.Std()

	if most > 0 {
		// The latest time is rounded, or the state would change all the time.
		step := time.Minute
		if most >= 48*time.Hour {
			step = 24 * time.Hour
		} else if most >= 2*time.Hour {
			step = time.Hour
		}

		extensions["FUTURERELEASE"] = []string{strconv.Itoa(int(most / time.Second)), now.UTC().Add(most).Truncate(step).Format(time.RFC3339)}
	}

	submission := map[string]any{"maxDelayedSend": int(most / time.Second), "submissionExtensions": extensions}
	out := session{
		Capabilities: map[string]any{
			capCore: map[string]any{
				"maxSizeUpload": 0, "maxConcurrentUpload": 0, "maxSizeRequest": maxRequestBytes, "maxConcurrentRequests": l.PerAccount,
				"maxCallsInRequest": maxCalls, "maxObjectsInGet": maxObjectsInGet, "maxObjectsInSet": maxObjectsInSet, "collationAlgorithms": []string{},
			},
			capSubmission: map[string]any{},
		},
		Accounts:        map[string]sessionAccount{u.id: {Name: u.account, IsPersonal: true, Capabilities: map[string]any{capSubmission: submission}}},
		PrimaryAccounts: map[string]string{capSubmission: u.id}, Username: u.account,
		APIURL: base + pathAPI, UploadURL: base + pathUpload + "{accountId}/", DownloadURL: base + pathDownload + "{accountId}/{blobId}/{name}?accept={type}",
		EventSourceURL: base + pathEvents + "?types={types}&closeafter={closeafter}&ping={ping}",
	}

	raw, _ := json.Marshal(out, json.Deterministic(true))
	sum := sha256.Sum256(raw)
	out.State = hex.EncodeToString(sum[:12])

	return out
}

func (s *Server) session(w http.ResponseWriter, r *http.Request, u *user) {
	if err := s.identify(r.Context(), u, true); err != nil {
		s.log.Warn("jmap session not available", "account", u.account, "error", err)
		unavailableNow(w, "the account cannot be read now")

		return
	}

	s.answer(w, s.describe(u, time.Now()))
}

func (s *Server) answer(w http.ResponseWriter, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		s.log.Error("jmap answer not built", "error", err)
		fail(w, &problem{Status: http.StatusInternalServerError})

		return
	}

	w.Header().Set("Content-Type", contentTypeJSON)
	_, _ = w.Write(raw) //nolint:gosec // JSON, declared as such and not sniffed
}

// api answers a Request object.
func (s *Server) api(w http.ResponseWriter, r *http.Request, u *user) {
	release, ok := s.gate.Acquire(r.Context(), u.account)
	if !ok {
		fail(w, &problem{Type: problemLimit, Status: http.StatusTooManyRequests, Limit: "maxConcurrentRequests"})

		return
	}
	defer release()

	if t, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || t != contentTypeJSON {
		fail(w, &problem{Type: problemNotJSON, Status: http.StatusBadRequest, Detail: "the content type is not application/json"})

		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))

	var large *http.MaxBytesError

	switch {
	case errors.As(err, &large):
		fail(w, &problem{Type: problemLimit, Status: http.StatusBadRequest, Limit: "maxSizeRequest"})

		return
	case err != nil:
		fail(w, &problem{Status: http.StatusBadRequest, Detail: "the request is incomplete"})

		return
	}

	req, bad := parseRequest(body)
	if bad != nil {
		fail(w, bad)

		return
	}

	if err := s.identify(r.Context(), u, false); err != nil {
		s.log.Warn("jmap account not available", "account", u.account, "error", err)
		unavailableNow(w, "the account cannot be read now")

		return
	}

	t := &turn{user: u, srv: s, using: req.Using, created: map[string]string{}, until: time.Now().Add(startTime)}
	for k, v := range req.CreatedIDs {
		t.created[k] = v
	}

	t.run(r.Context(), req.MethodCalls)

	out := response{MethodResponses: t.done, SessionState: s.describe(u, time.Now()).State}
	if out.MethodResponses == nil {
		out.MethodResponses = []invocation{}
	}

	if req.CreatedIDs != nil {
		out.CreatedIDs = t.created
	}

	s.answer(w, out)
}

// wants reads the types parameter of an event source.
func wants(types string) []string {
	if types == "*" {
		return []string{typeIdentity, typeSubmission}
	}

	var out []string

	for t := range strings.SplitSeq(types, ",") {
		if (t == typeIdentity || t == typeSubmission) && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}

	return out
}
