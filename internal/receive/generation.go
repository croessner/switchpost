package receive

import (
	"slices"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/config"
	pins "github.com/croessner/switchpost/internal/generation"
	"github.com/croessner/switchpost/internal/manage"
)

// Candidate is a configuration offered for reload: the instance and the
// global profiles it references, already compiled and validated.
type Candidate struct {
	Config    config.Instance
	TLS       map[string]config.TLSProfile
	Nauthilus map[string]config.NauthilusProfile
	Routes    map[string]config.Route
	DNS       map[string]config.DNSProfile
	// Gen, with RoleOptions.Gen, lets the role refuse any changed
	// reload=restart value; without it only restartBound applies.
	Gen *config.Generation
	// LogLevel is logging.level; Activate applies it.
	LogLevel string
}

// generation is one validated configuration of the role with everything
// built from it (ARCHITECTURE "Validate a complete generation before
// activation"). Sessions pin the generation they started with for
// session-level settings; each transaction pins the generation current
// at MAIL for its rules and lookups. A replaced generation closes its
// clients once its last user released it.
type generation struct {
	handoffAccess
	submitAccess

	id       uint64
	revision string // of the settings (config.Generation.Revision)
	cfg      config.Instance
	p        *Policy
	lk       *lookups
	tls      map[string]*listenerTLS
	auth     *authService
	// redirectMarker is the marker field of the relay host's srsmail
	// route (M6.1), empty without one.
	redirectMarker string
	// srsModes holds the forwarding mode of the srsmail routes,
	// srsBindings their egress identities.
	srsModes    map[string]string
	srsBindings map[string]string
	keepOrigin  bool // a route passes the client view on (smtp.provenance)
	// grantKeys holds the listeners' smtpd.prepared_grant_key.
	grantKeys map[string][]byte

	closed  func(id uint64) // test hook
	refs    int             // guarded by gens.mu
	retired bool            // guarded by gens.mu
	since   time.Time       // when it was replaced, guarded by gens.mu
	// drain is core.drain_timeout, which bounds the generations before it.
	drain time.Duration
}

func (g *generation) close() {
	if g.p != nil && g.p.Rules != nil {
		g.p.Rules.obs.close() // observers stop before the clients they use close
	}

	g.lk.close()
	g.auth.close()

	if g.closed != nil {
		g.closed(g.id)
	}
}

// gens holds the active generation and counts its users.
type gens struct {
	mu  sync.Mutex
	cur *generation
	// old are the replaced generations still in use.
	old []*generation
}

// draining lists the replaced generations still in use, oldest first.
func (s *gens) draining() []pins.Draining {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]pins.Draining, len(s.old))
	for i, g := range s.old {
		out[i] = pins.Draining{ID: g.id, Since: g.since, Users: g.refs}
	}

	return out
}

// overdue reports a generation that was replaced longer ago than it may serve on.
func (s *gens) overdue(g *generation) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return g != nil && g.retired && s.cur.drain > 0 && time.Since(g.since) > s.cur.drain
}

// acquire pins the active generation.
func (s *gens) acquire() *generation {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.cur.refs++

	return s.cur
}

// release unpins g and closes it if it was replaced and is now unused.
func (s *gens) release(g *generation) {
	if g == nil {
		return
	}

	s.mu.Lock()
	g.refs--
	done := g.retired && g.refs == 0

	if done {
		s.old = slices.DeleteFunc(s.old, func(o *generation) bool { return o == g })
	}

	s.mu.Unlock()

	if done {
		g.close()
	}
}

// swap activates next and retires the previous generation.
func (s *gens) swap(next *generation) {
	s.mu.Lock()
	prev := s.cur
	s.cur = next
	prev.retired, prev.since = true, time.Now()
	done := prev.refs == 0

	if !done {
		s.old = append(s.old, prev)
	}

	s.mu.Unlock()

	if done {
		prev.close()
	}
}

// current is the active generation's ID, for tests and logs.
func (s *gens) current() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.cur.id
}

// stop retires the active generation at the end of the role.
func (s *gens) stop() {
	s.mu.Lock()
	g := s.cur
	g.retired = true
	done := g.refs == 0
	s.mu.Unlock()

	if done {
		g.close()
	}
}

// buildGeneration builds every client and rule of a configuration; on
// a failure nothing built so far stays open.
func buildGeneration(o RoleOptions, id uint64) (*generation, error) {
	keys, err := grantKeys(o.Config)
	if err != nil {
		return nil, err
	}

	tlsByListener, auth, err := prepare(o)
	if err != nil {
		return nil, err
	}

	handoffs, err := newHandoffAccess(o.Config, o.TLS)
	if err != nil {
		auth.close()

		return nil, err
	}

	submits, err := newSubmitAccess(o.Config, o.TLS)
	if err != nil {
		auth.close()

		return nil, err
	}

	p, lk, err := rolePolicy(o)
	if err != nil {
		auth.close()

		return nil, err
	}

	if o.testPolicy != nil {
		o.testPolicy(p)
	}

	// Load binds a redirect input to an srsmail relay host (M6.1).
	marker := o.Routes[string(o.Config.RoutingDefaults.RelayHost)].SRSMail.MarkerField

	g := &generation{drain: manage.Bounds(o.Gen).Drain, handoffAccess: handoffs, submitAccess: submits, id: id, revision: manage.Revision(o.Gen), cfg: o.Config, p: p, lk: lk, tls: tlsByListener, auth: auth, closed: o.closed, redirectMarker: marker, srsModes: srsModes(o.Routes), srsBindings: srsBindings(o.Routes, o.Config), keepOrigin: passesOrigin(o.Routes), grantKeys: keys}

	if o.built != nil {
		o.built(g)
	}

	return g, nil
}

// restartBound lists what a reload cannot change beyond the restart class: the
// runtime directory and the cleanup identity.
func restartBound(o RoleOptions, c Candidate) []string {
	var out []string

	if o.Config.RuntimeDirectory != c.Config.RuntimeDirectory {
		out = append(out, "core.runtime_directory")
	}

	if o.Config.IPC.CleanupUID != c.Config.IPC.CleanupUID {
		out = append(out, "ipc.cleanup_uid")
	}

	return out
}

// srsBindings holds the egress identities of the srsmail routes (M6.1).
func srsBindings(routes map[string]config.Route, ic config.Instance) map[string]string {
	out := map[string]string{}

	for name, r := range routes {
		if r.Transport == "srsmail" {
			out[name] = config.EgressIdentity(name, r, ic)
		}
	}

	return out
}

// srsModes holds the forwarding.mode of the srsmail routes (M6.1).
func srsModes(routes map[string]config.Route) map[string]string {
	out := map[string]string{}

	for name, r := range routes {
		if r.Transport == "srsmail" {
			out[name] = r.SRSMail.Mode
		}
	}

	return out
}
