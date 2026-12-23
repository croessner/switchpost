package receive

import (
	"fmt"
	"reflect"
	"slices"
	"sync"

	"github.com/croessner/switchpost/internal/config"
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
	prev.retired = true
	done := prev.refs == 0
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

	g := &generation{handoffAccess: handoffs, id: id, revision: manage.Revision(o.Gen), cfg: o.Config, p: p, lk: lk, tls: tlsByListener, auth: auth, closed: o.closed, redirectMarker: marker, srsModes: srsModes(o.Routes), srsBindings: srsBindings(o.Routes, o.Config), keepOrigin: passesOrigin(o.Routes), grantKeys: keys}

	if o.built != nil {
		o.built(g)
	}

	return g, nil
}

// restartBound lists what a reload cannot change: the bound listeners
// and their limits, TLS and PROXY mode, the TLS profiles (certificate reload is
// M3.6), the runtime directory and the cleanup identity.
func restartBound(o RoleOptions, c Candidate) []string {
	old, next := o.Config, c.Config

	var out []string

	if (len(o.TLS) > 0 || len(c.TLS) > 0) && !reflect.DeepEqual(o.TLS, c.TLS) {
		out = append(out, "tls.profiles")
	}

	if old.RuntimeDirectory != next.RuntimeDirectory {
		out = append(out, "core.runtime_directory")
	}

	if old.IPC.CleanupUID != next.IPC.CleanupUID {
		out = append(out, "ipc.cleanup_uid")
	}

	if old.MaxConnections != next.MaxConnections {
		out = append(out, "smtpd.max_connections")
	}

	names := sortedNames(old.Listeners)
	if !slices.Equal(names, sortedNames(next.Listeners)) {
		return append(out, "smtpd.listeners")
	}

	for _, n := range names {
		if listenerBound(old.Listeners[n], next.Listeners[n]) {
			out = append(out, fmt.Sprintf("smtpd.listeners/%s", n))
		}
	}

	return out
}

// listenerBound reports whether b changes a restart-bound setting of a.
func listenerBound(a, b config.Listener) bool {
	return a.Protocol != b.Protocol || a.Port != b.Port || !slices.Equal(a.Addresses, b.Addresses) || a.MaxConnections != b.MaxConnections ||
		a.TLSProfile != b.TLSProfile || a.TLSMode != b.TLSMode || !reflect.DeepEqual(a.ProxyProtocol, b.ProxyProtocol)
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
