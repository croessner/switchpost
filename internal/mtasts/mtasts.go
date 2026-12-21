// Package mtasts discovers, fetches, parses and caches SMTP MTA Strict
// Transport Security policies (RFC 8461).
package mtasts

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Policy modes (RFC 8461 §5).
const (
	ModeEnforce = "enforce"
	ModeTesting = "testing"
	ModeNone    = "none"
)

// Limits of RFC 8461: max_age (§3.2) and the policy body; the RFC
// names no body limit, 64 KiB is generous for a few lines.
const (
	MaxAge     = 31557600 * time.Second
	maxBody    = 64 << 10
	wellKnown  = "/.well-known/mta-sts.txt"
	txtVersion = "v=STSv1"
)

// Policy is a parsed policy with its discovery ID.
type Policy struct {
	Mode   string
	MX     []string
	MaxAge time.Duration
	ID     string

	ageSet bool
}

// errRecent stands for a failed fetch during its backoff.
var errRecent = errors.New("mtasts: policy fetch failed recently")

// ErrPolicy reports a policy document that does not parse.
var ErrPolicy = errors.New("mtasts: invalid policy")

// Parse reads a policy document (RFC 8461 §3.2): "key: value" lines
// separated by CRLF or LF, version first, unknown keys ignored.
func Parse(body []byte) (Policy, error) {
	var (
		p      Policy
		ageSet bool
	)

	sc := bufio.NewScanner(bytes.NewReader(body))
	first := true

	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			continue
		}

		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return Policy{}, fmt.Errorf("%w: line without a colon", ErrPolicy)
		}

		k, v = strings.TrimSpace(k), strings.TrimSpace(v)

		if first && (k != "version" || v != "STSv1") {
			return Policy{}, fmt.Errorf("%w: version is not first or not STSv1", ErrPolicy)
		}

		first = false

		set, err := p.field(k, v)
		if err != nil {
			return Policy{}, err
		}

		ageSet = ageSet || set
	}

	switch {
	case first || p.Mode == "" || !ageSet:
		return Policy{}, fmt.Errorf("%w: version, mode and max_age are required", ErrPolicy)
	case p.Mode != ModeNone && len(p.MX) == 0:
		return Policy{}, fmt.Errorf("%w: mx is required in mode %s", ErrPolicy, p.Mode)
	}

	return p, nil
}

// field applies one key; it reports whether the key set max_age.
// Unknown keys are ignored.
func (p *Policy) field(k, v string) (bool, error) {
	switch k {
	case "mode":
		if v != ModeEnforce && v != ModeTesting && v != ModeNone {
			return false, fmt.Errorf("%w: mode %q", ErrPolicy, v)
		}

		// A repeated field keeps its first value.
		if p.Mode == "" {
			p.Mode = v
		}
	case "mx":
		pat := strings.ToLower(strings.TrimSuffix(v, "."))
		if !validPattern(pat) {
			return false, fmt.Errorf("%w: mx %q", ErrPolicy, v)
		}

		p.MX = append(p.MX, pat)
	case "max_age":
		if p.MaxAge > 0 || p.ageSet {
			return false, nil
		}

		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil || len(v) > 10 || time.Duration(n)*time.Second > MaxAge {
			return false, fmt.Errorf("%w: max_age %q", ErrPolicy, v)
		}

		p.MaxAge, p.ageSet = time.Duration(n)*time.Second, true

		return true, nil
	}

	return false, nil
}

// validPattern accepts a host name, or "*." and a host name with at
// least two labels (RFC 8461 §3.2: an mx pattern).
func validPattern(p string) bool {
	if rest, ok := strings.CutPrefix(p, "*."); ok {
		return strings.Contains(rest, ".") && validHost(rest)
	}

	return validHost(p)
}

func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}

	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}

		for _, c := range l {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}

	return true
}

// DiscoveryID returns the id of the one TXT record that starts with
// v=STSv1 (RFC 8461 §3.1); none or several mean no policy.
func DiscoveryID(records []string) (string, bool) {
	var ids []string

	for _, r := range records {
		fields := strings.Split(r, ";")
		if strings.TrimSpace(fields[0]) != txtVersion {
			continue
		}

		id := ""

		for _, f := range fields[1:] {
			if k, v, ok := strings.Cut(strings.TrimSpace(f), "="); ok && k == "id" {
				id = v
			}
		}

		if !validID(id) {
			return "", false
		}

		ids = append(ids, id)
	}

	if len(ids) != 1 {
		return "", false
	}

	return ids[0], true
}

func validID(id string) bool {
	if id == "" || len(id) > 32 {
		return false
	}

	for _, c := range id {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}

	return true
}

// Matches reports whether host matches an mx pattern: equal, or a
// "*." pattern standing for exactly one leftmost label (RFC 8461 §4.1).
func Matches(pattern, host string) bool {
	pattern, host = strings.ToLower(pattern), strings.ToLower(strings.TrimSuffix(host, "."))

	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		label, parent, ok := strings.Cut(host, ".")

		return ok && label != "" && parent == rest
	}

	return pattern == host
}

// MatchesAny reports whether host matches one of p's mx patterns.
func (p Policy) MatchesAny(host string) bool {
	for _, m := range p.MX {
		if Matches(m, host) {
			return true
		}
	}

	return false
}

// Fetch retrieves the policy of domain over HTTPS with client, which
// must verify the server by PKIX for mta-sts.<domain>, follow no
// redirect and use no proxy (RFC 8461 §3.3).
func Fetch(ctx context.Context, client *http.Client, domain string) (Policy, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://mta-sts."+domain+wellKnown, nil)
	if err != nil {
		return Policy{}, err
	}

	resp, err := client.Do(req)
	if err != nil {
		return Policy{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Policy{}, fmt.Errorf("mtasts: status %d", resp.StatusCode)
	}

	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "text/plain" {
		return Policy{}, fmt.Errorf("mtasts: content type %q", resp.Header.Get("Content-Type"))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return Policy{}, err
	}

	if len(body) > maxBody {
		return Policy{}, errors.New("mtasts: policy too large")
	}

	return Parse(body)
}

// Source looks up the discovery record and fetches a policy; deliver
// adapts its resolver and HTTPS client.
type Source interface {
	DiscoveryRecords(ctx context.Context, domain string) ([]string, error)
	FetchPolicy(ctx context.Context, domain string) (Policy, error)
}

// Cache holds the last valid policy per domain until max_age after its
// fetch (RFC 8461 §5.1). A failed fetch never extends or replaces it,
// and is remembered for FailureBackoff, so a dead policy host is not
// asked again on every delivery. Past half its lifetime a policy is
// fetched again while the discovery ID stays the same (RFC 8461 §10.2).
type Cache struct {
	Source Source
	Now    func() time.Time
	// FailureBackoff defaults to five minutes; MaxEntries to 100000.
	FailureBackoff time.Duration
	MaxEntries     int
	// Store, when set, keeps valid policies across restarts: a domain
	// not in memory is read from it, and every fetched policy is written
	// to it before it is used. StoreError learns of a record that could
	// not be read or written; the policy is then fetched or used as
	// without the store.
	Store      Store
	StoreError func(domain string, err error)

	mu      sync.Mutex
	entries map[string]entry
}

type entry struct {
	p       Policy
	valid   bool
	fetched time.Time
	expires time.Time
	// failedID and retry remember the last failed fetch.
	failedID  string
	failedErr error
	retry     time.Time
}

// Result is the policy in force for a domain, if any.
type Result struct {
	Policy Policy
	Found  bool
	// Err describes a discovery or fetch failure, also when a cached
	// policy stayed in force; it is for diagnostics, never a refusal.
	Err error
	// StateUnknown reports that the stored policy state could not be
	// read and no policy was found otherwise: a policy may be in force,
	// so protection it requires cannot be established (ARCHITECTURE
	// "DNS and STS").
	StateUnknown bool
	// Fetch reports that Err came from fetching the policy a discovery
	// record announced (or repeats the last such failure during the
	// backoff), which TLS reporting reports (RFC 8460 §4.3.2).
	Fetch bool
}

// Lookup returns the policy in force for domain: a fresh one when the
// discovery ID changed, none is cached or half the cached lifetime has
// passed, else the cached one while it is valid; without either, no STS
// obligation applies.
func (c *Cache) Lookup(ctx context.Context, domain string) Result {
	domain = strings.ToLower(domain)
	now := c.now()
	e := c.get(domain, now)

	// An expired policy still in memory is reconciled with the store in
	// kept, when no new one can be fetched.
	var stateErr error
	if !e.valid && c.Store != nil {
		e, stateErr = c.load(domain, e, now)
	}

	r := c.resolve(ctx, domain, e, now, &stateErr)
	if stateErr != nil && !r.Found {
		// The stored state could not be read and nothing replaced it:
		// whether a policy is in force is unknown, not absent.
		r.StateUnknown, r.Err = true, cmp.Or(r.Err, stateErr)
	}

	return r
}

// resolve answers from e, the policy known for domain, or fetches anew.
// A store read error that leaves no policy known goes to *stateErr.
func (c *Cache) resolve(ctx context.Context, domain string, e entry, now time.Time, stateErr *error) Result {
	have := e.valid && now.Before(e.expires)

	records, err := c.Source.DiscoveryRecords(ctx, domain)
	if err != nil {
		return c.kept(domain, e, now, stateErr, Result{Policy: e.p, Found: have, Err: err})
	}

	id, has := DiscoveryID(records)

	switch {
	case !has:
		// No record: the cached policy stays until it expires (§5.1).
		return c.kept(domain, e, now, stateErr, Result{Policy: e.p, Found: have})
	case have && id == e.p.ID && now.Before(e.fetched.Add(e.p.MaxAge/2)):
		return Result{Policy: e.p, Found: true}
	case id == e.failedID && now.Before(e.retry):
		return c.kept(domain, e, now, stateErr, Result{Policy: e.p, Found: have, Err: cmp.Or(e.failedErr, errRecent), Fetch: true})
	}

	p, err := c.Source.FetchPolicy(ctx, domain)
	if err != nil {
		e.failedID, e.failedErr, e.retry = id, err, now.Add(c.backoff())
		c.put(domain, e)

		return c.kept(domain, e, now, stateErr, Result{Policy: e.p, Found: have, Err: err, Fetch: true})
	}

	p.ID = id
	fresh := entry{p: p, valid: true, fetched: now, expires: now.Add(p.MaxAge)}

	if c.Store != nil {
		st, err := c.Store.Save(domain, Stored{Policy: p, Fetched: now, Expires: fresh.expires})
		if err != nil {
			c.storeError(domain, err)
		} else if st.Fetched.After(now) && now.Before(st.Expires) {
			// Another process fetched later and stored first: its policy
			// is in force.
			fresh = entry{p: st.Policy, valid: true, fetched: st.Fetched, expires: st.Expires}
		}
	}

	c.put(domain, fresh)

	return Result{Policy: fresh.p, Found: true}
}

// kept answers with the policy in force when no new one could be
// fetched: another process sharing the store may have fetched a newer
// one meanwhile, which then replaces e in memory and in r.
func (c *Cache) kept(domain string, e entry, now time.Time, stateErr *error, r Result) Result {
	if c.Store == nil {
		return r
	}

	st, ok, err := c.Store.Load(domain)
	if err != nil {
		if !errors.Is(err, ErrCorrupt) {
			// A corrupt record was reported when it was read.
			c.storeError(domain, err)
		}

		*stateErr = cmp.Or(*stateErr, err)

		return r
	}

	if !ok || !now.Before(st.Expires) || (e.valid && !st.Fetched.After(e.fetched)) {
		return r
	}

	e.p, e.valid, e.fetched, e.expires = st.Policy, true, st.Fetched, st.Expires
	c.put(domain, e)

	r.Policy, r.Found = st.Policy, true

	return r
}

// load reads the stored policy of a domain that has none in memory and
// keeps it in memory while it is in force; e keeps its failure state. A
// record that cannot be read or used (ErrCorrupt) is reported and
// returned: a policy may be in force (ARCHITECTURE "DNS and STS").
func (c *Cache) load(domain string, e entry, now time.Time) (entry, error) {
	st, ok, err := c.Store.Load(domain)

	switch {
	case err != nil:
		c.storeError(domain, err)

		return e, err
	case !ok || !now.Before(st.Expires):
		return e, nil
	}

	e.p, e.valid, e.fetched, e.expires = st.Policy, true, st.Fetched, st.Expires
	c.put(domain, e)

	return e, nil
}

func (c *Cache) storeError(domain string, err error) {
	if c.StoreError != nil {
		c.StoreError(domain, err)
	}
}

func (c *Cache) get(domain string, now time.Time) entry {
	c.mu.Lock()
	defer c.mu.Unlock()

	e, ok := c.entries[domain]
	if ok && !now.Before(e.expires) && !now.Before(e.retry) {
		delete(c.entries, domain)

		return entry{}
	}

	return e
}

// put stores an entry; a full cache first drops expired entries and,
// if still full, refuses new domains, which then go without a cached
// policy as on first contact.
func (c *Cache) put(domain string, e entry) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.entries == nil {
		c.entries = map[string]entry{}
	}

	limit := c.MaxEntries
	if limit <= 0 {
		limit = 100000
	}

	if _, ok := c.entries[domain]; !ok && len(c.entries) >= limit {
		now := c.now()
		for d, x := range c.entries {
			if !now.Before(x.expires) && !now.Before(x.retry) {
				delete(c.entries, d)
			}
		}

		if len(c.entries) >= limit {
			return
		}
	}

	// Lookups of one domain run concurrently: a policy fetched earlier
	// never replaces one fetched later, whose holder keeps the newer
	// failure state.
	if cur, ok := c.entries[domain]; ok && cur.valid && (!e.valid || cur.fetched.After(e.fetched)) {
		if e.failedID != "" {
			cur.failedID, cur.failedErr, cur.retry = e.failedID, e.failedErr, e.retry
		}

		e = cur
	}

	c.entries[domain] = e
}

func (c *Cache) backoff() time.Duration {
	if c.FailureBackoff > 0 {
		return c.FailureBackoff
	}

	return 5 * time.Minute
}

func (c *Cache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}

	return time.Now()
}
