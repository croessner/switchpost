package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/dkimsign"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/tlsrpt"
)

// BatchPath is where the service accepts batches.
const BatchPath = "/v1/batches"

// maxRequestBytes bounds one batch request: the largest batch a source
// may close (16 MiB) and a margin for the size estimate.
const maxRequestBytes = 24 << 20

// maxPolicyString bounds one policy-string: a TLSA record with a full
// certificate in hex, up to the largest DNS record (RFC 6698 §2.1).
const maxPolicyString = 2*65535 + 16

// Organization is one reporting organization the service serves.
type Organization struct {
	Name string
	// Contact is the report's contact-info; its domain is the submitter.
	Contact string
	// Sources are the client certificate names allowed to report.
	Sources     []string
	RetryWindow time.Duration
	// Journal is the organization's durable state, its own or shared with
	// other services (Shared).
	Journal Store
	// DKIM signs the reports sent by mail; nil sends none. NoHTTPS leaves
	// out the https targets.
	DKIM    *dkimsign.Signer
	NoHTTPS bool
}

func (o *Organization) submitter() string {
	_, d, _ := strings.Cut(o.Contact, "@")

	return strings.ToLower(d)
}

// ReportID is the stable report ID of one organization, policy domain
// and day: a retry and a takeover send the same ID.
func (o *Organization) ReportID(day, domain string) string {
	return strings.ReplaceAll(day, "-", "") + "." + domain + "." + idText(o.Name) + "@" + o.submitter()
}

// idText is a name as part of a Message-ID, a dot-atom (RFC 5322 §3.2.3). A
// name it has to change gets a digest, so two names stay apart.
func idText(name string) string {
	safe := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}

		return '-'
	}, name)

	if safe == name {
		return name
	}

	sum := sha256.Sum256([]byte(name))

	return safe + "-" + hex.EncodeToString(sum[:4])
}

// TXTResolver discovers the report targets.
type TXTResolver interface {
	TXT(ctx context.Context, name string) (dnsres.TXT, error)
}

// Service accepts batches and sends reports.
type Service struct {
	// Telemetry records the service's metrics; nil records none.
	Telemetry *Telemetry
	Orgs      map[string]*Organization
	Resolver  TXTResolver
	// Client posts reports; its transport dials through the destination
	// guard (see NewReportClient).
	Client *http.Client
	// Submission takes the reports for mailto targets; nil sends none.
	Submission *Submission
	FollowUp   time.Duration
	Log        *slog.Logger
	Now        func() time.Time
	// Tick paces fixing and sending; default 1m.
	Tick time.Duration
	// PostTimeout bounds one report post; default 30s.
	PostTimeout time.Duration
	// Workers bounds the reports sent at once; default 8.
	Workers int
	// AllowPort admits a report target's port; nil admits 443 only.
	AllowPort func(port string) bool
	// Fatal receives the first journal failure; the service then needs
	// a restart that replays the journal.
	Fatal chan error

	broken  atomic.Bool
	started time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}

	return time.Now()
}

// fail stops the service after a journal failure: acceptance answers
// 503 and no report is attempted until the role restarts.
func (s *Service) fail(o *Organization, err error) {
	s.Log.Error("tls report journal failed, restart required", "organization", o.Name, "error", err)

	if s.broken.CompareAndSwap(false, true) && s.Fatal != nil {
		select {
		case s.Fatal <- fmt.Errorf("tlsrpt organization %s: %w", o.Name, err):
		default:
		}
	}
}

// storeError handles a failure of an organization's state: a journal's is
// final for this process, a database's passes.
func (s *Service) storeError(o *Organization, err error) {
	if errors.Is(err, ErrUnavailable) {
		s.Log.Warn("tls report database not usable", "organization", o.Name, "error", err)

		return
	}

	s.fail(o, err)
}

// ServeHTTP accepts one batch: the client certificate must name a
// configured source before the body is read, it must name the batch's
// source, the source must belong to the organization, and the ID must be
// source/run/seq and equal the idempotency key. 201 stores it, 200
// repeats an identical one, 409 refuses another under the same ID.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != BatchPath || r.Method != http.MethodPost {
		http.Error(w, "not found", http.StatusNotFound)

		return
	}

	if !s.knownCert(r) {
		http.Error(w, "not authorized", http.StatusForbidden)

		return
	}

	if s.broken.Load() {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)

		return
	}

	var b tlsrpt.Batch

	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	dec.DisallowUnknownFields()

	if err := dec.Decode(&b); err != nil || validBatch(b, r.Header.Get("Idempotency-Key"), s.now()) != nil {
		http.Error(w, "malformed batch", http.StatusBadRequest)

		return
	}

	org := s.Orgs[b.Organization]
	if org == nil || !slices.Contains(org.Sources, b.Source) || !certNames(r, b.Source) {
		s.Log.Warn("tls report batch refused", "organization", b.Organization, "source", b.Source)
		http.Error(w, "not authorized", http.StatusForbidden)

		return
	}

	res, late, err := org.Journal.Accept(r.Context(), b)
	if err != nil {
		s.Telemetry.batch(org.Name, "failed")
		s.storeError(org, err)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)

		return
	}

	s.logAccepted(org, b, res, late)
	s.Telemetry.batch(org.Name, res)

	switch res {
	case Accepted:
		w.WriteHeader(http.StatusCreated)
	case Duplicate:
		w.WriteHeader(http.StatusOK)
	default:
		http.Error(w, "batch ID conflict", http.StatusConflict)
	}
}

func (s *Service) logAccepted(org *Organization, b tlsrpt.Batch, res string, late int64) {
	if res != Accepted {
		return
	}

	if b.Lost > 0 {
		s.Log.Warn("tls report source lost findings", "organization", org.Name, "source", b.Source, "sessions", b.Lost)
	}

	if late > 0 {
		// The day's report is fixed: these sessions stay out of it
		// (ARCHITECTURE "Send externally": gaps remain visible).
		s.Log.Warn("tls report batch arrived after its day was fixed", "organization", org.Name, "source", b.Source, "day", b.Day, "sessions", late)
	}
}

// knownCert reports whether the verified client certificate names any
// configured source.
func (s *Service) knownCert(r *http.Request) bool {
	for _, o := range s.Orgs {
		if slices.ContainsFunc(o.Sources, func(src string) bool { return certNames(r, src) }) {
			return true
		}
	}

	return false
}

// certNames reports whether the verified client certificate names source
// as its common name or a DNS name.
func certNames(r *http.Request, source string) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return false
	}

	c := r.TLS.VerifiedChains[0][0]

	return c.Subject.CommonName == source || slices.Contains(c.DNSNames, source)
}

var errBatch = errors.New("tlsrpt: malformed batch")

// validBatch checks the frame and the content: the
// day is at most two days old and not ahead of now (a few minutes of
// clock skew allowed), names are host names, results are RFC 8460
// result types and failure details stay within the failure count.
func validBatch(b tlsrpt.Batch, key string, now time.Time) error {
	if b.Source == "" || b.Run == "" || b.Seq == 0 || b.ID != b.Source+"/"+b.Run+"/"+strconv.FormatUint(b.Seq, 10) || key != b.ID || b.Lost < 0 {
		return errBatch
	}

	day, err := time.Parse(time.DateOnly, b.Day)
	if err != nil || day.Before(now.UTC().Truncate(24*time.Hour).Add(-48*time.Hour)) || day.After(now.UTC().Add(maxSkew)) {
		return errBatch
	}

	if slices.ContainsFunc(b.Policies, func(p tlsrpt.PolicyCount) bool { return !validPolicy(p) }) {
		return errBatch
	}

	return nil
}

const maxSkew = 5 * time.Minute

var (
	policyTypes = []string{tlsrpt.PolicySTS, tlsrpt.PolicyTLSA, tlsrpt.PolicyNone}
	resultTypes = []string{
		tlsrpt.StartTLSNotSupported, tlsrpt.CertificateHostMismatch, tlsrpt.CertificateExpired, tlsrpt.CertificateNotTrusted,
		tlsrpt.ValidationFailure, tlsrpt.TLSAInvalid, tlsrpt.DNSSECInvalid, tlsrpt.DANERequired,
		tlsrpt.STSPolicyFetchError, tlsrpt.STSPolicyInvalid, tlsrpt.STSWebPKIInvalid,
	}
)

func validPolicy(p tlsrpt.PolicyCount) bool {
	if p.Success < 0 || p.Failure < 0 || !hostName(p.Policy.Domain, false) || !slices.Contains(policyTypes, p.Policy.Type) ||
		slices.ContainsFunc(p.Policy.Strings, func(s string) bool { return !printable(s, maxPolicyString) }) ||
		slices.ContainsFunc(p.Policy.MXHost, func(h string) bool { return !hostName(h, true) }) {
		return false
	}

	var sum int64

	for _, d := range p.Details {
		if d.Count <= 0 || !slices.Contains(resultTypes, d.Result) || !optionalIP(d.SendingIP) || !optionalIP(d.ReceivingIP) ||
			(d.ReceivingMX != "" && !hostName(d.ReceivingMX, false)) || !printable(d.Reason, 64) {
			return false
		}

		sum += d.Count
	}

	return sum <= p.Failure
}

// hostName accepts an ASCII host name of letters, digits, hyphens and
// dots, at most 253 octets, with a leading "*." when wildcard is set.
func hostName(h string, wildcard bool) bool {
	if wildcard {
		h = strings.TrimPrefix(h, "*.")
	}

	if h == "" || len(h) > 253 {
		return false
	}

	for _, l := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if l == "" || len(l) > 63 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
			return false
		}
	}

	return true
}

func optionalIP(s string) bool {
	if s == "" {
		return true
	}

	_, err := netip.ParseAddr(s)

	return err == nil
}

func printable(s string, maxLen int) bool {
	if len(s) > maxLen {
		return false
	}

	for _, c := range []byte(s) {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}

	return true
}

// Run fixes and sends reports until ctx ends.
func (s *Service) Run(ctx context.Context) {
	tick := s.Tick
	if tick <= 0 {
		tick = time.Minute
	}

	t := time.NewTicker(tick)
	defer t.Stop()

	for {
		s.Step(ctx)

		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Step fixes the days past their follow-up and attempts every due
// report once. A day is fixed only once the service itself has run for
// the follow-up, so batches queued at the sources during an outage
// arrive first.
func (s *Service) Step(ctx context.Context) {
	if s.started.IsZero() {
		s.started = s.now()
	}

	names := make([]string, 0, len(s.Orgs))
	for n := range s.Orgs {
		names = append(names, n)
	}

	slices.Sort(names)

	// An organization with many or slow reports holds up no other.
	var wg sync.WaitGroup

	for _, n := range names {
		wg.Go(func() { s.stepOrg(ctx, s.Orgs[n]) })
	}

	wg.Wait()
}

func (s *Service) stepOrg(ctx context.Context, o *Organization) {
	if s.broken.Load() || ctx.Err() != nil {
		return
	}

	if err := o.Journal.Compact(ctx); err != nil {
		s.storeError(o, err)

		return
	}

	if !s.now().Before(s.started.Add(s.FollowUp)) {
		if err := o.Journal.Fix(ctx, s.FollowUp, o.ReportID); err != nil {
			s.storeError(o, err)

			return
		}
	}

	workers := s.Workers
	if workers <= 0 {
		workers = 8
	}

	// What becomes due while the pass runs waits for the next one, so each
	// report is tried once at most and a failed host again next time.
	var (
		wg   sync.WaitGroup
		asOf = s.now()
		down = &hostFailures{m: map[string]error{}}
	)

	for range workers {
		wg.Go(func() { s.work(ctx, o, asOf, down) })
	}

	wg.Wait()
}

// work sends one report after another, each claimed right before.
func (s *Service) work(ctx context.Context, o *Organization, asOf time.Time, down *hostFailures) {
	for !s.broken.Load() && ctx.Err() == nil {
		d, ok, err := o.Journal.Next(ctx, asOf)
		if err != nil {
			s.storeError(o, err)

			return
		}

		if !ok {
			return
		}

		if !s.deliver(ctx, o, d, down) {
			return
		}
	}
}

// hostFailures remembers the report hosts that failed in this step, so
// one unreachable host shared by many domains costs one timeout.
type hostFailures struct {
	mu sync.Mutex
	m  map[string]error
}

func (h *hostFailures) get(host string) error {
	h.mu.Lock()
	defer h.mu.Unlock()

	return h.m[host]
}

func (h *hostFailures) set(host string, err error) {
	h.mu.Lock()
	h.m[host] = err
	h.mu.Unlock()
}

// deliver attempts one report and records the outcome. It goes to every
// target the domain publishes, as with DMARC's rua (RFC 8460 §3); a target
// that accepted it is not sent it again. Until all have, it is retried with
// exponential backoff until the retry window from the first attempt ends
// (§5.5). It returns false when the state cannot be used.
func (s *Service) deliver(ctx context.Context, o *Organization, d Day, down *hostFailures) bool {
	if !d.First.IsZero() && !s.now().Before(d.First.Add(o.RetryWindow)) {
		// The window ended while the service was stopped: no late send
		// (§5.5).
		return s.record(ctx, o, d, StatusFailed, time.Time{}, nil, errors.New("retry window ended"))
	}

	actx, cancel := context.WithTimeout(ctx, attemptTime)
	defer cancel()

	status, delivered, err := s.attempt(actx, o, d, down)

	var next time.Time

	switch {
	case status == StatusPending && ctx.Err() != nil:
		// The service stops: the next one tries at once.
		next = s.now()
	case status == StatusPending:
		first := d.First
		if first.IsZero() {
			first = s.now()
		}

		next = s.now().Add(backoff(d.Attempts))
		if next.After(first.Add(o.RetryWindow)) {
			status, next = StatusFailed, time.Time{}
		}
	}

	return s.record(ctx, o, d, status, next, delivered, err)
}

// record stores an outcome, also when the service is stopping.
func (s *Service) record(ctx context.Context, o *Organization, d Day, status string, next time.Time, delivered []string, reason error) bool {
	log := s.Log.With("organization", o.Name, "policy_domain", d.Domain, "day", d.Day)

	switch status {
	case StatusDelivered:
	case StatusPending:
		log.Info("tls report delivery deferred", "error", reason)
	default:
		log.Warn("tls report not delivered", "status", status, "error", reason)
	}

	err := o.Journal.Record(context.WithoutCancel(ctx), d, status, next, delivered)

	switch {
	case errors.Is(err, ErrClaimLost):
		log.Warn("tls report attempt took too long, another worker has it", "status", status)

		return true
	case err != nil:
		s.storeError(o, err)

		return false
	}

	s.Telemetry.report(o.Name, status)

	return true
}

func backoff(attempts int) time.Duration {
	d := time.Minute << min(attempts, 8)

	return min(d, 4*time.Hour)
}

// attempt discovers the targets and sends the report to each one of an
// admitted kind that has not accepted it yet; StatusPending means retry.
func (s *Service) attempt(ctx context.Context, o *Organization, d Day, down *hostFailures) (string, []string, error) {
	txt, err := s.Resolver.TXT(ctx, "_smtp._tls."+d.Domain)
	if err != nil {
		return StatusPending, nil, err
	}

	targets, err := tlsrpt.ParseRecord(txt.Records)
	if err != nil {
		return StatusNoRecord, nil, err
	}

	day, _ := time.Parse(time.DateOnly, d.Day)
	report := tlsrpt.BuildReport(o.Name, o.Contact, d.ReportID, day, d.Policies)

	body, err := report.Gzip()
	if err != nil {
		return StatusFailed, nil, err
	}

	var (
		delivered []string
		last      error
		open      int
		name      = tlsrpt.FileName(o.submitter(), d.Domain, day, "")
		to        = s.targets(o, targets)
	)

	for _, t := range to {
		if d.Delivered[t.key] {
			continue
		}

		if err := s.send(ctx, o, d, t, body, name, down); err != nil {
			open, last = open+1, err

			continue
		}

		delivered = append(delivered, t.key)
	}

	switch {
	case len(to) == 0:
		return StatusNoHTTPS, nil, errors.New("tlsrpt: no usable target of an admitted kind")
	case open > 0:
		return StatusPending, delivered, last
	default:
		return StatusDelivered, delivered, nil
	}
}

// maxTargets bounds the targets of one domain that get its report.
const maxTargets = 10

// target is one place for a report. Its key is what an accepted report is
// remembered by; two URIs of one mailbox have one.
type target struct {
	key, mailbox string
	url          *url.URL
}

// httpsKey spells equal https URIs alike: the host in lower case and no
// default port (RFC 3986 §6.2.2, §6.2.3).
func httpsKey(u *url.URL) string {
	k := *u
	k.Host = strings.TrimSuffix(strings.ToLower(u.Host), ":443")

	return k.String()
}

// targets are the usable targets among the URIs a domain published, each once.
func (s *Service) targets(o *Organization, uris []*url.URL) []target {
	var out []target

	for _, u := range uris {
		t := target{key: httpsKey(u), url: u}

		if u.Scheme == "mailto" {
			mailbox, err := mailAddress(u)
			if err != nil || !s.mails(o) {
				continue
			}

			local, domain, _ := strings.Cut(mailbox, "@")
			t = target{key: "mailto:" + local + "@" + strings.ToLower(domain), mailbox: mailbox}
		} else if u.Scheme != "https" || o.NoHTTPS || !s.portAllowed(u.Port()) {
			continue
		}

		if !slices.ContainsFunc(out, func(x target) bool { return x.key == t.key }) && len(out) < maxTargets {
			out = append(out, t)
		}
	}

	return out
}

// send hands the report to one target, unless its host failed in this step.
func (s *Service) send(ctx context.Context, o *Organization, d Day, t target, body []byte, name string, down *hostFailures) error {
	host := "mailto:" // one server takes them all
	if t.mailbox == "" {
		host = t.url.Host
	}

	if err := down.get(host); err != nil {
		return err
	}

	if t.mailbox != "" {
		err := s.mail(ctx, o, d, t.mailbox, body, name)
		if errors.Is(err, errUnreachable) {
			down.set(host, err)
		}

		return err
	}

	// An answer, whatever it says, is about this URL; no answer is about the
	// host.
	err := s.post(ctx, t.url, body, name)
	if errors.Is(err, errNoAnswer) {
		down.set(host, err)
	}

	return err
}

var errNoAnswer = errors.New("tlsrpt: no answer")

func (s *Service) post(ctx context.Context, u *url.URL, body []byte, name string) error {
	timeout := s.PostTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/tlsrpt+gzip")
	req.Header.Set("Content-Disposition", `attachment; filename="`+name+`"`)

	resp, err := s.Client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", errNoAnswer, err)
	}

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("tlsrpt: %s answered %d", u.Host, resp.StatusCode)
	}

	return nil
}

func (s *Service) portAllowed(port string) bool {
	if port == "" || port == "443" {
		return true
	}

	return s.AllowPort != nil && s.AllowPort(port)
}
