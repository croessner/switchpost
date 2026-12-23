package service

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/tlsrpt"
)

// ReceivePath is where foreign reports arrive, for the https URI in the
// domain's _smtp._tls record.
const ReceivePath = "/v1/tlsrpt"

// Bounds of one foreign report and of the work it causes.
const (
	maxReportBody = 4 << 20  // as sent
	maxReportSize = 32 << 20 // unpacked
	maxReceiving  = 4        // at once
	maxPolicies   = 1000
	maxSessions   = 1 << 40 // of one count, so that sums stay exact
)

// Receiver takes the TLS reports others send about an organization's own
// domains (RFC 8460 §5.4, M12.4). HTTPS reports carry no proof of who sent
// them: what they say is logged, counted and kept as a claim, and nothing in
// SwitchPost acts on it.
type Receiver struct {
	Inboxes   []*Inbox
	Log       *slog.Logger
	Telemetry *Telemetry

	once  sync.Once
	slots chan struct{}
}

// Inbox keeps the reports about one organization's domains.
type Inbox struct {
	Organization string
	Domains      []string
	dir          string
	maxBytes     int64
	retention    time.Duration
	now          func() time.Time

	mu   sync.Mutex
	used int64
	// have holds the names of the kept reports without their day.
	have map[string]bool
	lock *os.File
}

// OpenInbox opens a directory of received reports. One process owns it, so
// each of several services needs its own.
func OpenInbox(org string, domains []string, dir string, maxBytes int64, retention time.Duration, now func() time.Time) (*Inbox, error) {
	if now == nil {
		now = time.Now
	}

	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}

	b := &Inbox{Organization: org, dir: dir, maxBytes: maxBytes, retention: retention, now: now}
	for _, d := range domains {
		b.Domains = append(b.Domains, strings.ToLower(d))
	}

	lock, err := lockDir(dir)
	if err != nil {
		return nil, err
	}

	if err := b.reclaim(); err != nil {
		_ = lock.Close()

		return nil, err
	}

	b.lock = lock

	return b, nil
}

// close gives the directory up.
func (b *Inbox) close() { _ = b.lock.Close() }

const (
	inboxSuffix = ".json.gz"
	tmpSuffix   = ".tmp"
)

// reclaim removes the reports beyond the retention, and what a crash left
// unfinished, and counts the rest.
func (b *Inbox) reclaim() error {
	files, err := os.ReadDir(b.dir)
	if err != nil {
		return err
	}

	cut := b.now().UTC().Add(-b.retention).Format("20060102")
	b.used, b.have = 0, map[string]bool{}

	for _, f := range files {
		day, name, ok := strings.Cut(f.Name(), "-")
		torn := strings.HasSuffix(name, inboxSuffix+tmpSuffix)

		if !ok || !torn && !strings.HasSuffix(name, inboxSuffix) {
			continue
		}

		if torn || day < cut {
			if err := os.Remove(filepath.Join(b.dir, f.Name())); err != nil {
				return err
			}

			continue
		}

		if fi, err := f.Info(); err == nil {
			b.used += fi.Size()
			b.have[name] = true
		}
	}

	return nil
}

var errInboxFull = errors.New("tlsrpt: the directory of received reports is full")

// identity is what makes two submissions the same report: their content,
// whatever its spelling as JSON. The report ID alone would not do: nobody
// proves who sent one, so a stranger could take an ID before its report.
func identity(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}

	return json.Marshal(v) // members in the order of their names
}

// keep stores a report once, durably before it returns, under a name made
// from its content alone.
func (b *Inbox) keep(raw []byte) (stored bool, err error) {
	id, err := identity(raw)
	if err != nil {
		return false, err
	}

	sum := sha256.Sum256(id)
	name := hex.EncodeToString(sum[:16]) + inboxSuffix

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.have[name] {
		return false, nil
	}

	var z bytes.Buffer

	w := gzip.NewWriter(&z)
	if _, err := w.Write(raw); err != nil {
		return false, err
	}

	if err := w.Close(); err != nil {
		return false, err
	}

	if b.used+int64(z.Len()) > b.maxBytes {
		if err := b.reclaim(); err != nil {
			return false, err
		}

		if b.used+int64(z.Len()) > b.maxBytes {
			return false, errInboxFull
		}
	}

	path := filepath.Join(b.dir, b.now().UTC().Format("20060102")+"-"+name)
	if err := publish(path, z.Bytes()); err != nil {
		return false, err
	}

	b.used += int64(z.Len())
	b.have[name] = true

	return true, nil
}

// publish writes a file and syncs it and its name.
func publish(path string, data []byte) error {
	f, err := os.OpenFile(path+tmpSuffix, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640) //nolint:gosec // readable for the operator's group
	if err != nil {
		return err
	}

	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}

	if cerr := f.Close(); err == nil {
		err = cerr
	}

	if err == nil {
		err = os.Rename(path+tmpSuffix, path)
	}

	if err != nil {
		return err
	}

	return syncDir(filepath.Dir(path))
}

// expire applies the retention every hour until ctx ends.
func (r *Receiver) expire(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}

		for _, b := range r.Inboxes {
			b.mu.Lock()
			err := b.reclaim()
			b.mu.Unlock()

			if err != nil {
				r.Log.Warn("received tls reports not cleaned up", "organization", b.Organization, "error", storageError(err))
			}
		}
	}
}

// ServeHTTP takes one report: 201 keeps it, 200 has it already, 400 is no
// report, 403 one about a foreign domain, and 503 asks to come back.
func (r *Receiver) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	r.once.Do(func() { r.slots = make(chan struct{}, maxReceiving) })

	if q.URL.Path != ReceivePath || q.Method != http.MethodPost {
		http.Error(w, "not found", http.StatusNotFound)

		return
	}

	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		busy(w)

		return
	}

	raw, status := readReport(w, q)
	if status != 0 {
		http.Error(w, "not a TLS report", status)

		return
	}

	var rep tlsrpt.Report
	if json.Unmarshal(raw, &rep) != nil || !plausible(rep) {
		http.Error(w, "not a TLS report", http.StatusBadRequest)

		return
	}

	b := r.inbox(rep)
	if b == nil {
		http.Error(w, "not about a domain of this service", http.StatusForbidden)

		return
	}

	stored, err := b.keep(raw)

	switch {
	case err != nil:
		r.Telemetry.received(b.Organization, "refused")
		r.Log.Warn("received tls report not kept", "organization", b.Organization, "error", storageError(err))
		busy(w)
	case !stored:
		r.Telemetry.received(b.Organization, "duplicate")
		w.WriteHeader(http.StatusOK)
	default:
		r.Telemetry.received(b.Organization, "stored")
		r.summarize(b.Organization, rep)
		w.WriteHeader(http.StatusCreated)
	}
}

func busy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "600")
	http.Error(w, "try again later", http.StatusServiceUnavailable)
}

// storageError leaves out the path.
func storageError(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}

	return err
}

// readReport reads and unpacks the body; status is 0 or the refusal.
func readReport(w http.ResponseWriter, q *http.Request) (raw []byte, status int) {
	typ, _, _ := mime.ParseMediaType(q.Header.Get("Content-Type"))

	var in io.Reader = http.MaxBytesReader(w, q.Body, maxReportBody)

	switch typ {
	case "application/tlsrpt+json":
	case "application/tlsrpt+gzip":
		zr, err := gzip.NewReader(in)
		if err != nil {
			return nil, http.StatusBadRequest
		}

		in = zr
	default:
		return nil, http.StatusUnsupportedMediaType
	}

	raw, err := io.ReadAll(io.LimitReader(in, maxReportSize+1))

	var large *http.MaxBytesError

	switch {
	case errors.As(err, &large) || len(raw) > maxReportSize:
		return nil, http.StatusRequestEntityTooLarge
	case err != nil:
		return nil, http.StatusBadRequest
	}

	return raw, 0
}

// plausible checks what the summary relies on; the rest is kept as it came.
func plausible(rep tlsrpt.Report) bool {
	if _, err := time.Parse(time.RFC3339, rep.DateRange.Start); err != nil || len(rep.Policies) == 0 || len(rep.Policies) > maxPolicies {
		return false
	}

	for _, p := range rep.Policies {
		if !hostName(p.Policy.Domain, false) || p.Summary.Success < 0 || p.Summary.Failure < 0 || p.Summary.Success > maxSessions || p.Summary.Failure > maxSessions ||
			slices.ContainsFunc(p.FailureDetails, func(d tlsrpt.FailureDetail) bool { return d.Count < 0 || d.Count > maxSessions }) {
			return false
		}
	}

	return true
}

// inbox is the organization whose domains the report is about, all of them.
func (r *Receiver) inbox(rep tlsrpt.Report) *Inbox {
	for _, b := range r.Inboxes {
		if !slices.ContainsFunc(rep.Policies, func(p tlsrpt.ReportPolicy) bool {
			return !slices.Contains(b.Domains, strings.ToLower(strings.TrimSuffix(p.Policy.Domain, ".")))
		}) {
			return b
		}
	}

	return nil
}

// summarize logs one line per policy domain, with the failures by result.
func (r *Receiver) summarize(org string, rep tlsrpt.Report) {
	type sum struct {
		success, failure int64
		results          map[string]int64
	}

	by := map[string]*sum{}

	for _, p := range rep.Policies {
		d := strings.ToLower(p.Policy.Domain)
		if by[d] == nil {
			by[d] = &sum{results: map[string]int64{}}
		}

		by[d].success += p.Summary.Success
		by[d].failure += p.Summary.Failure

		for _, f := range p.FailureDetails {
			result := "other"
			if slices.Contains(resultTypes, f.Result) {
				result = f.Result
			}

			by[d].results[result] += f.Count
		}
	}

	for d, s := range by {
		var results []string
		for k, n := range s.results {
			results = append(results, k+"="+strconv.FormatInt(n, 10))
		}

		slices.Sort(results)
		r.Telemetry.receivedSessions(org, s.success, s.failure)
		r.Log.Info("tls report received", "organization", org, "claimed_reporter", clip(rep.OrganizationName), "policy_domain", d,
			"start", clip(rep.DateRange.Start), "successful", s.success, "failed", s.failure, "failures", strings.Join(results, " "))
	}
}

// clip bounds a foreign text for the log.
func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}

		return r
	}, s)

	return s[:min(len(s), 128)]
}

// newReceiver opens the inboxes of the organizations that receive reports;
// nil means that none does.
func newReceiver(c config.Config, log *slog.Logger, t *Telemetry) (*Receiver, error) {
	r := &Receiver{Log: log, Telemetry: t}

	for name, oc := range c.TLSRPT {
		if !oc.Receive {
			continue
		}

		b, err := OpenInbox(name, oc.ReceiveDomains, oc.ReceiveDirectory, oc.ReceiveMaxBytes, oc.Retention.Std(), nil)
		if err != nil {
			r.close()

			return nil, fmt.Errorf("tlsrpt organization %s: tlsrpt.receive_directory: %w", name, storageError(err))
		}

		r.Inboxes = append(r.Inboxes, b)
	}

	if len(r.Inboxes) == 0 {
		return nil, nil //nolint:nilnil // receiving is off
	}

	return r, nil
}

// close gives every directory up.
func (r *Receiver) close() {
	if r != nil {
		for _, b := range r.Inboxes {
			b.close()
		}
	}
}

// serve listens for foreign reports until ctx ends; wait returns after the
// last request, and failed learns of a listener that ends by itself. current
// is the listener's TLS configuration, which a reload replaces.
func (r *Receiver) serve(ctx context.Context, listen string, current *atomic.Pointer[tls.Config], failed func(error)) (wait func(), err error) {
	if r == nil {
		return func() {}, nil
	}

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
	if err != nil {
		return nil, err
	}

	var wg sync.WaitGroup

	wg.Go(func() { r.expire(ctx) })
	wg.Go(func() {
		if err := serveUntil(ctx, tls.NewListener(ln, following(current)), r, r.Log); err != nil {
			failed(fmt.Errorf("tlsrpt.receive_listen: %w", err))
		}
	})

	r.Log.Info("receiving tls reports", "listen", listen, "organizations", len(r.Inboxes))

	return wg.Wait, nil
}

// following asks for the current TLS settings per handshake, so a reload
// rotates them for the next connection.
func following(current *atomic.Pointer[tls.Config]) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return current.Load(), nil },
	}
}

// drainTime is how long running requests may take once the service stops.
var drainTime = 10 * time.Second // a test shortens it

// serveUntil serves h until ctx ends. It returns when no request runs any
// more: what they use may be closed then.
func serveUntil(ctx context.Context, ln net.Listener, h http.Handler, log *slog.Logger) error {
	var running sync.WaitGroup

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			running.Add(1)
			defer running.Done()

			h.ServeHTTP(w, r)
		}),
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug), MaxHeaderBytes: 16 << 10,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, WriteTimeout: time.Minute, IdleTimeout: 2 * time.Minute,
	}

	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)

		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTime)
		defer cancel()

		if srv.Shutdown(sctx) != nil {
			_ = srv.Close() // ends their connections and contexts
		}
	})

	err := srv.Serve(ln)

	if !stop() {
		<-stopped
	}

	running.Wait()

	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}

	return err
}
