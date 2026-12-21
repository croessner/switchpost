// Package tlsrpt collects the outbound TLS findings of SMTP TLS
// Reporting (RFC 8460) in a delivery process and hands them off as
// bounded partial aggregates to the separate reporting service
// (ARCHITECTURE "Separate TLS-RPT service"). Nothing here sends an
// external report, and nothing here may block or change a delivery.
//
// A finding names the policy that applied to one session or one
// planning decision, and its result: success or one of the result types
// of RFC 8460 §4.3. Findings carry no envelope address, no queue ID and
// no message content.
package tlsrpt

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// Policy types (RFC 8460 §4.4).
const (
	PolicySTS  = "sts"
	PolicyTLSA = "tlsa"
	PolicyNone = "no-policy-found"
)

// Result types (RFC 8460 §4.3). Success is the empty result.
const (
	Success                 = ""
	StartTLSNotSupported    = "starttls-not-supported"
	CertificateHostMismatch = "certificate-host-mismatch"
	CertificateExpired      = "certificate-expired"
	CertificateNotTrusted   = "certificate-not-trusted"
	ValidationFailure       = "validation-failure"
	TLSAInvalid             = "tlsa-invalid"
	DNSSECInvalid           = "dnssec-invalid"
	DANERequired            = "dane-required"
	STSPolicyFetchError     = "sts-policy-fetch-error"
	STSPolicyInvalid        = "sts-policy-invalid"
	STSWebPKIInvalid        = "sts-webpki-invalid"
)

// Policy is the policy a finding was checked against: its type, its
// domain, its text and the MX host or patterns it names (RFC 8460 §4.4).
// Different policy contents stay different entries.
type Policy struct {
	Type    string   `json:"policy-type"`
	Domain  string   `json:"policy-domain"`
	Strings []string `json:"policy-string,omitempty"`
	MXHost  []string `json:"mx-host,omitempty"`
}

func (p Policy) key() string {
	return p.Type + "\x00" + strings.ToLower(p.Domain) + "\x00" + strings.Join(p.Strings, "\x01") + "\x00" + strings.Join(p.MXHost, "\x01")
}

// Finding is one TLS session or planning decision.
type Finding struct {
	At     time.Time
	Policy Policy
	// Result is Success or a result type.
	Result string
	// SendingIP, ReceivingMX and ReceivingIP describe a failed session
	// where known (RFC 8460 §4.4 failure details).
	SendingIP   string
	ReceivingMX string
	ReceivingIP string
	// Reason is an optional failure reason code, a fixed SwitchPost
	// reason such as "mx.tls.dane", never peer text.
	Reason string
}

// FailureDetail counts failed sessions of one kind.
type FailureDetail struct {
	Result      string `json:"result-type"`
	SendingIP   string `json:"sending-mta-ip,omitempty"`
	ReceivingMX string `json:"receiving-mx-hostname,omitempty"`
	ReceivingIP string `json:"receiving-ip,omitempty"`
	Reason      string `json:"failure-reason-code,omitempty"`
	Count       int64  `json:"failed-session-count"`
}

func (d FailureDetail) key() string {
	return d.Result + "\x00" + d.SendingIP + "\x00" + strings.ToLower(d.ReceivingMX) + "\x00" + d.ReceivingIP + "\x00" + d.Reason
}

// PolicyCount is the increment of one policy within a batch.
type PolicyCount struct {
	Policy  Policy          `json:"policy"`
	Success int64           `json:"total-successful-session-count"`
	Failure int64           `json:"total-failure-session-count"`
	Details []FailureDetail `json:"failure-details,omitempty"`
}

// Batch is one closed partial aggregate: only increments since the
// previous batch of the same run, all within one UTC day. Its ID, built
// from the source, the run and the sequence number, stays the same on
// every handoff retry; a restart starts a new run.
type Batch struct {
	ID           string        `json:"id"`
	Organization string        `json:"organization"`
	Source       string        `json:"source"`
	Run          string        `json:"run"`
	Seq          uint64        `json:"seq"`
	Day          string        `json:"day"`
	Start        time.Time     `json:"start"`
	End          time.Time     `json:"end"`
	Policies     []PolicyCount `json:"policies"`
	// Lost counts findings dropped since the previous batch: a full
	// buffer or a batch that could not be handed off in time.
	Lost int64 `json:"lost,omitempty"`
}

// Limits close a batch. Zero values take the defaults.
type Limits struct {
	// Interval closes the open batch at the latest; default 1m.
	Interval time.Duration
	// MaxEntries counts policies and failure details; default 1000.
	MaxEntries int
	// MaxBytes bounds the estimated encoded size; default 1 MiB.
	MaxBytes int
}

func (l Limits) withDefaults() Limits {
	if l.Interval <= 0 {
		l.Interval = time.Minute
	}

	if l.MaxEntries <= 0 {
		l.MaxEntries = 1000
	}

	if l.MaxBytes <= 0 {
		l.MaxBytes = 1 << 20
	}

	return l
}

// entryOverhead approximates the encoding of one entry beyond its text.
const entryOverhead = 96

type openPolicy struct {
	count   PolicyCount
	details map[string]int
}

// Aggregator collects findings into the open batch and closes it at the
// limits and at midnight UTC. Close passes every closed batch to the
// emit function, outside the lock.
type Aggregator struct {
	org, source, run string
	limits           Limits
	now              func() time.Time
	emit             func(Batch)

	mu      sync.Mutex
	seq     uint64
	day     string
	start   time.Time
	order   []string
	open    map[string]*openPolicy
	entries int
	bytes   int
	lost    int64
	closed  time.Time // the last close, for loss-only batches
}

// NewAggregator returns an aggregator for one reporting organization and
// source. now defaults to time.Now; emit receives each closed batch.
func NewAggregator(org, source string, limits Limits, now func() time.Time, emit func(Batch)) *Aggregator {
	if now == nil {
		now = time.Now
	}

	return &Aggregator{org: org, source: source, run: newRun(), limits: limits.withDefaults(), now: now, emit: emit, open: map[string]*openPolicy{}, closed: now()}
}

func newRun() string {
	var b [8]byte

	_, _ = rand.Read(b[:])

	return hex.EncodeToString(b[:])
}

// Run returns the run ID of this process.
func (a *Aggregator) Run() string { return a.run }

// Interval returns the closing interval.
func (a *Aggregator) Interval() time.Duration { return a.limits.Interval }

// Record adds a finding. A finding of a later UTC day closes the open
// batch first; reaching a limit closes the batch after it.
func (a *Aggregator) Record(f Finding) {
	if f.At.IsZero() {
		f.At = a.now()
	}

	f.Policy = normalize(f.Policy)
	f.ReceivingMX = strings.ToLower(f.ReceivingMX)

	day := f.At.UTC().Format(time.DateOnly)

	var closed []Batch

	a.mu.Lock()

	if a.day != "" && a.day != day {
		closed = append(closed, a.closeLocked(f.At))
	}

	if a.day == "" {
		a.day, a.start = day, f.At.UTC()
	}

	a.addLocked(f)

	if a.entries >= a.limits.MaxEntries || a.bytes >= a.limits.MaxBytes {
		closed = append(closed, a.closeLocked(f.At))
	}

	a.mu.Unlock()

	a.send(closed)
}

// Lose counts findings dropped outside the aggregator; the next batch
// carries the count.
func (a *Aggregator) Lose(n int64) {
	a.mu.Lock()
	a.lost += n
	a.mu.Unlock()
}

// Tick closes the open batch when its interval has passed or its day has
// ended; the caller runs it about once per interval.
func (a *Aggregator) Tick() {
	now := a.now()

	a.mu.Lock()

	var closed []Batch

	switch {
	case a.day != "" && (now.Sub(a.start) >= a.limits.Interval || now.UTC().Format(time.DateOnly) != a.day):
		closed = append(closed, a.closeLocked(now))
	case a.day == "" && a.lost > 0 && now.Sub(a.closed) >= a.limits.Interval:
		// A loss alone is reported too.
		closed = append(closed, a.closeLocked(now))
	}

	a.mu.Unlock()

	a.send(closed)
}

// Flush closes the open batch, if any, at shutdown.
func (a *Aggregator) Flush() {
	a.mu.Lock()

	var closed []Batch
	if a.day != "" || a.lost > 0 {
		closed = append(closed, a.closeLocked(a.now()))
	}

	a.mu.Unlock()

	a.send(closed)
}

func (a *Aggregator) send(bs []Batch) {
	for _, b := range bs {
		if a.emit != nil {
			a.emit(b)
		}
	}
}

func (a *Aggregator) addLocked(f Finding) {
	k := f.Policy.key()

	p := a.open[k]
	if p == nil {
		p = &openPolicy{count: PolicyCount{Policy: f.Policy}, details: map[string]int{}}
		a.open[k] = p
		a.order = append(a.order, k)
		a.entries++
		a.bytes += entryOverhead + textLen(f.Policy.Domain) + textLen(f.Policy.Strings...) + textLen(f.Policy.MXHost...)
	}

	if f.Result == Success {
		p.count.Success++

		return
	}

	p.count.Failure++

	d := FailureDetail{Result: f.Result, SendingIP: f.SendingIP, ReceivingMX: f.ReceivingMX, ReceivingIP: f.ReceivingIP, Reason: f.Reason}
	dk := d.key()

	if i, ok := p.details[dk]; ok {
		p.count.Details[i].Count++

		return
	}

	d.Count = 1
	p.details[dk] = len(p.count.Details)
	p.count.Details = append(p.count.Details, d)
	a.entries++
	a.bytes += entryOverhead + len(dk)
}

// normalize makes equal policies equal entries: the domain and MX hosts
// in lower case, TLSA records sorted (an RRset has no order). MTA-STS
// lines keep their order.
func normalize(p Policy) Policy {
	p.Domain = strings.ToLower(p.Domain)

	mx := make([]string, len(p.MXHost))
	for i, h := range p.MXHost {
		mx[i] = strings.ToLower(h)
	}

	p.MXHost = mx
	if p.Type == PolicyTLSA {
		p.Strings = slices.Sorted(slices.Values(p.Strings))
	}

	if len(p.MXHost) == 0 {
		p.MXHost = nil
	}

	return p
}

func textLen(s ...string) int {
	n := 0
	for _, v := range s {
		n += len(v) + 4
	}

	return n
}

// closeLocked returns the open batch and starts an empty one.
func (a *Aggregator) closeLocked(end time.Time) Batch {
	a.seq++

	day := a.day
	if day == "" {
		day = end.UTC().Format(time.DateOnly)
	}

	b := Batch{
		ID: fmt.Sprintf("%s/%s/%d", a.source, a.run, a.seq), Organization: a.org, Source: a.source, Run: a.run, Seq: a.seq,
		Day: day, Start: a.start, End: end.UTC(), Lost: a.lost, Policies: make([]PolicyCount, 0, len(a.order)),
	}

	for _, k := range a.order {
		b.Policies = append(b.Policies, a.open[k].count)
	}

	a.day, a.start, a.order, a.open, a.entries, a.bytes, a.lost, a.closed = "", time.Time{}, nil, map[string]*openPolicy{}, 0, 0, 0, end

	return b
}

// Findings counts the sessions of a batch, the unit of Lost.
func (b Batch) Findings() int64 {
	var n int64
	for _, p := range b.Policies {
		n += p.Success + p.Failure
	}

	return n
}

// Encode returns the batch as JSON.
func (b Batch) Encode() ([]byte, error) { return json.Marshal(b) }
