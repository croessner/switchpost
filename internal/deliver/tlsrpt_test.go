package deliver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/dane"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/mtasts"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/testpki"
	"github.com/croessner/switchpost/internal/tlsrpt"
	"github.com/croessner/switchpost/smtp"
)

// brokenSTS fails the fetch of one domain after its discovery record.
type brokenSTS struct {
	stsFake
	broken string
}

func (b brokenSTS) DiscoveryRecords(ctx context.Context, domain string) ([]string, error) {
	if domain == b.broken {
		return []string{"v=STSv1; id=7"}, nil
	}

	return b.stsFake.DiscoveryRecords(ctx, domain)
}

func (b brokenSTS) FetchPolicy(ctx context.Context, domain string) (mtasts.Policy, error) {
	if domain == b.broken {
		return mtasts.Policy{}, errors.New("connection refused")
	}

	return b.stsFake.FetchPolicy(ctx, domain)
}

type findings struct {
	mu  sync.Mutex
	all []tlsrpt.Finding
}

func (f *findings) add(x tlsrpt.Finding) {
	f.mu.Lock()
	f.all = append(f.all, x)
	f.mu.Unlock()
}

// keys returns "type domain result mx" per finding, sorted.
func (f *findings) keys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	var out []string
	for _, x := range f.all {
		out = append(out, strings.Join([]string{x.Policy.Type, x.Policy.Domain, cmpOr(x.Result, "success"), x.ReceivingMX}, " "))
	}

	slices.Sort(out)

	return slices.Compact(out)
}

func cmpOr(a, b string) string {
	if a == "" {
		return b
	}

	return a
}

// TestTLSReportFindings (M3.4 WP-7a, RFC 8460 §4): deliver records the
// policy and the result of each TLS session and of each exchanger a
// policy excluded; testing-mode MTA-STS findings are recorded while the
// mail is delivered; a failed policy fetch is a finding; a route without
// TLS records nothing.
func TestTLSReportFindings(t *testing.T) {
	f := newFixture(t)
	ca := testpki.NewCA(t, "report test CA")
	accept := func(string) string { return "250 2.1.5 ok" }

	good := &peer{tls: &tls.Config{Certificates: []tls.Certificate{ca.Server(t, "good.mx").Cert}, MinVersion: tls.VersionTLS12}, rcpt: accept, final: all("250 2.0.0 queued")}
	plain := &peer{rcpt: accept, final: all("250 2.0.0 queued")}
	d := &mxDial{to: map[string]string{
		"198.51.100.2:25": good.listen(t, "tcp", "127.0.0.1:0"),
		"198.51.100.4:25": plain.listen(t, "tcp", "127.0.0.1:0"),
	}}
	dns := fakeDNS{
		mx: map[string]dnsres.MX{
			"enforced.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "outside.mx", 20, "good.mx")},
			"testing.test":  {Kind: dnsres.MXHosts, Hosts: hosts(10, "plain.mx")},
			"mismatch.test": {Kind: dnsres.MXHosts, Hosts: hosts(10, "good.mx")},
			"none.test":     {Kind: dnsres.MXHosts, Hosts: hosts(10, "plain.mx")},
			"broken.test":   {Kind: dnsres.MXHosts, Hosts: hosts(10, "good.mx")},
		},
		addrs: map[string][]string{"outside.mx": {"198.51.100.1"}, "good.mx": {"198.51.100.2"}, "plain.mx": {"198.51.100.4"}},
	}
	src := brokenSTS{broken: "broken.test", stsFake: stsFake{
		"enforced.test": {Mode: mtasts.ModeEnforce, MX: []string{"good.mx"}, MaxAge: time.Hour},
		"testing.test":  {Mode: mtasts.ModeTesting, MX: []string{"plain.mx"}, MaxAge: time.Hour},
		"mismatch.test": {Mode: mtasts.ModeTesting, MX: []string{"*.nowhere.test"}, MaxAge: time.Hour},
	}}

	var qids []queue.QueueID
	for _, dom := range []string{"enforced.test", "testing.test", "mismatch.test", "none.test", "broken.test"} {
		qids = append(qids, f.publish("a@example.test", message, "internet", "x@"+dom))
	}

	cleartext := f.publish("a@example.test", message, "plain", "x@none.test")

	got := &findings{}

	f.delivererCfg(map[string]Route{"internet": {MX: true, TLS: unverifiedTLS("", false)}, "plain": {MX: true}}, func(c *Config) {
		c.Dial = d.dial
		c.MX = MXConfig{Resolver: dns, Budget: time.Second, Allow: allowAll, MaxAddresses: 10, MaxSessions: 5,
			STS: &mtasts.Cache{Source: src}, STSRoots: ca.Pool(), Report: got.add}
	})

	for _, qid := range append(qids, cleartext) {
		if j := f.waitFinal(qid, func(j filestore.Job) bool { return j.Rcpts[0].State.Final() }); j.Rcpts[0].State != queue.StateRelayed {
			t.Fatalf("%s: %+v", qid, j.Rcpts[0])
		}
	}

	want := []string{
		"no-policy-found broken.test success ",
		"no-policy-found none.test starttls-not-supported plain.mx", // once: the plain route records nothing
		"sts broken.test sts-policy-fetch-error ",
		"sts enforced.test success ",
		"sts enforced.test validation-failure outside.mx",
		"sts mismatch.test validation-failure good.mx",
		"sts testing.test starttls-not-supported plain.mx",
	}

	if k := got.keys(); !slices.Equal(k, want) {
		t.Fatalf("findings:\n%s\nwant:\n%s", strings.Join(k, "\n"), strings.Join(want, "\n"))
	}

	got.mu.Lock()
	defer got.mu.Unlock()

	for _, x := range got.all {
		if x.Policy.Domain == "none.test" && (x.SendingIP == "" || x.ReceivingIP != "198.51.100.4") {
			t.Errorf("failure detail without addresses: %+v", x)
		}

		if x.Policy.Type == tlsrpt.PolicySTS && x.Policy.Domain == "enforced.test" && !slices.Contains(x.Policy.Strings, "mode: enforce") {
			t.Errorf("policy text: %+v", x.Policy)
		}
	}

	if n := countDomain(got.all, "none.test"); n != 1 {
		t.Errorf("none.test findings %d, want 1 (the route without TLS records none)", n)
	}
}

func countDomain(fs []tlsrpt.Finding, domain string) int {
	n := 0

	for _, x := range fs {
		if x.Policy.Domain == domain {
			n++
		}
	}

	return n
}

type kinded string

func (k kinded) Error() string          { return "tls failure" }
func (k kinded) TLSFailureKind() string { return string(k) }

// TestTLSReportResults (M3.4 WP-7a, RFC 8460 §4.3): TLS failure kinds
// and fetch errors map to result types; a TLSA set reports as a tlsa
// policy naming the exchanger.
func TestTLSReportResults(t *testing.T) {
	m := MXConfig{}
	tg := target{host: "mx.example.net", dane: danePolicy{tlsa: []string{"3 1 1 ab"}}}

	for _, tc := range []struct {
		err  error
		want string
	}{
		{smtp.ErrTLSUnavailable, tlsrpt.StartTLSNotSupported},
		{smtp.ErrTLSRefused, tlsrpt.StartTLSNotSupported},
		{x509.HostnameError{Host: "x"}, tlsrpt.CertificateHostMismatch},
		{x509.UnknownAuthorityError{}, tlsrpt.CertificateNotTrusted},
		{x509.CertificateInvalidError{Reason: x509.Expired}, tlsrpt.CertificateExpired},
		{x509.CertificateInvalidError{Reason: x509.NotAuthorizedToSign}, tlsrpt.ValidationFailure},
		{kinded("dane"), tlsrpt.ValidationFailure},
		{fmt.Errorf("wrapped: %w", smtp.ErrTLSHandshake), tlsrpt.ValidationFailure},
	} {
		got, _, ok := m.sessionResult(tg, smtp.Result{Err: tc.err})
		if !ok || got != tc.want {
			t.Errorf("%v: %q %v, want %q", tc.err, got, ok, tc.want)
		}
	}

	usable := tg
	usable.dane.records = []dane.Record{{Usage: 3, Selector: 1, MatchingType: 1, Data: []byte{0xab}}}

	if p := targetPolicy("example.net", usable); p.Type != tlsrpt.PolicyTLSA || p.MXHost[0] != "mx.example.net" || p.Strings[0] != "3 1 1 ab" {
		t.Errorf("tlsa policy: %+v", p)
	}

	// An unusable-only set reports tlsa-invalid; with an MTA-STS policy
	// the session reports under it.
	got := &findings{}
	mr := MXConfig{Report: got.add}
	ok := smtp.Result{TLS: &tls.ConnectionState{}, Recipients: []smtp.RecipientResult{{Outcome: smtp.OutcomeAccepted, Phase: smtp.PhaseData}}}
	mr.sessionFinding("example.net", tg, nil, ok, true)

	withSTS := tg
	withSTS.dane.sts = &mtasts.Policy{Mode: mtasts.ModeEnforce, MX: []string{"mx.example.net"}, MaxAge: time.Hour}
	mr.sessionFinding("example.net", withSTS, nil, ok, true)

	if k := got.keys(); !slices.Equal(k, []string{"sts example.net success ", "tlsa example.net tlsa-invalid mx.example.net"}) {
		t.Errorf("unusable-only set: %v", k)
	}

	for _, tc := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("parse: %w", mtasts.ErrPolicy), tlsrpt.STSPolicyInvalid},
		{&url.Error{Op: "Get", Err: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}}, tlsrpt.STSWebPKIInvalid},
		{errors.New("mtasts: status 404"), tlsrpt.STSPolicyFetchError},
	} {
		if got := stsFetchResult(tc.err); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.err, got, tc.want)
		}
	}
}

// TestTLSReportHandoff (M3.4 WP-7a): the role's recorder closes a batch
// at stop and posts it over HTTPS with the organization's client
// certificate; the service sees the source, the organization and the
// batch ID as idempotency key.
func TestTLSReportHandoff(t *testing.T) {
	ca := testpki.NewCA(t, "report service CA")
	dir := t.TempDir()
	chain, key := ca.Client(t, "mx1").Write(t, dir)
	caFile := filepath.Join(dir, "ca.pem")

	if err := os.WriteFile(caFile, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	var (
		mu    sync.Mutex
		got   []tlsrpt.Batch
		peers []string
	)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b tlsrpt.Batch
		if r.URL.Path != tlsrptBatchPath || json.NewDecoder(r.Body).Decode(&b) != nil || r.Header.Get("Idempotency-Key") != b.ID {
			w.WriteHeader(http.StatusBadRequest)

			return
		}

		mu.Lock()

		got, peers = append(got, b), append(peers, r.TLS.PeerCertificates[0].Subject.CommonName)
		mu.Unlock()

		w.WriteHeader(http.StatusCreated)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.Server(t, "localhost").Cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.Pool(), MinVersion: tls.VersionTLS12}
	srv.StartTLS()

	defer srv.Close()

	c := config.Config{
		TLS: map[string]config.TLSProfile{"client": {CAFile: caFile, Certificates: []config.TLSCertificate{{Chain: config.SecretFile(chain), PrivateKey: config.SecretFile(key)}}}},
		TLSRPT: map[string]config.TLSRPTOrganization{"example": {
			Endpoint: "localhost:" + srv.URL[strings.LastIndex(srv.URL, ":")+1:], TLSProfile: "client",
			BatchInterval: config.Duration(time.Hour), MaxEntries: 100, MaxBatchBytes: 1 << 20, MaxPendingBytes: 1 << 20, Timeout: config.Duration(5 * time.Second),
		}},
	}

	report, stop, err := startTLSRPT(context.Background(), c, config.Instance{TLSRPTOrganization: "example"}, "mx1", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	report(tlsrpt.Finding{Policy: tlsrpt.Policy{Type: tlsrpt.PolicyNone, Domain: "example.net"}})
	report(tlsrpt.Finding{Policy: tlsrpt.Policy{Type: tlsrpt.PolicyNone, Domain: "example.net"}, Result: tlsrpt.StartTLSNotSupported, ReceivingMX: "mx.example.net"})
	stop()

	mu.Lock()
	defer mu.Unlock()

	if len(got) != 1 || got[0].Organization != "example" || got[0].Source != "mx1" || !strings.HasPrefix(got[0].ID, "mx1/") || got[0].Findings() != 2 || peers[0] != "mx1" {
		t.Fatalf("batches %+v from %v", got, peers)
	}

	if none, _, err := startTLSRPT(context.Background(), c, config.Instance{}, "mx1", slog.New(slog.DiscardHandler)); none != nil || err != nil {
		t.Fatalf("without an organization: %v", err)
	}
}

// TestTLSReportUnusableTLSA: with only unusable TLSA
// records the testing-mode STS policy is the one reported, and it is
// checked: an exchanger it does not name is a validation failure, not a
// success.
func TestTLSReportUnusableTLSA(t *testing.T) {
	m := MXConfig{}
	tg := target{host: "mx.example.net", dane: danePolicy{tlsa: []string{"3 1 9 ab"},
		sts: &mtasts.Policy{Mode: mtasts.ModeTesting, MX: []string{"*.nowhere.test"}, MaxAge: time.Hour}}}

	res := smtp.Result{TLS: &tls.ConnectionState{}, Recipients: []smtp.RecipientResult{{Outcome: smtp.OutcomeAccepted, Phase: smtp.PhaseFinal}}}
	if got, reason, ok := m.sessionResult(tg, res); !ok || got != tlsrpt.ValidationFailure || reason != reasonSTSNoMatch {
		t.Fatalf("result %q %q %v", got, reason, ok)
	}

	if p := targetPolicy("example.net", tg); p.Type != tlsrpt.PolicySTS {
		t.Fatalf("reported policy %q", p.Type)
	}
}
