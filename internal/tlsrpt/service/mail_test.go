package service

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/dkimsign"
	"github.com/croessner/switchpost/internal/tlsrpt"
)

// mailServer is a submission server with STARTTLS that keeps what it gets.
type mailServer struct {
	addr string
	mu   sync.Mutex
	// refuse answers RCPT with 451.
	refuse   bool
	tls      *tls.Config
	envelope []string
	messages []string
	secure   []bool
	conns    int
}

func newMailServer(t *testing.T, cfg *tls.Config) *mailServer {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = l.Close() })

	s := &mailServer{addr: l.Addr().String(), tls: cfg}

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}

			go s.serve(c)
		}
	}()

	return s
}

func (s *mailServer) serve(c net.Conn) {
	defer func() { _ = c.Close() }()

	s.mu.Lock()
	s.conns++
	refuse := s.refuse
	s.mu.Unlock()

	secure := false
	r := bufio.NewReader(c)
	say := func(line string) { _, _ = io.WriteString(c, line+"\r\n") }

	say("220 mail.example.org ESMTP")

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}

		line = strings.TrimSpace(line)

		switch verb, _, _ := strings.Cut(strings.ToUpper(line), " "); {
		case verb == "EHLO" && s.tls != nil && !secure:
			say("250-mail.example.org\r\n250 STARTTLS")
		case verb == "EHLO":
			say("250 mail.example.org")
		case verb == "STARTTLS":
			say("220 go")

			tc := tls.Server(c, s.tls)
			c, r, secure = tc, bufio.NewReader(tc), true
		case verb == "RCPT" && refuse:
			say("451 4.3.0 later")
		case verb == "MAIL", verb == "RCPT":
			s.keep(&s.envelope, line)
			say("250 2.0.0 ok")
		case verb == "DATA":
			say("354 go")
			s.keep(&s.messages, content(r))
			s.mu.Lock()
			s.secure = append(s.secure, secure)
			s.mu.Unlock()
			say("250 2.0.0 stored")
		case verb == "QUIT":
			say("221 bye")

			return
		default:
			say("250 ok")
		}
	}
}

func content(r *bufio.Reader) string {
	var b strings.Builder

	for l, err := r.ReadString('\n'); err == nil && l != ".\r\n"; l, err = r.ReadString('\n') {
		b.WriteString(l)
	}

	return b.String()
}

func (s *mailServer) keep(to *[]string, v string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	*to = append(*to, v)
}

func (s *mailServer) refusing(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.refuse = v
}

func (s *mailServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.messages)
}

func reportKey(t *testing.T) (*dkimsign.Signer, string) {
	t.Helper()

	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}

	pub, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	s, err := dkimsign.New("sender.example.org", "tlsrpt", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}

	return s, "tlsrpt._domainkey.sender.example.org v=DKIM1; k=rsa; s=tlsrpt:email; p=" + base64.StdEncoding.EncodeToString(pub) + "\n"
}

// TestMailReports (M12.4): a report goes to the mailto targets as RFC 8460
// §5.3 wants it, over verified TLS; a refusal is tried again, and a target
// that has it is left alone.
func TestMailReports(t *testing.T) {
	f := newFixture(t)
	ms := newMailServer(t, &tls.Config{Certificates: []tls.Certificate{f.ca.Server(t, "mail.example.org").Cert}, MinVersion: tls.VersionTLS12})
	org := f.svc.Orgs["example"]
	org.DKIM, _ = reportKey(t)
	f.svc.Submission = &Submission{Endpoint: ms.addr, TLS: func() *tls.Config {
		return &tls.Config{ServerName: "mail.example.org", RootCAs: f.ca.Pool(), MinVersion: tls.VersionTLS12}
	}}
	f.txt["_smtp._tls.mailto.test"] = []string{"v=TLSRPTv1;rua=mailto:tls%2Dreports@mailto.test?subject=x,mailto:no-address"}

	ms.refusing(true)

	b := batch("mx1", 1, 5)
	b.Policies[0].Policy.Domain = "mailto.test"

	if _, _, err := org.Journal.Accept(t.Context(), b); err != nil {
		t.Fatal(err)
	}

	f.clk.set(day0.Add(25*time.Hour + time.Minute))
	f.svc.Step(t.Context())

	if d, _ := org.Journal.(*Journal).Get("2026-12-18", "mailto.test"); d.Status != StatusPending || ms.count() != 0 {
		t.Fatalf("after a refusal: %+v, %d messages", d, ms.count())
	}

	ms.refusing(false)

	for range 2 {
		f.clk.set(f.clk.now().Add(5 * time.Minute))
		f.svc.Step(t.Context())
	}

	ms.mu.Lock()
	defer ms.mu.Unlock()

	if len(ms.messages) != 1 || !ms.secure[0] || !strings.HasPrefix(ms.envelope[len(ms.envelope)-2], "MAIL FROM:<reports@sender.example.org>") || ms.envelope[len(ms.envelope)-1] != "RCPT TO:<tls-reports@mailto.test>" {
		t.Fatalf("%d messages, envelope %q", len(ms.messages), ms.envelope)
	}

	checkMail(t, ms.messages[0])
}

func checkMail(t *testing.T, raw string) {
	t.Helper()

	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}

	for k, want := range map[string]string{
		"From": "<reports@sender.example.org>", "To": "<tls-reports@mailto.test>",
		"Subject":           "Report Domain: mailto.test Submitter: sender.example.org Report-ID: <20261218.mailto.test.example@sender.example.org>",
		"Message-Id":        "<20261218.mailto.test.example@sender.example.org>",
		"Tls-Report-Domain": "mailto.test", "Tls-Report-Submitter": "sender.example.org", "Tls-Required": "No", "Auto-Submitted": "auto-generated",
	} {
		if got := strings.ReplaceAll(m.Header.Get(k), "\t", " "); strings.Join(strings.Fields(got), " ") != want {
			t.Errorf("%s: %q", k, got)
		}
	}

	if !strings.Contains(m.Header.Get("Dkim-Signature"), "d=sender.example.org; s=tlsrpt;") {
		t.Errorf("signature %q", m.Header.Get("Dkim-Signature"))
	}

	checkParts(t, m)
}

func checkParts(t *testing.T, m *mail.Message) {
	t.Helper()

	typ, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || typ != "multipart/report" || params["report-type"] != "tlsrpt" {
		t.Fatalf("%s %v %v", typ, params, err)
	}

	mr := multipart.NewReader(m.Body, params["boundary"])

	if p, err := mr.NextPart(); err != nil || !strings.HasPrefix(p.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("first part: %v", err)
	}

	p, err := mr.NextPart()
	if err != nil || p.Header.Get("Content-Type") != "application/tlsrpt+gzip" || p.FileName() != "sender.example.org!mailto.test!1797552000!1797638399.json.gz" {
		t.Fatalf("second part: %v %v", p, err)
	}

	zr, err := gzip.NewReader(base64.NewDecoder(base64.StdEncoding, p))
	if err != nil {
		t.Fatal(err)
	}

	var rep tlsrpt.Report
	if err := json.NewDecoder(zr).Decode(&rep); err != nil || rep.ReportID != "20261218.mailto.test.example@sender.example.org" || rep.Policies[0].Summary.Success != 5 {
		t.Errorf("%+v %v", rep, err)
	}
}

// TestMailNeedsTLS: a submission server without STARTTLS or with another name
// gets nothing, and one that is down costs one try for all reports of a step.
func TestMailNeedsTLS(t *testing.T) {
	f := newFixture(t)
	plain := newMailServer(t, nil)
	other := newMailServer(t, &tls.Config{Certificates: []tls.Certificate{f.ca.Server(t, "other.example.org").Cert}, MinVersion: tls.VersionTLS12})
	org := f.svc.Orgs["example"]
	org.DKIM, _ = reportKey(t)
	u, _ := url.Parse("mailto:r@mailto.test")
	d := Day{Day: "2026-12-18", Domain: "mailto.test", ReportID: "a@b"}

	for _, s := range []*mailServer{plain, other} {
		f.svc.Submission = &Submission{Endpoint: s.addr, TLS: func() *tls.Config {
			return &tls.Config{ServerName: "mail.example.org", RootCAs: f.ca.Pool(), MinVersion: tls.VersionTLS12}
		}}

		if err := f.svc.send(t.Context(), org, d, target{key: "k", mailbox: "r@mailto.test"}, []byte("x"), "n", &hostFailures{m: map[string]error{}}); err == nil || s.count() != 0 {
			t.Errorf("%v, %d messages", err, s.count())
		}
	}

	f.svc.Submission = &Submission{Endpoint: "127.0.0.1:1"}
	down := &hostFailures{m: map[string]error{}}

	if err := f.svc.send(t.Context(), org, d, target{key: "k", mailbox: "r@mailto.test"}, []byte("x"), "n", down); err == nil || down.get("mailto:") == nil {
		t.Errorf("an unreachable server: %v", err)
	}

	// Without a key or without mailto among the transports nothing is mailed.
	org.DKIM = nil
	if got := f.svc.targets(org, []*url.URL{u}); len(got) != 0 {
		t.Errorf("mail without a signature: %v", got)
	}
}

// TestTargets: each effective target once, whatever its spelling, and what
// can never take a report is no target.
func TestTargets(t *testing.T) {
	s := &Service{Submission: &Submission{}}
	key, _ := reportKey(t)
	org := &Organization{DKIM: key}

	uris := []string{
		"mailto:r@Example.test", "mailto:r@example.test?subject=x", "mailto:R@example.test", "mailto:nobody", "mailto:a@b.test,c@d.test",
		"https://a.test/x", "https://A.test:443/x", "https://a.test:8443/x", "http://a.test/x",
	}

	var in []*url.URL

	for _, u := range uris {
		p, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}

		in = append(in, p)
	}

	keys := func(ts []target) (out []string) {
		for _, t := range ts {
			out = append(out, t.key)
		}

		return out
	}

	if got := keys(s.targets(org, in)); !slices.Equal(got, []string{"mailto:r@example.test", "mailto:R@example.test", "https://a.test/x"}) {
		t.Errorf("%v", got)
	}

	org.NoHTTPS = true
	if got := s.targets(org, in); len(got) != 2 {
		t.Errorf("mail alone: %v", got)
	}

	var many []*url.URL

	for i := range 30 {
		u, _ := url.Parse("https://h" + strconv.Itoa(i) + ".test/")
		many = append(many, u)
	}

	org.NoHTTPS = false
	if got := s.targets(org, many); len(got) != maxTargets {
		t.Errorf("%d targets", len(got))
	}
}

// TestReportIDText: the ID of a report is a Message-ID for every name an
// organization may have, and differs between two of them.
func TestReportIDText(t *testing.T) {
	seen := map[string]string{}

	for _, name := range []string{"example", "Example Mail", "Example-Mail", "B\u00fccher", "a..b", ".", "a>b@c"} {
		id := (&Organization{Name: name, Contact: "r@sender.test"}).ReportID("2026-12-18", "example.net")
		if a, err := mail.ParseAddress("<" + id + ">"); err != nil || a.Address != id {
			t.Errorf("%s: %s %v", name, id, err)
		}

		if other, dup := seen[id]; dup {
			t.Errorf("%s and %s share %s", name, other, id)
		}

		seen[id] = name
	}

	if id := (&Organization{Name: "example", Contact: "r@sender.test"}).ReportID("2026-12-18", "example.net"); id != "20261218.example.net.example@sender.test" {
		t.Errorf("a plain name changed: %s", id)
	}
}

// TestMailAddress: one plain address, and nothing that could start another
// field or recipient.
func TestMailAddress(t *testing.T) {
	for in, want := range map[string]string{
		"mailto:a@b.test": "a@b.test", "mailto:a%2Bc@b.test?subject=hi": "a+c@b.test", "mailto:a@b.test,c@d.test": "", "mailto:a@b.test%0d%0aBcc:c@d.test": "",
		"mailto:x%20%3Ca@b.test%3E": "", "mailto:%C3%A4@b.test": "", "mailto:nobody": "", "mailto:%22a%20b%22@b.test": "",
	} {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}

		if got, err := mailAddress(u); got != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
}

// TestWriteMail writes a signed report and its public key for a foreign
// verifier (contrib/milter-qual).
func TestWriteMail(t *testing.T) {
	dir := os.Getenv("SWITCHPOST_DKIM_OUT")
	if dir == "" {
		t.Skip("SWITCHPOST_DKIM_OUT is not set")
	}

	s, key := reportKey(t)

	msg, err := reportMail{
		From: "reports@sender.example.org", To: "r@example.net", Domain: "example.net", Submitter: "sender.example.org",
		ReportID: "20261218.example.net.example@sender.example.org", FileName: "sender.example.org!example.net!1!2.json.gz", Report: bytes.Repeat([]byte("report"), 100), Date: time.Now(),
	}.message(s)
	if err != nil {
		t.Fatal(err)
	}

	for name, data := range map[string][]byte{"good.eml": msg, "bad.eml": bytes.Replace(msg, []byte("TLS-Report-Domain: example.net"), []byte("TLS-Report-Domain: example.com"), 1), "keys": []byte(key)} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
