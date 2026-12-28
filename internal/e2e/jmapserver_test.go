//go:build e2e && unix

package e2e

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/failpoint"
	"github.com/croessner/switchpost/internal/nauthilus/nauthilustest"
	"github.com/croessner/switchpost/internal/testpki"
)

// jmapStore is a synthetic JMAP mail store with one draft.
type jmapStore struct {
	mu   sync.Mutex
	sets int
}

func (s *jmapStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, password, _ := r.BasicAuth()
	body, _ := io.ReadAll(r.Body)

	switch {
	case name != senderLogin || password != senderPassword:
		w.WriteHeader(http.StatusUnauthorized)
	case r.URL.Path == "/.well-known/jmap":
		_, _ = io.WriteString(w, `{"primaryAccounts":{"urn:ietf:params:jmap:mail":"u1"},"apiUrl":"/api","downloadUrl":"/dl/{accountId}/{blobId}/{name}?accept={type}"}`)
	case r.URL.Path == "/dl/u1/B1/message.eml":
		_, _ = io.WriteString(w, jmapMessage)
	case strings.Contains(string(body), "Email/set"):
		s.mu.Lock()
		s.sets++
		s.mu.Unlock()

		_, _ = io.WriteString(w, `{"methodResponses":[["Email/set",{"accountId":"u1"},"0"]]}`)
	default:
		_, _ = fmt.Fprintf(w, `{"methodResponses":[["Email/get",{"list":[{"id":"M1","blobId":"B1","threadId":"T1","size":%d}]},"0"]]}`, len(jmapMessage))
	}
}

type jmapServerEnv struct {
	*authEnv

	client *http.Client
	url    string
}

// call sends one method call, with $I for the identity of the sender, and
// returns the status and the body.
func (e *jmapServerEnv) call(password, method, args string) (int, string) {
	e.t.Helper()

	ctx, cancel := context.WithTimeout(e.t.Context(), 30*time.Second)
	defer cancel()

	body := `{"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:submission"],"methodCalls":[["` + method + `",{"accountId":"u1"` + args + `},"c"]]}`

	r, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url+"/jmap/api/", strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}

	r.SetBasicAuth(senderLogin, password)
	r.Header.Set("Content-Type", "application/json")

	resp, err := e.client.Do(r)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()

	out, _ := io.ReadAll(resp.Body)

	return resp.StatusCode, string(out)
}

func (e *jmapServerEnv) ready(n int) {
	e.t.Helper()

	eventually(e.t, "the JMAP submission server is ready", func() bool { return len(e.logLines("jmap", "jmap submission server ready")) == n })
}

// due lets a waiting step or a lost claim end now.
func (e *jmapServerEnv) due() {
	e.t.Helper()

	c := e.store.conn(e.t, e.t.Context())
	defer func() { _ = c.Close(context.Background()) }()

	if _, err := c.Exec(e.t.Context(), "UPDATE sp_jmap_submission SET next_at = now() WHERE phase <> 'done'"); err != nil {
		e.t.Fatal(err)
	}
}

// TestJMAPServer (M20): a mail client sends over JMAP through switchpost-jmap,
// the native submission service and the four roles. A crash after the handoff
// and an instance that is down for a while change neither that a message is sent
// nor that it is sent once.
func TestJMAPServer(t *testing.T) { //nolint:gocyclo // one system through its outages in order
	if os.Getenv("SWITCHPOST_E2E_STORE") != "postgresql" {
		t.Skip("needs PostgreSQL: run contrib/pgtest/run.sh")
	}

	ca := testpki.NewCA(t, "jmap CA")
	submit, port := fmt.Sprintf("127.0.0.1:%d", freePort(t)), freePort(t)

	store := &jmapStore{}
	web := httptest.NewUnstartedServer(store)
	web.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{ca.Server(t, "127.0.0.1").Cert}}
	web.StartTLS()
	t.Cleanup(web.Close)

	srv := nauthilustest.Start(t, serviceUser, servicePassword, map[string]nauthilustest.Identity{
		senderLogin: {Password: senderPassword, Account: senderLogin, Attributes: map[string][]string{"mail": {senderLogin}}},
	})
	a := startAuthTarget(t, "3s", authTarget{
		endpoint: srv.Addr, caPEM: string(srv.CA.PEM), serviceUser: serviceUser, servicePass: servicePassword, login: senderLogin, password: senderPassword, account: senderLogin,
	}, func(cfg, dir string) string {
		cfg = withJMAPSubmit(t, cfg, dir, ca, submit)
		chain, key := ca.Server(t, "localhost").Write(t, t.TempDir())
		cchain, ckey := ca.Client(t, "shardpost.example.test").Write(t, t.TempDir())
		caPath := filepath.Join(dir, "jmap-ca.pem")

		cfg = mustReplace(cfg, "tls.profiles:\n", fmt.Sprintf(`tls.profiles:
  jmap-server:
    tls.certificates:
      - tls.chain: "${file:%s}"
        tls.private_key: "${file:%s}"
  jmap-client:
    tls.ca_file: %q
    tls.certificates:
      - tls.chain: "${file:%s}"
        tls.private_key: "${file:%s}"
  jmap-store:
    tls.ca_file: %q
`, chain, key, caPath, cchain, ckey, caPath))

		return cfg + fmt.Sprintf(`
jmap.service:
  jmap.listen: "127.0.0.1:%d"
  jmap.tls_profile_ref: jmap-server
  jmap.public_url: "https://localhost:%d"
  jmap.authentication:
    jmap.nauthilus_profile_ref: e2e
  jmap.storage_profile_ref: test
  jmap.mail_store:
    jmap.session_url: "%s/.well-known/jmap"
    jmap.tls_profile_ref: jmap-store
  jmap.handoff:
    jmap.endpoint: %q
    jmap.instance: mx1
    jmap.tls_profile_ref: jmap-client
    jmap.timeout: 10s
`, port, port, web.URL, strings.Replace(submit, "127.0.0.1", "localhost", 1))
	})

	e := &jmapServerEnv{authEnv: a, url: fmt.Sprintf("https://localhost:%d", port), client: &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}, DisableKeepAlives: true,
	}}}
	e.waitSocket("cleanup.sock")
	e.run(build(t), "jmap")
	e.ready(1)

	if status, body := e.call("wrong", "Identity/get", ""); status != http.StatusUnauthorized {
		t.Fatalf("a wrong password: %d %s", status, body)
	}

	_, ids := e.call(senderPassword, "Identity/get", `,"properties":["email"]`)
	_, id, _ := strings.Cut(ids, `"id":"`)
	id, _, _ = strings.Cut(id, `"`)

	create := func(more string) string {
		return `,"create":{"n":{"identityId":"` + id + `","emailId":"M1"` + more + `}},"onSuccessUpdateEmail":{"#n":{"keywords/$draft":null}}`
	}
	send := func(what, more string) {
		t.Helper()

		if status, body := e.call(senderPassword, "EmailSubmission/set", create(more)); status != http.StatusOK || !strings.Contains(body, `"sendAt"`) || !strings.Contains(body, `"Email/set"`) {
			t.Fatalf("%s: %d %s", what, status, body)
		}
	}
	arrived := func(what string, n int) {
		t.Helper()
		eventually(t, what, func() bool { return e.mx.count() == n && e.relay.count() == n })
	}

	send("immediate", "")
	arrived("the first message", 1)

	if m := e.mx.wait(t, 1)[0]; strings.Contains(m.data, "Bcc") || !strings.HasSuffix(m.data, "synthetic body\r\n") {
		t.Errorf("message: %q", m.data)
	}

	e.due()
	eventually(t, "the outcome of a relayed message", func() bool {
		_, body := e.call(senderPassword, "EmailSubmission/get", "")

		return strings.Count(body, `"delivered":"unknown"`) == 2
	})

	// The instance took the message; the server dies before it knows.
	e.arm("jmap", failpoint.JMAPAfterHandoff)
	e.ready(2)

	if status, _ := e.call(senderPassword, "EmailSubmission/set", create("")); status != 0 {
		t.Fatalf("the server answered %d after its crash", status)
	}

	e.exited("jmap")
	delete(e.fail, "jmap")
	e.restart("jmap")
	e.ready(3)
	e.due()
	eventually(t, "the submission is accepted by a repetition", func() bool {
		_, body := e.call(senderPassword, "EmailSubmission/query", `,"calculateTotal":true`)

		return strings.Contains(body, `"total":2`)
	})
	arrived("the second message", 2)

	// Both calls for the job have one message in the queue.
	jobs := map[string][]string{}
	for _, r := range e.logLines("receive", "submission finished") {
		jobs[fmt.Sprint(r["job"])] = append(jobs[fmt.Sprint(r["job"])], fmt.Sprint(r["result"], " ", r["queue_id"]))
	}

	again := 0

	for job, results := range jobs {
		if len(results) == 1 {
			continue
		}

		again++

		if len(results) != 2 || !strings.HasPrefix(results[0], "accepted ") || results[1] != strings.Replace(results[0], "accepted", "replayed", 1) {
			t.Errorf("job %s: %v", job, results)
		}
	}

	if len(jobs) != 2 || again != 1 {
		t.Errorf("jobs: %v", jobs)
	}

	// Nobody takes the message for a while.
	if _, err := e.stop("receive"); err != nil {
		t.Fatal(err)
	}

	send("without the instance", "")
	e.restart("receive")
	e.waitSocket("cleanup.sock")
	e.due()
	eventually(t, "a repetition", func() bool {
		e.due()

		return e.mx.count() == 3
	})

	t0 := time.Now()

	send("delayed", `,"envelope":{"mailFrom":{"email":"`+senderLogin+`","parameters":{"HOLDFOR":"2"}},"rcptTo":[{"email":"anna@example.net"},{"email":"ben@example.org"}]}`)
	arrived("the delayed message", 4)

	if d := time.Since(t0); d < 2*time.Second {
		t.Errorf("a message held for two seconds arrived after %s", d)
	}

	store.mu.Lock()
	defer store.mu.Unlock()

	if store.sets != 3 {
		t.Errorf("%d changes of drafts, want one for each answered creation", store.sets)
	}

	for _, r := range e.logLines("jmap", "submission handed over") {
		if s := fmt.Sprint(r); strings.Contains(s, "example.net") || strings.Contains(s, "synthetic") {
			t.Errorf("a log line names a recipient or content: %s", s)
		}
	}
}
