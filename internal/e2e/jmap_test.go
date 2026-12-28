//go:build e2e && unix

package e2e

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/failpoint"
	"github.com/croessner/switchpost/internal/relay/submissionv1"
	"github.com/croessner/switchpost/internal/testpki"
)

const jmapMessage = "From: sender@example.test\r\nTo: anna@example.net\r\nBcc: ben@example.org\r\nSubject: jmap\r\n\r\nsynthetic body\r\n"

// jmapEnv is an authenticated system with the native submission service, and a
// JMAP service's connection to it.
type jmapEnv struct {
	*authEnv
	submissionv1.SubmissionServiceClient
}

func startJMAP(t *testing.T, interval string) *jmapEnv {
	t.Helper()

	ca := testpki.NewCA(t, "jmap CA")
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	a := startAuthenticated(t, interval, func(cfg, dir string) string { return withJMAPSubmit(t, cfg, dir, ca, addr) })

	conn, err := grpc.NewClient(strings.Replace(addr, "127.0.0.1", "localhost", 1), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs: ca.Pool(), MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ca.Client(t, "shardpost.example.test").Cert},
	})))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })
	a.waitSocket("cleanup.sock")

	return &jmapEnv{a, submissionv1.NewSubmissionServiceClient(conn)}
}

// withJMAPSubmit adds the native submission service on addr with a certificate
// of ca, which also signs its clients.
func withJMAPSubmit(t *testing.T, cfg, dir string, ca *testpki.CA, addr string) string {
	t.Helper()

	chain, key := ca.Server(t, "localhost").Write(t, t.TempDir())
	caPath := filepath.Join(dir, "jmap-ca.pem")

	if err := os.WriteFile(caPath, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg = mustReplace(cfg, "tls.profiles:\n", fmt.Sprintf("tls.profiles:\n  jmap:\n    tls.client_auth: verify_if_given\n    tls.client_ca_file: %q\n    tls.certificates:\n      - tls.chain: \"${file:%s}\"\n        tls.private_key: \"${file:%s}\"\n", caPath, chain, key))
	cfg = mustReplace(cfg, "smtpd.ingress_in: [submission]", "smtpd.ingress_in: [submission, jmap]")
	cfg = mustReplace(cfg, "smtpd.listener_in_ref: [submission, submission-587]", "smtpd.listener_in_ref: [submission, submission-587, jmap]")

	return mustReplace(cfg, "    smtpd.limits:\n", fmt.Sprintf(`    jmap.submit:
      jmap.enabled: true
      jmap.listen: %q
      jmap.tls_profile_ref: jmap
      jmap.service_id: shardpost
      jmap.authorized_san: shardpost.example.test
      jmap.account_domains: [example.test]
    smtpd.limits:
`, addr))
}

func jmapJob(id string) *submissionv1.Begin {
	sum := sha256.Sum256([]byte(jmapMessage))

	return &submissionv1.Begin{
		Job: &submissionv1.Job{Instance: "mx1", Account: senderLogin, Id: id}, FirstDispatchMs: time.Now().UnixMilli(), ReversePath: senderLogin,
		Recipients: []*submissionv1.Recipient{{Address: "anna@example.net"}, {Address: "ben@example.org"}}, Length: uint64(len(jmapMessage)), Sha256: sum[:],
	}
}

func (e *jmapEnv) submit(b *submissionv1.Begin) (*submissionv1.SubmitResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	st, err := e.Submit(ctx, grpc.WaitForReady(true))
	if err != nil {
		return nil, err
	}

	err = st.Send(&submissionv1.SubmitRequest{Part: &submissionv1.SubmitRequest_Begin{Begin: b}})
	if err == nil {
		err = st.Send(&submissionv1.SubmitRequest{Part: &submissionv1.SubmitRequest_Chunk{Chunk: []byte(jmapMessage)}})
	}

	// An early answer ends the stream.
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}

	return st.CloseAndRecv()
}

// accepted submits b and expects its queue ID, by a repetition if replayed.
func (e *jmapEnv) accepted(b *submissionv1.Begin, replayed bool) string {
	e.t.Helper()

	r, err := e.submit(b)
	if err != nil || r.GetOutcome() != submissionv1.Outcome_OUTCOME_ACCEPTED || r.GetReplayed() != replayed {
		e.t.Fatalf("submission: %v %v, want accepted, replayed %v", r, err, replayed)
	}

	return r.GetQueueId()
}

// state is the last outcome of the submitted recipient of a job.
func (e *jmapEnv) state(id string, rcpt uint32) (submissionv1.State, int64) {
	e.t.Helper()

	r, err := e.Status(context.Background(), &submissionv1.StatusRequest{Job: jmapJob(id).GetJob()}, grpc.WaitForReady(true))
	if err != nil {
		e.t.Fatalf("status: %v", err)
	}

	for _, s := range r.GetStatuses() {
		if len(s.GetRecipients()) == 1 && s.GetRecipients()[0] == rcpt {
			return s.GetState(), s.GetSeq()
		}
	}

	return submissionv1.State_STATE_UNSPECIFIED, 0
}

// TestJMAPSubmission (M17.1): a native submission runs through all four roles.
// Its job keeps the user's account, its message carries no Bcc field, its
// outcomes arrive under growing numbers, and after a restart of every role a
// repetition still names the first job and sends nothing.
func TestJMAPSubmission(t *testing.T) {
	e := startJMAP(t, "3s")

	var refusals atomic.Int32

	e.relay.mu.Lock()
	e.relay.rcpt = func(string) string {
		if refusals.Add(1) == 1 {
			return "451 4.7.1 try again later"
		}

		return "250 2.1.5 ok"
	}
	e.relay.mu.Unlock()

	b := jmapJob("job-1")
	qid := e.accepted(b, false)

	anna := e.mx.wait(t, 1)[0]
	if strings.Contains(anna.data, "ben@example.org") || strings.Contains(anna.data, "Bcc") || !strings.HasPrefix(anna.data, "Received: from localhost\r\n") {
		t.Errorf("message: %q", anna.data)
	}

	var deferred int64

	eventually(t, "ben is deferred and anna relayed", func() bool {
		st, seq := e.state("job-1", 1)
		first, _ := e.state("job-1", 0)
		deferred = seq

		return st == submissionv1.State_STATE_DEFERRED && first == submissionv1.State_STATE_RELAYED
	})

	e.stopAll()

	if got := e.store.account(t, e.dir, qid); got != senderAccount {
		t.Errorf("job account %q", got)
	}

	for _, r := range roles {
		e.restart(r)
	}

	if again := e.accepted(b, true); again != qid {
		t.Errorf("repetition names %s, the job is %s", again, qid)
	}

	e.relay.wait(t, 1)
	eventually(t, "ben is relayed", func() bool {
		st, seq := e.state("job-1", 1)

		return st == submissionv1.State_STATE_RELAYED && seq > deferred
	})

	if a, b := e.mx.count(), e.relay.count(); a != 1 || b != 1 {
		t.Errorf("%d and %d deliveries", a, b)
	}
}

// TestJMAPSubmissionLostReply (M17.1): the outcome of a submission whose reply
// is lost after its publication is open, and its repetition finds the job; one
// that finds no queue is open as well and is taken once the queue is back. Each
// is delivered once.
func TestJMAPSubmissionLostReply(t *testing.T) {
	e := startJMAP(t, "1m")
	b := jmapJob("lost")

	e.arm("cleanup", failpoint.CleanupAfterRelease)
	e.waitSocket("cleanup.sock")

	if r, err := e.submit(b); status.Code(err) != codes.Unavailable {
		t.Fatalf("lost reply: %v %v", r, err)
	}

	e.exited("cleanup")
	e.restart("cleanup")
	e.waitSocket("cleanup.sock")
	e.accepted(b, true)

	_, _ = e.stop("queue")

	other := jmapJob("outage")
	if r, err := e.submit(other); status.Code(err) != codes.Unavailable {
		t.Fatalf("without a queue: %v %v", r, err)
	}

	e.restart("queue")
	eventually(t, "the submission is taken", func() bool {
		r, err := e.submit(other)

		return err == nil && r.GetOutcome() == submissionv1.Outcome_OUTCOME_ACCEPTED
	})

	e.mx.wait(t, 2)
	time.Sleep(time.Second)

	if n := e.mx.count(); n != 2 {
		t.Errorf("%d deliveries, want 2", n)
	}
}
