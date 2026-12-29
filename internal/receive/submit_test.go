package receive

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
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
	"github.com/croessner/switchpost/internal/receive/milter/miltertest"
	"github.com/croessner/switchpost/internal/relay"
	"github.com/croessner/switchpost/internal/relay/relayv1"
	"github.com/croessner/switchpost/internal/relay/submissionv1"
	"github.com/croessner/switchpost/internal/testpki"
)

const jmapBody = "From: anna@example.test\r\nTo: rcpt@example.test\r\nBcc: hidden@example.test,\r\n other@example.test\r\nSubject: jmap\r\n\r\nsynthetic body\r\n"

// jmapPipeline runs the pipeline with the native submission service.
func jmapPipeline(t *testing.T, mutate func(*config.Instance)) (*jmapClient, *fakePaths, *filestore.Store) {
	t.Helper()

	window := submitSettle
	submitSettle = 0

	t.Cleanup(func() { submitSettle = window })

	addrs, ca, f, _, st := authPipelineStore(t, "request", func(ic *config.Instance) {
		ic.HandoffTimeout = config.Duration(time.Second)
		ic.JMAPSubmit = config.JMAPSubmit{
			Enabled: true, Listen: "127.0.0.1:0", TLSProfile: "mail", ServiceID: "shardpost", AuthorizedSAN: "shardpost.example.test", AccountDomains: []string{"example.test"},
			ReplayWindow: config.Duration(queue.SubmissionClaim), Timeout: config.Duration(5 * time.Second), MaxActive: 4,
		}
		ic.Maps = map[string]config.LookupMap{"logins": {Type: "static", Entries: map[string][]string{"anna@example.test": {"u-anna"}}}}
		ic.MailFromRules = []config.MailFromRule{{ID: "own", Mode: "enforce", Use: "sender_login", MapRef: "logins", When: config.MailCondition{Listeners: []string{config.JMAPListener}}}}

		if mutate != nil {
			mutate(ic)
		}
	})

	return &jmapClient{t: t, addr: addrs[config.JMAPListener], relay: addrs[config.GRPCListener], ca: ca, name: "shardpost.example.test", open: map[string]submissionv1.SubmissionServiceClient{}}, f, st
}

// settle waits until a refusal can be final: no publication of a process before
// this one can still succeed.
func settle() { time.Sleep(1100 * time.Millisecond) }

type jmapClient struct {
	t    *testing.T
	addr string
	// relay is the handoff listener's address, empty without one.
	relay string
	ca    *testpki.CA
	name  string // of the client certificate
	open  map[string]submissionv1.SubmissionServiceClient
}

func (c *jmapClient) dial() submissionv1.SubmissionServiceClient {
	c.t.Helper()

	if cl := c.open[c.name]; cl != nil {
		return cl
	}

	cfg := &tls.Config{RootCAs: c.ca.Pool(), ServerName: "mx.example.test", MinVersion: tls.VersionTLS13}
	if c.name != "" {
		cfg.Certificates = []tls.Certificate{c.ca.Client(c.t, c.name).Cert}
	}

	conn, err := grpc.NewClient(c.addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		c.t.Fatal(err)
	}

	c.t.Cleanup(func() { _ = conn.Close() })

	c.open[c.name] = submissionv1.NewSubmissionServiceClient(conn)

	return c.open[c.name]
}

func jmapBegin(job, body string, rcpts ...string) *submissionv1.Begin {
	sum := sha256.Sum256([]byte(body))
	b := &submissionv1.Begin{
		Job: &submissionv1.Job{Instance: "mx1", Account: "anna@example.test", Id: job}, FirstDispatchMs: time.Now().Add(time.Second).UnixMilli(),
		ReversePath: "anna@example.test", Length: uint64(len(body)), Sha256: sum[:],
	}

	for _, r := range rcpts {
		b.Recipients = append(b.Recipients, &submissionv1.Recipient{Address: r})
	}

	return b
}

// submit sends b with body and returns the answer.
func (c *jmapClient) submit(b *submissionv1.Begin, body string) (*submissionv1.SubmitResponse, error) {
	c.t.Helper()

	ctx, cancel := context.WithTimeout(c.t.Context(), 20*time.Second)
	defer cancel()

	st, err := c.dial().Submit(ctx)
	if err != nil {
		return nil, err
	}

	// An early answer ends the stream: sending then fails with EOF.
	err = st.Send(&submissionv1.SubmitRequest{Part: &submissionv1.SubmitRequest_Begin{Begin: b}})
	for p := []byte(body); err == nil && len(p) > 0; {
		n := min(len(p), 7)
		err = st.Send(&submissionv1.SubmitRequest{Part: &submissionv1.SubmitRequest_Chunk{Chunk: p[:n]}})
		p = p[n:]
	}

	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}

	return st.CloseAndRecv()
}

func (c *jmapClient) want(b *submissionv1.Begin, body string, o submissionv1.Outcome) *submissionv1.SubmitResponse {
	c.t.Helper()

	r, err := c.submit(b, body)
	if err != nil || r.GetOutcome() != o {
		c.t.Fatalf("submission: %v %v, want %v", r, err, o)
	}

	return r
}

func jobs(t *testing.T, st *filestore.Store) int {
	t.Helper()

	return len(st.Jobs("", 100))
}

// TestJMAPSubmit (M17.1): a submission is queued once under the user's account
// without Bcc fields; its repetition gets the first queue ID even when the user
// no longer exists, and other data under the job's ID is a conflict.
func TestJMAPSubmit(t *testing.T) {
	c, f, st := jmapPipeline(t, nil)
	b := jmapBegin("job-1", jmapBody, "rcpt@example.test", "hidden@example.test")

	first := c.want(b, jmapBody, submissionv1.Outcome_OUTCOME_ACCEPTED)
	if first.GetReplayed() || first.GetQueueId() == "" {
		t.Fatalf("first answer: %v", first)
	}

	checkJMAPJob(t, st, first.GetQueueId())

	f.mu.Lock()
	delete(f.users, "lookup:anna@example.test")
	f.mu.Unlock()

	if again := c.want(b, jmapBody, submissionv1.Outcome_OUTCOME_ACCEPTED); !again.GetReplayed() || again.GetQueueId() != first.GetQueueId() {
		t.Errorf("repetition: %v", again)
	}

	for name, change := range map[string]func(*submissionv1.Begin){
		"recipients":     func(b *submissionv1.Begin) { b.Recipients = b.GetRecipients()[:1] },
		"sender":         func(b *submissionv1.Begin) { b.ReversePath = "ben@example.test" },
		"first dispatch": func(b *submissionv1.Begin) { b.FirstDispatchMs++ },
		"parameter":      func(b *submissionv1.Begin) { b.RequireTls = true },
		"content":        func(b *submissionv1.Begin) { s := sha256.Sum256([]byte("x")); b.Sha256 = s[:] },
	} {
		o := jmapBegin("job-1", jmapBody, "rcpt@example.test", "hidden@example.test")
		o.FirstDispatchMs = b.GetFirstDispatchMs()
		change(o)

		if r, err := c.submit(o, jmapBody); err != nil || r.GetOutcome() != submissionv1.Outcome_OUTCOME_CONFLICT {
			t.Errorf("other %s: %v %v", name, r, err)
		}
	}

	if n := jobs(t, st); n != 1 {
		t.Errorf("%d jobs", n)
	}
}

// TestJMAPSubmitFurther: another service submits beside the first one for users
// of its own domains, under job IDs of its own.
func TestJMAPSubmitFurther(t *testing.T) {
	further := func(domain string) func(*config.Instance) {
		return func(ic *config.Instance) {
			ic.JMAPSubmit.Further = map[string]config.JMAPProducer{"calendar": {AuthorizedSAN: "calendar.example.test", AccountDomains: []string{domain}}}
		}
	}

	c, _, st := jmapPipeline(t, further("example.test"))
	first := c.want(jmapBegin("job-1", jmapBody, "rcpt@example.test"), jmapBody, submissionv1.Outcome_OUTCOME_ACCEPTED)

	c.name = "calendar.example.test"

	// The same ID names another job here.
	if r := c.want(jmapBegin("job-1", jmapBody, "rcpt@example.test"), jmapBody, submissionv1.Outcome_OUTCOME_ACCEPTED); r.GetReplayed() || r.GetQueueId() == first.GetQueueId() {
		t.Errorf("job of another service: %v", r)
	}

	if n := jobs(t, st); n != 2 {
		t.Errorf("%d jobs", n)
	}

	// Nobody reads the outcomes of another service.
	mine := jmapBegin("job-3", jmapBody, "rcpt@example.test")
	c.want(mine, jmapBody, submissionv1.Outcome_OUTCOME_ACCEPTED)

	if _, err := c.dial().Status(t.Context(), &submissionv1.StatusRequest{Job: mine.GetJob()}); err != nil {
		t.Error(err)
	}

	c.name = "shardpost.example.test"
	if r, err := c.dial().Status(t.Context(), &submissionv1.StatusRequest{Job: mine.GetJob()}); status.Code(err) != codes.NotFound {
		t.Errorf("status of another service: %v %v", r, err)
	}

	c.name = "stranger.example.test"
	if r, err := c.submit(jmapBegin("job-2", jmapBody, "rcpt@example.test"), jmapBody); err == nil {
		t.Errorf("a stranger submits: %v", r)
	}

	c, _, st = jmapPipeline(t, further("other.test"))
	c.name = "calendar.example.test"

	if r, err := c.submit(jmapBegin("job-1", jmapBody, "rcpt@example.test"), jmapBody); err == nil && r.GetOutcome() == submissionv1.Outcome_OUTCOME_ACCEPTED {
		t.Errorf("a user of a foreign domain: %v", r)
	}

	if n := jobs(t, st); n != 0 {
		t.Errorf("%d jobs", n)
	}
}

// checkJMAPJob: the job is the user's, and its message shows neither the blind
// recipient nor the service.
func checkJMAPJob(t *testing.T, st *filestore.Store, qid string) {
	t.Helper()

	j, ok := st.Job(queue.QueueID(qid))
	if !ok || j.Env.Account != "u-anna" || j.Env.From != "anna@example.test" || len(j.Env.Recipients) != 2 {
		t.Fatalf("job: %+v", j.Env)
	}

	content := readStored(t, st, qid)
	if !strings.HasPrefix(content, "Received: from localhost\r\n\tby mx.example.test ") || !strings.HasSuffix(content, "\r\n\r\nsynthetic body\r\n") {
		t.Errorf("content:\n%s", content)
	}

	for _, s := range []string{"hidden@", "Bcc", "127.0.0.1", " with "} {
		if strings.Contains(content, s) {
			t.Errorf("the content shows %q:\n%s", s, content)
		}
	}
}

// TestJMAPSubmitRefused: what is refused leaves no job and no record, so that a
// later repetition may succeed.
func TestJMAPSubmitRefused(t *testing.T) {
	c, _, st := jmapPipeline(t, nil)

	settle()

	refused := func(name string, b *submissionv1.Begin, body string, code uint32, rcpts ...uint32) {
		t.Helper()

		r, err := c.submit(b, body)
		if err != nil || r.GetOutcome() != submissionv1.Outcome_OUTCOME_REFUSED || r.GetReply().GetCode() != code || len(r.GetRefused()) != len(rcpts) {
			t.Errorf("%s: %v %v, want %d", name, r, err, code)

			return
		}

		for i, p := range rcpts {
			if r.GetRefused()[i].GetRecipient() != p {
				t.Errorf("%s: refused %v, want %v", name, r.GetRefused(), rcpts)
			}
		}
	}

	refused("one unknown recipient", jmapBegin("a", jmapBody, "rcpt@example.test", "nobody@elsewhere.test"), jmapBody, 550, 1)

	other := jmapBegin("b", jmapBody, "rcpt@example.test")
	other.ReversePath = "boss@example.test"
	refused("another's sender address", other, jmapBody, 553, 0)

	for account, code := range map[string]uint32{"nobody@example.test": 535, "anna@example.org": 535, "ben@example.test": 454} {
		b := jmapBegin("c", jmapBody, "rcpt@example.test")
		b.Job.Account = account
		refused("account "+account, b, jmapBody, code)
	}

	refused("other content", jmapBegin("d", jmapBody, "rcpt@example.test"), strings.Replace(jmapBody, "synthetic", "different", 1), 554)
	refused("bare line feed", jmapBegin("e", "Subject: x\n\r\n\r\n", "rcpt@example.test"), "Subject: x\n\r\n\r\n", 554)

	if n := jobs(t, st); n != 0 {
		t.Fatalf("%d jobs", n)
	}

	for _, id := range []string{"a", "d"} {
		c.want(jmapBegin(id, jmapBody, "rcpt@example.test"), jmapBody, submissionv1.Outcome_OUTCOME_ACCEPTED)
	}
}

// TestJMAPSubmitDiscarded: a message a filter discards is refused, since no
// outcome would ever follow.
func TestJMAPSubmitDiscarded(t *testing.T) {
	f := miltertest.Start(t, miltertest.Options{Answer: func(e miltertest.Event) []miltertest.Packet {
		if e.Cmd == 'E' {
			return []miltertest.Packet{miltertest.Discard}
		}

		return []miltertest.Packet{miltertest.Continue}
	}})

	c, _, st := jmapPipeline(t, func(ic *config.Instance) {
		ic.MilterFilters = map[string]config.MilterFilter{"m": milterConfig(f)}
		ic.EndOfMessageRules = []config.StageRule{{ID: "scan", Mode: "enforce", When: config.StageCondition{AcceptedRcptGT: -1}, MilterRef: "m"}}
		ic.DiscardSources = []config.FilterSource{{MilterRef: "m"}}
	})

	settle()

	if r := c.want(jmapBegin("d", jmapBody, "rcpt@example.test"), jmapBody, submissionv1.Outcome_OUTCOME_REFUSED); r.GetReply().GetCode() != 550 || jobs(t, st) != 0 {
		t.Errorf("discarded: %v", r)
	}
}

// TestJMAPSubmitInvalid: a call nobody may make or that says nothing usable ends
// with a status.
func TestJMAPSubmitInvalid(t *testing.T) {
	c, _, st := jmapPipeline(t, nil)

	wrong := func(name string, change func(*submissionv1.Begin), code codes.Code) {
		t.Helper()

		b := jmapBegin("a", jmapBody, "rcpt@example.test")
		change(b)

		if r, err := c.submit(b, jmapBody); status.Code(err) != code {
			t.Errorf("%s: %v %v, want %v", name, r, err, code)
		}
	}

	wrong("feature", func(b *submissionv1.Begin) { b.Required = []string{"future"} }, codes.FailedPrecondition)
	wrong("instance", func(b *submissionv1.Begin) { b.Job.Instance = "mx2" }, codes.FailedPrecondition)
	wrong("job ID", func(b *submissionv1.Begin) { b.Job.Id = "a b" }, codes.InvalidArgument)
	wrong("no dispatch time", func(b *submissionv1.Begin) { b.FirstDispatchMs = 0 }, codes.InvalidArgument)
	wrong("future dispatch", func(b *submissionv1.Begin) { b.FirstDispatchMs = time.Now().Add(time.Hour).UnixMilli() }, codes.InvalidArgument)
	wrong("no recipients", func(b *submissionv1.Begin) { b.Recipients = nil }, codes.InvalidArgument)
	wrong("parameter in an address", func(b *submissionv1.Begin) { b.Recipients[0].Address = "a@example.test> NOTIFY=NEVER" }, codes.InvalidArgument)
	wrong("no checksum", func(b *submissionv1.Begin) { b.Sha256 = nil }, codes.InvalidArgument)

	// A stream that ends early publishes nothing.
	if r, err := c.submit(jmapBegin("a", jmapBody, "rcpt@example.test"), jmapBody[:40]); status.Code(err) != codes.Aborted {
		t.Errorf("cut: %v %v", r, err)
	}

	for _, name := range []string{"", "other.example.test"} {
		c.name = name
		wrong("certificate "+name, func(*submissionv1.Begin) {}, codes.Unauthenticated)
	}

	if n := jobs(t, st); n != 0 {
		t.Errorf("%d jobs", n)
	}
}

// deliverMixed ends a job of two recipients: the second is delivered first, the
// first one fails.
func deliverMixed(t *testing.T, st *filestore.Store, qid string) {
	t.Helper()

	l, err := st.Lease(queue.Candidate{QID: queue.QueueID(qid), Route: "mailbox", Rcpts: []int{0, 1}})
	if err != nil {
		t.Fatal(err)
	}

	if err := st.Report(queue.Token(l.Token), []queue.Result{
		{Recipient: 1, Outcome: queue.OutcomeDelivered, Code: 250, Enhanced: "2.0.0"}, {Recipient: 0, Outcome: queue.OutcomeFailed, Code: 550, Enhanced: "5.1.1"},
	}); err != nil {
		t.Fatal(err)
	}
}

func jmapStatus(s *submissionv1.Status) string {
	return fmt.Sprint(strings.ToLower(strings.TrimPrefix(s.GetState().String(), "STATE_")), " ", s.GetRecipients(), " ", s.GetCode(), " ", s.GetEnhanced())
}

// TestJMAPStatus: the outcomes of a job's deliveries by the submitted
// recipients, from a number on; another service's or an unknown job has none.
func TestJMAPStatus(t *testing.T) {
	c, _, st := jmapPipeline(t, nil)
	cl := c.dial()
	qid := c.want(jmapBegin("s", jmapBody, "rcpt@example.test", "hidden@example.test"), jmapBody, submissionv1.Outcome_OUTCOME_ACCEPTED).GetQueueId()

	ask := func(job string, after int64) (*submissionv1.StatusResponse, error) {
		return cl.Status(t.Context(), &submissionv1.StatusRequest{Job: &submissionv1.Job{Instance: "mx1", Account: "anna@example.test", Id: job}, After: after})
	}

	if r, err := ask("s", 0); err != nil || r.GetQueueId() != qid || r.GetDeliveries() != 2 || len(r.GetStatuses()) != 0 {
		t.Fatalf("before the delivery: %v %v", r, err)
	}

	deliverMixed(t, st, qid)

	r, err := ask("s", 0)
	if err != nil || len(r.GetStatuses()) != 2 {
		t.Fatalf("after the delivery: %v %v", r, err)
	}

	one, two := r.GetStatuses()[0], r.GetStatuses()[1]
	if s := jmapStatus(one); s != "delivered [1] 250 2.0.0" {
		t.Errorf("first status %s", s)
	}

	if s := jmapStatus(two); s != "failed [0] 550 5.1.1" {
		t.Errorf("second status %s", s)
	}

	if two.GetSeq() != r.GetLastSeq() || one.GetSeq() >= two.GetSeq() {
		t.Errorf("numbers: %v", r)
	}

	if r, err := ask("s", one.GetSeq()); err != nil || len(r.GetStatuses()) != 1 || r.GetStatuses()[0].GetSeq() != two.GetSeq() {
		t.Errorf("after the first: %v %v", r, err)
	}

	if r, err := ask("t", 0); status.Code(err) != codes.NotFound {
		t.Errorf("unknown job: %v %v", r, err)
	}
}

// TestJMAPSubmitConcurrent: of concurrent calls for one job one queues the
// message, and every one names it.
func TestJMAPSubmitConcurrent(t *testing.T) {
	c, _, st := jmapPipeline(t, nil)
	b := jmapBegin("race", jmapBody, "rcpt@example.test")

	c.dial() // before the calls share the connection

	type answer struct {
		r   *submissionv1.SubmitResponse
		err error
	}

	const n = 4

	got := make(chan answer, n)

	for range n {
		go func() {
			r, err := c.submit(b, jmapBody)
			for status.Code(err) == codes.Unavailable { // another call is under way
				time.Sleep(5 * time.Millisecond)

				r, err = c.submit(b, jmapBody)
			}

			got <- answer{r, err}
		}()
	}

	ids, first := map[string]bool{}, 0

	for range n {
		a := <-got
		if a.err != nil || a.r.GetOutcome() != submissionv1.Outcome_OUTCOME_ACCEPTED {
			t.Fatalf("answer: %v %v", a.r, a.err)
		}

		ids[a.r.GetQueueId()] = true

		if !a.r.GetReplayed() {
			first++
		}
	}

	if len(ids) != 1 || first != 1 || jobs(t, st) != 1 {
		t.Errorf("queue IDs %v, %d first calls, %d jobs", ids, first, jobs(t, st))
	}
}

const luaNativePolicy = `
local p = { submission = {} }

function p.submission.jmap(ctx, params)
  if ctx.ingress ~= "jmap" or ctx.auth.account_id ~= "u-anna" or ctx.sender ~= "anna@example.test" or #ctx.recipients ~= 2 or ctx.message_bytes < 1000 then
    return { action = "defer", reason = "busy" }
  end
  return { action = "permit", reason = "ok" }
end

function p.submission.handoff(ctx, params)
  if ctx.service_id == "source" and ctx.sender == "a@example.org" and ctx.recipients[1].address == "slow@example.test" and ctx.ingress == "relay"
    and ctx.origin == "external" and ctx.message_kind == "dsn" then
    return { action = "defer", reason = "busy" }
  end
  return { action = "continue", reason = "ok" }
end

return p
`

// TestNativeCalls (M17.1): submission.jmap and submission.handoff see the
// envelope of a native submission and of a handoff and can put it off, and only
// that: nothing is queued then.
func TestNativeCalls(t *testing.T) {
	lua := luaInstance(t, luaNativePolicy)

	native := func(stage string, read ...string) config.LuaBinding {
		return config.LuaBinding{
			APIVersion: 1, Language: "lua51", File: "policy.lua", Stage: stage, Mode: "enforce", OnError: "defer",
			Read: read, Actions: []string{"permit", "defer"}, ReasonKeys: []string{"busy", "ok"}, Budget: config.LuaBindingBudget{MaxLookups: -1},
		}
	}

	key := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(key, []byte(strings.Repeat("k", 32)), 0o600); err != nil {
		t.Fatal(err)
	}

	c, _, st := jmapPipeline(t, func(ic *config.Instance) {
		lua(ic)

		ic.RcptRules, ic.EndOfMessageRules = nil, nil
		ic.LuaBindings = map[string]config.LuaBinding{
			"jmap": native("submission.jmap", "ingress", "auth", "sender", "recipients", "message_bytes"),
			"hop":  native("submission.handoff", "service_id", "sender", "recipients", "ingress", "origin", "message_kind"),
		}
		ic.LuaCalls = []config.LuaCall{{Stage: "submission.jmap", BindingRef: "jmap"}, {Stage: "submission.handoff", BindingRef: "hop"}}
		ic.GRPCMaxActive = 4
		ic.GRPCRelay = config.GRPCRelay{Listen: "127.0.0.1:0", TLSProfile: "mail", Methods: []string{"shared_secret"}, Services: map[string]config.GRPCService{
			"source": {Methods: []string{"shared_secret"}, Permissions: []string{"submit"}, Secret: config.SecretFile(key), SourceInstances: []string{"mx0"}},
		}}
	})

	settle()

	small := jmapBegin("small", jmapBody, "rcpt@example.test", "two@example.test")
	if r := c.want(small, jmapBody, submissionv1.Outcome_OUTCOME_REFUSED); r.GetReply().GetCode() != 451 || jobs(t, st) != 0 {
		t.Errorf("small message: %v", r)
	}

	large := jmapBody + strings.Repeat("line\r\n", 200)
	c.want(jmapBegin("large", large, "rcpt@example.test", "two@example.test"), large, submissionv1.Outcome_OUTCOME_ACCEPTED)

	hop, err := relay.NewClient(relay.ClientConfig{
		Endpoint: c.relay, TLS: &tls.Config{RootCAs: c.ca.Pool(), ServerName: "mx.example.test", MinVersion: tls.VersionTLS13},
		Method: relay.MethodSecret, Service: "source", Secret: strings.Repeat("k", 32), Timeout: 10 * time.Second, Idle: time.Minute, Now: time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(hop.Close)

	for rcpt, code := range map[string]int{"slow@example.test": 451, "fast@example.test": 250} {
		res, _ := hop.Handoff(t.Context(), &relayv1.Begin{
			HandoffId: "h", AttemptId: "a", SourceInstance: "mx0", DestinationInstance: "mx1", QueueId: "q", ReversePath: "a@example.org",
			Provenance: &relayv1.Provenance{Origin: "system", MessageKind: "report"}, Recipients: []*relayv1.Recipient{{Id: "1", Address: rcpt}},
		}, strings.NewReader("Subject: x\r\n\r\nbody\r\n"), func([]int) error { return nil })

		if got := res.Recipients[0]; got.Reply.Code != code {
			t.Errorf("%s: %+v, want %d", rcpt, got, code)
		}
	}

	if n := jobs(t, st); n != 2 {
		t.Errorf("%d jobs", n)
	}
}
