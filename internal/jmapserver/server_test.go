//go:build pgtest

package jmapserver

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/metrics"
	"github.com/croessner/switchpost/internal/nauthilus"
	"github.com/croessner/switchpost/internal/pgpool"
	"github.com/croessner/switchpost/internal/relay/submissionv1"
	"github.com/croessner/switchpost/internal/testpki"
)

const (
	testPassword = "synthetic"
	testMessage  = "From: Anna <anna@example.test>\nTo: ben@example.net, Ben <ben@EXAMPLE.net>\nBcc: cleo@example.org\nSubject: x\n\nbody\n"
)

// directory is a synthetic Nauthilus: every user has the same password.
type directory struct {
	mu        sync.Mutex
	addresses map[string][]string
	down      bool
}

func (d *directory) Check(_ context.Context, name, password string, _ nauthilus.Facts) nauthilus.Verdict {
	d.mu.Lock()
	defer d.mu.Unlock()

	switch {
	case d.down:
		return nauthilus.Verdict{Cause: nauthilus.CauseUnavailable}
	case password != testPassword || d.addresses[name] == nil:
		return nauthilus.Verdict{Result: nauthilus.Invalid, Cause: nauthilus.CauseRefused}
	}

	return nauthilus.Verdict{Result: nauthilus.OK, Account: name}
}

func (d *directory) Identity(ctx context.Context, name string, f nauthilus.Facts) (nauthilus.Verdict, map[string][]string) {
	v := d.Check(ctx, name, testPassword, f)

	d.mu.Lock()
	defer d.mu.Unlock()

	return v, map[string][]string{"mail": slices.Clone(d.addresses[name])}
}

func (d *directory) set(name string, addrs ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.addresses[name] = addrs
}

// mailbox server: a synthetic JMAP mail store with one Email per ID.
type fakeStore struct {
	mu       sync.Mutex
	account  func(user string) string
	emails   map[string]string
	sets     []string // the arguments of each Email/set with its createdIds
	down     bool
	breakSet bool
	sessions int
}

func (f *fakeStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	name, password, _ := r.BasicAuth()

	switch {
	case f.down:
		w.WriteHeader(http.StatusBadGateway)
	case password != testPassword:
		w.WriteHeader(http.StatusUnauthorized)
	case r.URL.Path == "/session":
		f.sessions++
		_, _ = fmt.Fprintf(w, `{"primaryAccounts":{%q:%q},"apiUrl":"https://elsewhere.test/api","downloadUrl":"/dl/{accountId}/{blobId}/{name}?accept={type}"}`, capMail, f.account(name))
	case r.URL.Path == "/api":
		f.api(w, r, f.account(name))
	default:
		id, _ := strings.CutPrefix(r.URL.Path, "/dl/"+f.account(name)+"/B")
		if m, ok := f.emails[strings.TrimSuffix(id, "/message.eml")]; ok && r.URL.RawQuery == "accept=message%2Frfc822" {
			_, _ = io.WriteString(w, m)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func (f *fakeStore) api(w http.ResponseWriter, r *http.Request, account string) {
	var req request
	if err := json.UnmarshalRead(r.Body, &req); err != nil || len(req.MethodCalls) != 1 {
		w.WriteHeader(http.StatusBadRequest)

		return
	}

	c := req.MethodCalls[0]

	var args struct {
		Account string   `json:"accountId"`
		IDs     []string `json:"ids"`
	}

	if json.Unmarshal(c.Args, &args) != nil || args.Account != account {
		_, _ = io.WriteString(w, `{"methodResponses":[["error",{"type":"accountNotFound"},"0"]]}`)

		return
	}

	if c.Name == "Email/set" {
		created, _ := json.Marshal(req.CreatedIDs, json.Deterministic(true))
		f.sets = append(f.sets, string(c.Args)+string(created))

		if f.breakSet {
			w.WriteHeader(http.StatusBadGateway)

			return
		}

		_, _ = fmt.Fprintf(w, `{"methodResponses":[["Email/set",{"accountId":%q,"updated":{"M1":null}},"0"]]}`, account)

		return
	}

	list := []string{}

	for _, id := range args.IDs {
		if m, ok := f.emails[id]; ok {
			list = append(list, fmt.Sprintf(`{"id":%q,"blobId":"B%s","threadId":"T%s","size":%d}`, id, id, id, len(m)))
		}
	}

	_, _ = fmt.Fprintf(w, `{"methodResponses":[["Email/get",{"list":[%s]},"0"]]}`, strings.Join(list, ","))
}

// fakeInstance is a synthetic native submission service.
type fakeInstance struct {
	submissionv1.UnimplementedSubmissionServiceServer

	mu     sync.Mutex
	answer func(n int, b *submissionv1.Begin) (*submissionv1.SubmitResponse, error)
	status func(q *submissionv1.StatusRequest) (*submissionv1.StatusResponse, error)
	calls  []*submissionv1.Begin
	bodies []string
}

func (f *fakeInstance) Submit(st grpc.ClientStreamingServer[submissionv1.SubmitRequest, submissionv1.SubmitResponse]) error {
	m, err := st.Recv()
	if err != nil {
		return err
	}

	var body bytes.Buffer

	b := m.GetBegin()
	for uint64(body.Len()) < b.GetLength() {
		if m, err = st.Recv(); err != nil {
			return err
		}

		body.Write(m.GetChunk())
	}

	if sum := sha256.Sum256(body.Bytes()); !bytes.Equal(sum[:], b.GetSha256()) {
		return status.Error(codes.InvalidArgument, "checksum")
	}

	f.mu.Lock()
	f.calls, f.bodies = append(f.calls, b), append(f.bodies, body.String())
	n, answer := len(f.calls), f.answer
	f.mu.Unlock()

	r, err := answer(n, b)
	if err != nil {
		return err
	}

	return st.SendAndClose(r)
}

func (f *fakeInstance) Status(_ context.Context, q *submissionv1.StatusRequest) (*submissionv1.StatusResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.status(q)
}

func (f *fakeInstance) set(answer func(n int, b *submissionv1.Begin) (*submissionv1.SubmitResponse, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.answer = answer
}

func (f *fakeInstance) seen() []*submissionv1.Begin {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.calls)
}

func taken(int, *submissionv1.Begin) (*submissionv1.SubmitResponse, error) {
	return &submissionv1.SubmitResponse{Outcome: submissionv1.Outcome_OUTCOME_ACCEPTED, QueueId: "Q1"}, nil
}

func refusing(code uint32, rcpts ...uint32) func(int, *submissionv1.Begin) (*submissionv1.SubmitResponse, error) {
	rp := &submissionv1.Reply{Code: code, Enhanced: fmt.Sprintf("%d.7.1", code/100), Text: "no thanks"}
	r := &submissionv1.SubmitResponse{Outcome: submissionv1.Outcome_OUTCOME_REFUSED, Reply: rp}

	for _, i := range rcpts {
		r.Refused = append(r.Refused, &submissionv1.RefusedRecipient{Recipient: i, Reply: rp})
	}

	return func(int, *submissionv1.Begin) (*submissionv1.SubmitResponse, error) { return r, nil }
}

func silent(int, *submissionv1.Begin) (*submissionv1.SubmitResponse, error) {
	return nil, status.Error(codes.Unavailable, "gone")
}

type harness struct {
	*Server

	t         *testing.T
	name      string // the account, new for each test
	id        string // its JMAP ID
	http      *httptest.Server
	directory *directory
	mailbox   *fakeStore
	instance  *fakeInstance
}

func testStore(t *testing.T, l storeSettings) *store {
	t.Helper()

	return testStoreAt(t, "", l)
}

// testStoreAt connects through the socket in dir, by default the server's.
func testStoreAt(t *testing.T, through string, l storeSettings) *store {
	t.Helper()

	dir, port, err := config.PostgreSQLEndpoint(os.Getenv("SWITCHPOST_PG_SOCKET"))
	if err != nil {
		t.Fatal("SWITCHPOST_PG_SOCKET is not set: run contrib/pgtest/run.sh")
	}

	// The role of run.sh owns the tables, since the acceptance suite uses them too.
	st, err := openStore(t.Context(), pgpool.Config{Host: cmp.Or(through, dir), Port: port, Database: "switchpost", User: cmp.Or(os.Getenv("SWITCHPOST_PG_USER"), "switchpost"), ConnectTimeout: 2 * time.Second, StatementTimeout: 3 * time.Second, PoolSize: 8}, l)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(st.close)

	return st
}

func startInstance(t *testing.T) (*fakeInstance, *grpc.ClientConn) {
	t.Helper()

	f := &fakeInstance{answer: taken}
	f.status = func(*submissionv1.StatusRequest) (*submissionv1.StatusResponse, error) {
		return &submissionv1.StatusResponse{Deliveries: 1}, nil
	}

	ca := testpki.NewCA(t, "instance CA")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	leaf := ca.Server(t, "127.0.0.1")
	g := grpc.NewServer(grpc.Creds(credentials.NewServerTLSFromCert(&leaf.Cert)))
	submissionv1.RegisterSubmissionServiceServer(g, f)

	go func() { _ = g.Serve(l) }()

	t.Cleanup(g.Stop)

	conn, err := dial(l.Addr().String(), &tls.Config{RootCAs: ca.Pool(), ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	return f, conn
}

func start(t *testing.T, adjust func(*config.JMAPService)) *harness {
	t.Helper()

	return startAt(t, "", adjust)
}

func startAt(t *testing.T, database string, adjust func(*config.JMAPService)) *harness {
	t.Helper()

	c := config.JMAPService{PublicURL: "https://jmap.example.test", MaxDelay: config.Duration(time.Hour), Retention: config.Duration(time.Hour)}
	c.Authentication.Timeout = config.Duration(5 * time.Second)
	c.Handoff.Instance, c.Handoff.Timeout = "relay", config.Duration(5*time.Second)
	c.Limits = config.JMAPLimits{MaxRecipients: 3, MaxMessageBytes: 4096, Concurrent: 32, PerAccount: 16, EventStreams: 4, Pending: 100, PendingBytesAccount: 1 << 30, PendingBytes: 1 << 40}

	if adjust != nil {
		adjust(&c)
	}

	l := c.Limits
	h := &harness{t: t, name: strings.ToLower(t.Name()) + time.Now().Format("150405.000000") + "@example.test"}
	h.id = "u" + base64.RawURLEncoding.EncodeToString([]byte(h.name))
	h.directory = &directory{addresses: map[string][]string{h.name: {"anna@example.test", "info@example.test"}}}
	h.mailbox = &fakeStore{emails: map[string]string{"M1": testMessage}, account: func(string) string { return h.id }}

	ms := httptest.NewTLSServer(h.mailbox)
	t.Cleanup(ms.Close)

	mail, err := newMailStore(ms.URL+"/session", ms.Client().Transport.(*http.Transport).TLSClientConfig, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(mail.close)

	var conn *grpc.ClientConn

	h.instance, conn = startInstance(t)
	st := testStoreAt(t, database, storeSettings{instance: "relay", pending: l.Pending, pendingBytes: l.PendingBytesAccount, pendingTotal: l.PendingBytes, retention: c.Retention.Std()})
	h.Server = newServer(c, st, &peers{password: h.directory, mail: mail, conn: conn}, slog.New(slog.NewTextHandler(t.Output(), nil)), metrics.New(0))
	h.dispatcher.poll = 20 * time.Millisecond

	ctx, stop := context.WithCancel(context.Background())

	var wg sync.WaitGroup

	wg.Go(func() { h.dispatcher.run(ctx) })
	wg.Go(func() { h.events.run(ctx) })

	h.http = httptest.NewTLSServer(h.handler)

	t.Cleanup(func() {
		h.http.CloseClientConnections()
		h.http.Close()
		stop()
		wg.Wait()

		// Other tests' dispatchers share the table.
		_, _ = st.pool.Exec(context.Background(), "DELETE FROM sp_jmap_submission WHERE account = $1", h.name)
	})

	return h
}

func (h *harness) request(method, path, body string) *http.Request {
	h.t.Helper()

	r, err := http.NewRequestWithContext(h.t.Context(), method, h.http.URL+path, strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}

	r.SetBasicAuth(h.name, testPassword)
	r.Header.Set("Content-Type", contentTypeJSON)

	return r
}

func (h *harness) do(r *http.Request) (int, []byte) {
	h.t.Helper()

	resp, err := h.http.Client().Do(r)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}

	return resp.StatusCode, raw
}

// call runs method calls, given as JSON with $A for the account ID.
func (h *harness) call(calls, created string) response {
	h.t.Helper()

	body := fmt.Sprintf(`{"using":[%q,%q],"methodCalls":[%s]%s}`, capCore, capSubmission, strings.ReplaceAll(calls, "$A", h.id), created)

	code, raw := h.do(h.request(http.MethodPost, pathAPI, body))

	var out response
	if err := json.Unmarshal(raw, &out); code != http.StatusOK || err != nil {
		h.t.Fatalf("%d %s: %v", code, raw, err)
	}

	return out
}

type setResult struct {
	State        string                    `json:"newState"`
	Created      map[string]view           `json:"created"`
	Updated      map[string]jsontext.Value `json:"updated"`
	Destroyed    []string                  `json:"destroyed"`
	NotCreated   map[string]*setError      `json:"notCreated"`
	NotUpdated   map[string]*setError      `json:"notUpdated"`
	NotDestroyed map[string]*setError      `json:"notDestroyed"`
}

func into[T any](t *testing.T, v jsontext.Value) T {
	t.Helper()

	var out T
	if err := json.Unmarshal(v, &out); err != nil {
		t.Fatalf("%s: %v", v, err)
	}

	return out
}

func (h *harness) set(args string) setResult {
	h.t.Helper()

	r := h.call(`["EmailSubmission/set",{"accountId":"$A",`+args+`},"s"]`, "").MethodResponses[0]
	if r.Name != "EmailSubmission/set" {
		h.t.Fatalf("%s %s", r.Name, r.Args)
	}

	return into[setResult](h.t, r.Args)
}

func (h *harness) creation(more string) string {
	return fmt.Sprintf(`{"identityId":%q,"emailId":"M1"%s}`, baseIdentity("anna@example.test"), more)
}

func held(params string) string {
	return `,"envelope":{"mailFrom":{"email":"anna@example.test","parameters":` + params + `},"rcptTo":[{"email":"ben@example.net"}]}`
}

// send creates one submission and returns it.
func (h *harness) send(more string) view {
	h.t.Helper()

	r := h.set(`"create":{"c":` + h.creation(more) + `}`)
	if r.Created["c"].ID == "" {
		h.t.Fatalf("not created: %v", r.NotCreated["c"])
	}

	return r.Created["c"]
}

func (h *harness) get(id string) (view, bool) {
	h.t.Helper()

	list := into[struct {
		List []view `json:"list"`
	}](h.t, h.call(fmt.Sprintf(`["EmailSubmission/get",{"accountId":"$A","ids":[%q]},"g"]`, id), "").MethodResponses[0].Args).List
	if len(list) == 0 {
		return view{}, false
	}

	return list[0], true
}

func (h *harness) sql(stmt string, args ...any) {
	h.t.Helper()

	if _, err := h.store.pool.Exec(h.t.Context(), stmt, args...); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) rows(table string) int {
	h.t.Helper()

	var n int
	if err := h.store.pool.QueryRow(h.t.Context(), "SELECT count(*) FROM "+table+" WHERE account = $1", h.name).Scan(&n); err != nil {
		h.t.Fatal(err)
	}

	return n
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()

	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}

	t.Fatal("never: " + what)
}

// TestImmediate: a submission names its draft by a creation ID of the same
// request, reaches the instance with the derived envelope and lines as SMTP
// needs them, changes the draft afterwards, and follows its delivery to the end.
func TestImmediate(t *testing.T) { //nolint:gocyclo // one conversation in order
	h := start(t, nil)

	out := h.call(`["EmailSubmission/set",{"accountId":"$A","create":{"s1":{"identityId":"`+baseIdentity("anna@example.test")+`","emailId":"#draft"}},"onSuccessUpdateEmail":{"#s1":{"mailboxIds/#sent":true,"keywords/$draft":null}}},"s"],
		["EmailSubmission/get",{"accountId":"$A","#ids":{"resultOf":"s","name":"EmailSubmission/set","path":"/created/s1/id"}},"bad"],
		["EmailSubmission/query",{"accountId":"$A","calculateTotal":true},"q"],
		["EmailSubmission/get",{"accountId":"$A","#ids":{"resultOf":"q","name":"EmailSubmission/query","path":"/ids"},"properties":["emailId","threadId","undoStatus"]},"g"]`, `,"createdIds":{"draft":"M1","sent":"mb7"}`)

	set := into[setResult](t, out.MethodResponses[0].Args)
	sub := set.Created["s1"]

	if len(out.MethodResponses) != 5 || sub.ID == "" || out.CreatedIDs["s1"] != sub.ID || out.CreatedIDs["draft"] != "M1" {
		t.Fatalf("%+v", out)
	}

	if r := out.MethodResponses[1]; r.Name != "Email/set" || r.ID != "s" {
		t.Errorf("implicit set: %s %s", r.Name, r.ID)
	}

	if got := h.mailbox.sets; len(got) != 1 || !strings.Contains(got[0], `"M1":{`) || !strings.Contains(got[0], `"mailboxIds/#sent":true`) || !strings.Contains(got[0], `"sent":"mb7"`) || !strings.Contains(got[0], `"s1":"`+sub.ID+`"`) {
		t.Errorf("Email/set: %s", got)
	}

	// ids is a list, not one ID.
	if r := out.MethodResponses[2]; r.Name != "error" {
		t.Errorf("reference to a string as ids: %s", r.Args)
	}

	if got := string(out.MethodResponses[4].Args); !strings.Contains(got, `"emailId":"M1"`) || !strings.Contains(got, `"threadId":"TM1"`) || !strings.Contains(got, `"undoStatus":"final"`) || strings.Contains(got, "sendAt") {
		t.Errorf("get: %s", got)
	}

	b := h.instance.seen()[0]
	if len(b.GetRecipients()) != 2 || b.GetRecipients()[0].GetAddress() != "ben@example.net" || b.GetRecipients()[1].GetAddress() != "cleo@example.org" ||
		b.GetReversePath() != "anna@example.test" || b.GetJob().GetAccount() != h.name || b.GetJob().GetId() != sub.ID || b.GetJob().GetInstance() != "relay" || b.GetHold() != "" {
		t.Errorf("begin: %v", b)
	}

	if body := h.instance.bodies[0]; body != strings.ReplaceAll(testMessage, "\n", "\r\n") {
		t.Errorf("body: %q", body)
	}

	if st := sub.DeliveryStatus["ben@example.net"]; st.Delivered != deliveredQueued || !strings.Contains(st.SMTPReply, "Q1") {
		t.Errorf("status: %+v", sub.DeliveryStatus)
	}

	if h.rows("sp_jmap_content") != 0 {
		t.Error("the content of an accepted submission is kept")
	}

	h.instance.mu.Lock()
	h.instance.status = func(q *submissionv1.StatusRequest) (*submissionv1.StatusResponse, error) {
		r := &submissionv1.StatusResponse{Deliveries: 2}

		for _, s := range []*submissionv1.Status{
			{Seq: 1, Delivery: 0, Recipients: []uint32{0}, State: submissionv1.State_STATE_DEFERRED, Code: 451, Enhanced: "4.3.0"},
			{Seq: 2, Delivery: 1, Recipients: []uint32{1}, State: submissionv1.State_STATE_FAILED, Code: 550, Enhanced: "5.1.1"},
			{Seq: 3, Delivery: 0, Recipients: []uint32{0}, State: submissionv1.State_STATE_DELIVERED, Code: 250, Enhanced: "2.0.0"},
		} {
			if s.GetSeq() > q.GetAfter() && len(r.GetStatuses()) == 0 {
				r.Statuses = append(r.Statuses, s)
			}
		}

		return r, nil
	}
	h.instance.mu.Unlock()
	h.sql("UPDATE sp_jmap_submission SET next_at = now() WHERE account = $1", h.name)

	eventually(t, "every delivery has ended", func() bool {
		v, _ := h.get(sub.ID)

		return v.DeliveryStatus["ben@example.net"].Delivered == deliveredYes && v.DeliveryStatus["cleo@example.org"].Delivered == deliveredNo
	})

	r := into[changesResponse](t, h.call(`["EmailSubmission/changes",{"accountId":"$A","sinceState":"`+set.State+`"},"c"]`, "").MethodResponses[0].Args)
	if !slices.Equal(r.Updated, []string{sub.ID}) || len(r.Created)+len(r.Destroyed) != 0 {
		t.Errorf("changes: %+v", r)
	}

	if r := h.set(`"destroy":["` + sub.ID + `"]`); !slices.Equal(r.Destroyed, []string{sub.ID}) {
		t.Errorf("destroy: %+v", r)
	}

	if len(h.instance.seen()) != 1 {
		t.Error("sent more than once")
	}
}

// TestRefused: a refusal while the client waits is the error of the creation;
// neither the submission nor its content remains, and other creations stand.
func TestRefused(t *testing.T) {
	h := start(t, nil)

	for name, c := range map[string]struct {
		answer func(int, *submissionv1.Begin) (*submissionv1.SubmitResponse, error)
		want   string
	}{
		"permanent": {refusing(550), setForbiddenToSend},
		"temporary": {refusing(451), setServerFail},
		"recipient": {refusing(550, 1), setInvalidRecipients},
		"service": {func(int, *submissionv1.Begin) (*submissionv1.SubmitResponse, error) {
			return nil, status.Error(codes.PermissionDenied, "no")
		}, setServerFail},
	} {
		h.instance.set(c.answer)

		r := h.set(`"create":{"c":` + h.creation("") + `},"onSuccessDestroyEmail":["#c"]`)

		err := r.NotCreated["c"]
		if err == nil || err.Type != c.want || name == "recipient" && !slices.Equal(err.InvalidRecipients, []string{"cleo@example.org"}) {
			t.Errorf("%s: %+v", name, err)
		}
	}

	if h.rows("sp_jmap_submission")+h.rows("sp_jmap_content")+h.rows("sp_jmap_change") != 0 || len(h.mailbox.sets) != 0 {
		t.Error("something remains of a refused submission")
	}

	h.instance.set(func(n int, b *submissionv1.Begin) (*submissionv1.SubmitResponse, error) {
		if len(b.GetRecipients()) == 1 {
			return refusing(550)(n, b)
		}

		return taken(n, b)
	})

	if r := h.set(`"create":{"a":` + h.creation(held("null")) + `,"b":` + h.creation("") + `}`); r.NotCreated["a"] == nil || r.Created["b"].ID == "" {
		t.Errorf("two creations: %+v", r)
	}
}

// TestChecks: what the service itself refuses, before anything is stored.
func TestChecks(t *testing.T) {
	h := start(t, func(c *config.JMAPService) { c.Limits.Pending = 1 })
	h.mailbox.emails["Mlarge"] = testMessage + strings.Repeat("x", 5000)
	h.mailbox.emails["Mfrom"] = strings.Replace(testMessage, "anna@example.test", "eve@example.test", 1)
	h.mailbox.emails["Mnone"] = "From: anna@example.test\n\n"
	h.mailbox.emails["Mbroken"] = "From: anna@example.test\nnonsense\n\n"
	h.mailbox.emails["Mempty"] = ""

	id := baseIdentity("anna@example.test")
	to := func(from string, rcpts ...string) string {
		var l []string
		for _, r := range rcpts {
			l = append(l, fmt.Sprintf(`{"email":%q}`, r))
		}

		return fmt.Sprintf(`"envelope":{"mailFrom":{"email":%q},"rcptTo":[%s]}`, from, strings.Join(l, ","))
	}

	for name, c := range map[string]struct{ args, want string }{
		"no identity":         {`"identityId":"Ix","emailId":"M1"`, setInvalidProperties},
		"no Email":            {`"identityId":"` + id + `","emailId":"M9"`, setInvalidProperties},
		"unknown creation ID": {`"identityId":"` + id + `","emailId":"#x"`, setInvalidProperties},
		"server's property":   {`"identityId":"` + id + `","emailId":"M1","sendAt":"2026-01-01T00:00:00Z"`, setInvalidProperties},
		"too large":           {`"identityId":"` + id + `","emailId":"Mlarge"`, setTooLarge},
		"foreign From":        {`"identityId":"` + id + `","emailId":"Mfrom"`, setForbiddenFrom},
		"no recipients":       {`"identityId":"` + id + `","emailId":"Mnone"`, setNoRecipients},
		"broken header":       {`"identityId":"` + id + `","emailId":"Mbroken"`, setInvalidEmail},
		"empty message":       {`"identityId":"` + id + `","emailId":"Mempty"`, setInvalidEmail},
		"foreign sender":      {`"identityId":"` + id + `","emailId":"M1",` + to("eve@example.test", "a@x.test"), setForbiddenMailFrom},
		"empty sender":        {`"identityId":"` + id + `","emailId":"M1",` + to("", "a@x.test"), setForbiddenMailFrom},
		"broken recipient":    {`"identityId":"` + id + `","emailId":"M1",` + to("anna@example.test", "a@x.test", "a\r\nb@x.test"), setInvalidRecipients},
		"too many recipients": {`"identityId":"` + id + `","emailId":"M1",` + to("anna@example.test", "a@x.test", "b@x.test", "c@x.test", "d@x.test"), setTooManyRecipients},
		"recipient parameter": {`"identityId":"` + id + `","emailId":"M1","envelope":{"mailFrom":{"email":"anna@example.test"},"rcptTo":[{"email":"a@x.test","parameters":{"NOTIFY":"NEVER"}}]}`, setInvalidProperties},
		"too far ahead":       {`"identityId":"` + id + `","emailId":"M1"` + held(`{"HOLDFOR":"3601"}`), setInvalidProperties},
	} {
		if err := h.set(`"create":{"c":{` + c.args + `}}`).NotCreated["c"]; err == nil || err.Type != c.want {
			t.Errorf("%s: %+v, want %s", name, err, c.want)
		}
	}

	h.send(held(`{"HOLDFOR":"600"}`))

	if err := h.set(`"create":{"c":` + h.creation("") + `}`).NotCreated["c"]; err == nil || err.Type != setOverQuota {
		t.Errorf("quota: %+v", err)
	}

	if len(h.instance.seen()) != 0 {
		t.Error("a refused submission reached the instance")
	}

	if r := h.call(`["EmailSubmission/set",{"accountId":"$A","ifInState":"99"},"s"]`, "").MethodResponses[0]; !strings.Contains(string(r.Args), errStateMismatch) {
		t.Errorf("another state: %s", r.Args)
	}
}

// TestOpen: a call without an answer leaves a created submission, which is
// repeated under the same ID with the same values. A refusal then counts only
// when the first call can no longer publish.
func TestOpen(t *testing.T) {
	h := start(t, nil)
	h.instance.set(silent)

	sub := h.send("")
	if sub.UndoStatus != undoFinal || sub.DeliveryStatus["ben@example.net"].Delivered != deliveredQueued {
		t.Fatalf("%+v", sub)
	}

	h.instance.set(refusing(550))
	h.sql("UPDATE sp_jmap_submission SET next_at = now() WHERE account = $1", h.name)
	eventually(t, "a repetition", func() bool { return len(h.instance.seen()) == 2 })

	calls := h.instance.seen()
	if a, b := calls[0], calls[1]; !proto.Equal(a, b) || h.instance.bodies[0] != h.instance.bodies[1] {
		t.Errorf("the repetition differs: %v %v", a, b)
	}

	if err := h.set(`"update":{"` + sub.ID + `":{"undoStatus":"canceled"}}`).NotUpdated[sub.ID]; err == nil || err.Type != setCannotUnsend {
		t.Errorf("cancel: %+v", err)
	}

	if err := h.set(`"destroy":["` + sub.ID + `"]`).NotDestroyed[sub.ID]; err == nil || err.Type != setForbidden {
		t.Errorf("destroy: %+v", err)
	}

	if v, _ := h.get(sub.ID); v.DeliveryStatus["ben@example.net"].Delivered != deliveredQueued {
		t.Errorf("refused while the first call is open: %+v", v.DeliveryStatus)
	}

	eventually(t, "the claim is given up", func() bool {
		tag, err := h.store.pool.Exec(t.Context(), "UPDATE sp_jmap_submission SET next_at = now(), open_until = now() WHERE account = $1 AND claim = ''", h.name)

		return err == nil && tag.RowsAffected() == 1
	})
	eventually(t, "the refusal counts", func() bool {
		v, _ := h.get(sub.ID)
		st := v.DeliveryStatus["ben@example.net"]

		return st.Delivered == deliveredNo && strings.HasPrefix(st.SMTPReply, "550 5.7.1")
	})

	if h.rows("sp_jmap_content") != 0 {
		t.Error("the content of a refused submission is kept")
	}
}

// TestStale: the instance no longer knows what became of the job.
func TestStale(t *testing.T) {
	h := start(t, nil)
	h.instance.set(func(int, *submissionv1.Begin) (*submissionv1.SubmitResponse, error) {
		return &submissionv1.SubmitResponse{Outcome: submissionv1.Outcome_OUTCOME_STALE}, nil
	})

	if v := h.send(""); v.DeliveryStatus["ben@example.net"].Delivered != deliveredUnknown {
		t.Errorf("%+v", v)
	}
}

// TestDelayed: a delayed submission waits, can be canceled until it is claimed,
// and carries the client's request to the instance.
func TestDelayed(t *testing.T) { //nolint:gocyclo // one conversation in order
	h := start(t, nil)

	first, second := h.send(held(`{"HOLDFOR":"600"}`)), h.send(held(`{"holdfor":"600"}`))
	if first.UndoStatus != undoPending || first.DeliveryStatus != nil || len(h.instance.seen()) != 0 {
		t.Fatalf("%+v", first)
	}

	if err := h.set(`"destroy":["` + first.ID + `"]`).NotDestroyed[first.ID]; err == nil || err.Type != setForbidden {
		t.Errorf("destroy: %+v", err)
	}

	r := h.set(`"update":{"` + first.ID + `":{"undoStatus":"canceled"}},"onSuccessUpdateEmail":{"` + first.ID + `":{"keywords/$draft":true}}`)
	if _, ok := r.Updated[first.ID]; !ok || len(h.mailbox.sets) != 1 {
		t.Fatalf("cancel: %+v %v", r, h.mailbox.sets)
	}

	if got := into[struct {
		IDs []string `json:"ids"`
	}](t, h.call(`["EmailSubmission/query",{"accountId":"$A","filter":{"operator":"AND","conditions":[{"undoStatus":"pending"},{"emailIds":["M1"]}]},"sort":[{"property":"sentAt","isAscending":false}]},"q"]`, "").MethodResponses[0].Args); !slices.Equal(got.IDs, []string{second.ID}) {
		t.Errorf("pending: %v", got.IDs)
	}

	h.sql("UPDATE sp_jmap_submission SET next_at = now() WHERE account = $1 AND phase = 'waiting'", h.name)
	eventually(t, "the second is sent", func() bool { return len(h.instance.seen()) == 1 })

	b := h.instance.seen()[0]
	if b.GetJob().GetId() != second.ID || b.GetHold() != "for;600" || time.Since(time.UnixMilli(b.GetFirstDispatchMs())) > time.Minute {
		t.Errorf("begin: %v", b)
	}

	if err := h.set(`"update":{"` + second.ID + `":{"undoStatus":"canceled"}}`).NotUpdated[second.ID]; err == nil || err.Type != setCannotUnsend {
		t.Errorf("late cancel: %+v", err)
	}

	if v, _ := h.get(first.ID); v.UndoStatus != undoCanceled || h.rows("sp_jmap_content") != 0 {
		t.Errorf("canceled: %+v", v)
	}

	// The retention ends.
	h.sql("UPDATE sp_jmap_submission SET next_at = now() WHERE account = $1 AND phase = 'done'", h.name)
	eventually(t, "the canceled one is gone", func() bool {
		_, there := h.get(first.ID)

		return !there
	})
}

// TestCancelRace: of a cancellation and the release at the same moment one wins,
// and a canceled submission is never sent.
func TestCancelRace(t *testing.T) {
	h := start(t, nil)

	var ids []string
	for range 24 {
		ids = append(ids, h.send(held(`{"HOLDFOR":"600"}`)).ID)
	}

	h.sql("UPDATE sp_jmap_submission SET next_at = now() + random() * interval '300 ms' WHERE account = $1", h.name)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		canceled = map[string]bool{}
	)

	for i, id := range ids {
		wg.Go(func() {
			time.Sleep(time.Duration(i) * 10 * time.Millisecond)

			_, ok := h.set(`"update":{"` + id + `":{"undoStatus":"canceled"}}`).Updated[id]

			mu.Lock()
			defer mu.Unlock()

			canceled[id] = ok
		})
	}

	wg.Wait()
	eventually(t, "the rest is sent", func() bool {
		n := 0

		for _, c := range canceled {
			if !c {
				n++
			}
		}

		return len(h.instance.seen()) == n
	})

	sent := map[string]bool{}
	for _, b := range h.instance.seen() {
		if id := b.GetJob().GetId(); canceled[id] || sent[id] {
			t.Errorf("%s: canceled %v, sent before %v", id, canceled[id], sent[id])
		} else {
			sent[id] = true
		}
	}

	t.Logf("%d of %d sent", len(sent), len(ids))
}

// TestWithdrawnAddress: an address that is no longer the account's when a
// delayed submission is due ends it unsent; without Nauthilus it waits.
func TestWithdrawnAddress(t *testing.T) {
	h := start(t, nil)
	sub := h.send(held(`{"HOLDFOR":"600"}`))

	h.directory.mu.Lock()
	h.directory.down = true
	h.directory.mu.Unlock()
	h.sql("UPDATE sp_jmap_submission SET next_at = now() WHERE account = $1", h.name)

	eventually(t, "the check failed once", func() bool {
		var n int

		err := h.store.pool.QueryRow(t.Context(), "SELECT attempts FROM sp_jmap_submission WHERE account = $1 AND phase = 'sending' AND claim = ''", h.name).Scan(&n)

		return err == nil && n == 1
	})

	h.directory.mu.Lock()
	h.directory.down = false
	h.directory.mu.Unlock()
	h.directory.set(h.name, "info@example.test")
	h.sql("UPDATE sp_jmap_submission SET next_at = now() WHERE account = $1", h.name)

	eventually(t, "it is refused", func() bool {
		v, _ := h.get(sub.ID)

		return v.DeliveryStatus["ben@example.net"].Delivered == deliveredNo
	})

	if len(h.instance.seen()) != 0 {
		t.Error("sent from a withdrawn address")
	}
}

// TestFence: a worker whose claim ran out changes nothing, and the next one
// knows that a call may still be under way.
func TestFence(t *testing.T) {
	st := testStore(t, storeSettings{instance: "relay", pending: 10, pendingBytes: 1 << 20, pendingTotal: 1 << 40, retention: time.Hour})
	ctx, account := t.Context(), t.Name()+time.Now().Format("150405.000000")

	if err := st.setAccountID(ctx, account, "u1"); err != nil {
		t.Fatal(err)
	}

	sub := &submission{Account: account, ID: "S1", Phase: phaseSending, Undo: undoFinal, SendAt: time.Now(), Size: 3, Claim: "one", Object: fixed{Envelope: envelope{RcptTo: []envelopeAddress{{Email: "a@x.test"}}}}}
	if err := st.add(ctx, sub, []byte("abc"), 0, nil); err != nil || sub.FirstDispatch == nil {
		t.Fatal(err)
	}

	next, err := st.claim(ctx, "two", time.Minute, 100)
	i := slices.IndexFunc(next, func(s *submission) bool { return s.Account == account })

	if err != nil || i < 0 || !next[i].Open || !next[i].FirstDispatch.Equal(*sub.FirstDispatch) {
		t.Fatalf("claim: %+v %v", next, err)
	}

	for name, err := range map[string]error{"drop": st.drop(ctx, sub), "update": st.update(ctx, sub, 0, true, callNone), "dispatching": st.dispatching(ctx, sub)} {
		if err != errClaimLost { //nolint:errorlint // exactly this one
			t.Errorf("%s: %v", name, err)
		}
	}

	if raw, err := st.content(ctx, next[i]); err != nil || string(raw) != "abc" {
		t.Errorf("content: %q %v", raw, err)
	}

	if _, err := st.pool.Exec(ctx, "DELETE FROM sp_jmap_submission WHERE account = $1", account); err != nil {
		t.Fatal(err)
	}
}

// TestIfInState: of two requests that expect the same state one sends.
func TestIfInState(t *testing.T) {
	h := start(t, nil)
	state := h.set(`"create":{}`).State

	var (
		wg sync.WaitGroup
		mu sync.Mutex
		ok int
	)

	for range 6 {
		wg.Go(func() {
			r := h.call(`["EmailSubmission/set",{"accountId":"$A","ifInState":"`+state+`","create":{"c":`+h.creation("")+`}},"s"]`, "").MethodResponses[0]

			mu.Lock()
			defer mu.Unlock()

			if r.Name == "EmailSubmission/set" {
				ok++
			} else if !strings.Contains(string(r.Args), errStateMismatch) {
				t.Errorf("%s", r.Args)
			}
		})
	}

	wg.Wait()

	if ok != 1 || len(h.instance.seen()) != 1 {
		t.Errorf("%d requests succeeded, %d messages sent", ok, len(h.instance.seen()))
	}
}

// TestSession: the session names the mail store's account ID and follows it.
func TestSession(t *testing.T) { //nolint:gocyclo // one conversation in order
	h := start(t, nil)

	read := func(change func(*http.Request)) (int, session) {
		r := h.request(http.MethodGet, pathWellKnown, "")
		if change != nil {
			change(r)
		}

		code, raw := h.do(r)

		return code, into[session](t, raw)
	}

	code, s := read(nil)
	if code != 200 || s.PrimaryAccounts[capSubmission] != h.id || !s.Accounts[h.id].IsPersonal || s.Username != h.name || s.APIURL != "https://jmap.example.test/jmap/api/" {
		t.Fatalf("%d %+v", code, s)
	}

	if out := h.call(`["Core/echo",{"x":1},"e"]`, ""); out.SessionState != s.State || string(out.MethodResponses[0].Args) != `{"x":1}` || out.CreatedIDs != nil {
		t.Errorf("%+v, want state %s", out, s.State)
	}

	if r := h.call(`["EmailSubmission/get",{"accountId":"other"},"g"],["Email/get",{"accountId":"$A"},"m"]`, "").MethodResponses; !strings.Contains(string(r[0].Args), errAccountNotFound) || !strings.Contains(string(r[1].Args), errUnknownMethod) {
		t.Errorf("%s %s", r[0].Args, r[1].Args)
	}

	// The mail store is gone: what is known serves, sending does not.
	h.mailbox.mu.Lock()
	h.mailbox.down = true
	h.mailbox.mu.Unlock()

	if code, s := read(nil); code != 200 || s.PrimaryAccounts[capSubmission] != h.id {
		t.Errorf("without the mail store: %d", code)
	}

	if err := h.set(`"create":{"c":` + h.creation("") + `}`).NotCreated["c"]; err == nil || err.Type != setServerFail {
		t.Errorf("sending without the mail store: %+v", err)
	}

	for name, c := range map[string]struct {
		change func(*http.Request)
		want   int
	}{
		"no credentials": {func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		"wrong password": {func(r *http.Request) { r.SetBasicAuth(h.name, "x") }, 401},
		"token":          {func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }, 401},
		"two fields":     {func(r *http.Request) { r.Header.Add("Authorization", "Bearer x") }, 401},
	} {
		if code, _ := read(c.change); code != c.want {
			t.Errorf("%s: %d", name, code)
		}
	}

	h.directory.mu.Lock()
	h.directory.down = true
	h.directory.mu.Unlock()

	if code, _ := read(nil); code != 503 {
		t.Errorf("without Nauthilus: %d", code)
	}
}

// TestPartialFail: the message is sent, and the change of the draft is open.
func TestPartialFail(t *testing.T) {
	h := start(t, nil)
	h.mailbox.breakSet = true

	r := h.call(`["EmailSubmission/set",{"accountId":"$A","create":{"c":`+h.creation("")+`},"onSuccessDestroyEmail":["#c"]},"s"]`, "").MethodResponses
	if len(r) != 2 || r[0].Name != "EmailSubmission/set" || !strings.Contains(string(r[1].Args), errServerPartialFail) || !strings.Contains(h.mailbox.sets[0], `"destroy":["M1"]`) {
		t.Errorf("%+v", r)
	}
}

// TestIdentityMethods: a change is stored, shows at once and in a new state, and
// an import leaves the account alone.
func TestIdentityMethods(t *testing.T) {
	h := start(t, nil)
	id := baseIdentity("anna@example.test")

	out := h.call(`["Identity/get",{"accountId":"$A"},"a"],
		["Identity/set",{"accountId":"$A","create":{"n":{"email":"info@example.test","name":"Info"}},"update":{"`+id+`":{"name":"Anna"},"#n":{"textSignature":"-- "}},"destroy":["nope"]},"b"],
		["Identity/get",{"accountId":"$A","ids":["`+id+`","#x"]},"c"]`, "")

	before := into[getResponse](t, out.MethodResponses[0].Args)
	set := into[setResult](t, out.MethodResponses[1].Args)
	after := into[getResponse](t, out.MethodResponses[2].Args)

	if len(before.List) != 2 || set.Created["n"].ID == "" || len(set.Updated) != 2 || set.NotDestroyed["nope"].Type != setNotFound {
		t.Errorf("%s", out.MethodResponses[1].Args)
	}

	if after.State == before.State || after.State != set.State || string(after.List[0]["name"]) != `"Anna"` || !slices.Equal(after.NotFound, []string{"#x"}) {
		t.Errorf("%s", out.MethodResponses[2].Args)
	}

	own := &record{Account: h.name, Identities: []*identity{{ID: "I1", Email: "x@example.test"}}}
	if err := h.store.adoptIdentities(t.Context(), own); err != errKept { //nolint:errorlint // exactly this one
		t.Errorf("import over stored identities: %v", err)
	}

	own.Account += ".new"
	if err := h.store.adoptIdentities(t.Context(), own); err != nil {
		t.Error(err)
	}

	if list, err := h.store.identities(t.Context(), own.Account); err != nil || len(list) != 1 || list[0].ID != "I1" {
		t.Errorf("%v %v", list, err)
	}
}

// TestEvents: a stream announces changes of the wanted types and what the
// client missed.
func TestEvents(t *testing.T) { //nolint:gocyclo // one conversation in order
	h := start(t, nil)

	open := func(query, last string) *bufio.Scanner {
		r := h.request(http.MethodGet, pathEvents+"?"+query, "")
		if last != "" {
			r.Header.Set("Last-Event-ID", last)
		}

		resp, err := h.http.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() { _ = resp.Body.Close() })

		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("%d", resp.StatusCode)
		}

		s := bufio.NewScanner(resp.Body)
		if !s.Scan() || !strings.HasPrefix(s.Text(), ":") {
			t.Fatal("no opening line")
		}

		return s
	}

	event := func(s *bufio.Scanner) map[string]string {
		out := map[string]string{}

		for s.Scan() {
			k, v, ok := strings.Cut(s.Text(), ": ")
			if ok {
				out[k] = v
			} else if len(out) > 0 {
				break
			}
		}

		return out
	}

	all, identities := open("types=*&closeafter=no&ping=0", ""), open("types=Identity,Email&closeafter=state&ping=0", "")
	sub := h.send(held(`{"HOLDFOR":"600"}`))

	e := event(all)
	if e["event"] != "state" || !strings.Contains(e["data"], typeSubmission) || strings.Contains(e["data"], typeIdentity) || !strings.Contains(e["data"], h.id) {
		t.Errorf("after a submission: %v", e)
	}

	h.call(`["Identity/set",{"accountId":"$A","update":{"`+baseIdentity("anna@example.test")+`":{"name":"A"}}},"i"]`, "")

	if e := event(identities); !strings.Contains(e["data"], typeIdentity) || strings.Contains(e["data"], typeSubmission) {
		t.Errorf("after an identity: %v", e)
	}

	if identities.Scan() {
		t.Error("closeafter=state did not close")
	}

	if e := event(open("types=*&closeafter=state&ping=0", e["id"])); !strings.Contains(e["data"], typeIdentity) {
		t.Errorf("after a reconnection: %v", e)
	}

	// Another process changes the account.
	h.sql("UPDATE sp_jmap_account SET state = state + 1 WHERE account = $1", h.name)
	event(all) // the identity

	if e := event(all); !strings.Contains(e["data"], typeSubmission) {
		t.Errorf("after another process's change: %v", e)
	}

	if code, _ := h.do(h.request(http.MethodGet, pathEvents+"?types=*&closeafter=x&ping=0", "")); code != 400 {
		t.Errorf("bad closeafter: %d", code)
	}

	_ = sub
}

// TestChangesLimit: a long gap is read in parts, and one beyond the kept
// changes sends the client back to the start.
func TestChangesLimit(t *testing.T) {
	h := start(t, nil)
	zero := h.set(`"create":{}`).State

	a, b := h.send(held(`{"HOLDFOR":"600"}`)), h.send(held(`{"HOLDFOR":"600"}`))
	h.set(`"update":{"` + a.ID + `":{"undoStatus":"canceled"}}`)

	changes := func(since string) invocation {
		return h.call(`["EmailSubmission/changes",{"accountId":"$A","sinceState":"`+since+`","maxChanges":1},"c"]`, "").MethodResponses[0]
	}

	one := into[changesResponse](t, changes(zero).Args)
	two := into[changesResponse](t, changes(one.NewState).Args)

	if !one.HasMore || !slices.Equal(one.Created, []string{a.ID}) || !slices.Equal(two.Created, []string{b.ID}) {
		t.Errorf("%+v %+v", one, two)
	}

	h.sql("UPDATE sp_jmap_account SET logged_from = 1 WHERE account = $1", h.name)

	for _, since := range []string{zero, "999", "x", "01"} {
		if r := changes(since); !strings.Contains(string(r.Args), errCannotCalculate) {
			t.Errorf("since %s: %s", since, r.Args)
		}
	}
}
