package dkim2

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	batchMI  = "Message-Instance: v=1; i=2\r\n"
	batchSig = "DKIM2-Signature: i=2; d=forwarder.example.test;\r\n\tmf=fwd@forwarder.example.test; b=sig\r\n"
)

var batchLimits = BatchLimits{MaxAggregate: 1 << 20, MaxRequest: 4 << 20}

func batchCopies() []Copy {
	return []Copy{
		{ID: "c0", Local: true, Message: message, Out: Envelope{MailFrom: "a@origin.example.test", RcptTo: []string{"box@forwarder.example.test"}}},
		{ID: "c1", Message: message, Out: Envelope{MailFrom: "fwd@forwarder.example.test", RcptTo: []string{"x@far.example.test"}}, Tenant: "main", Domain: "forwarder.example.test"},
		{ID: "c2", Message: message, Out: Envelope{MailFrom: "fwd@forwarder.example.test", RcptTo: []string{"y@other.example.test"}}, Tenant: "main", Domain: "forwarder.example.test"},
	}
}

// startBatch runs a synthetic daemon that answers a batch with correct
// outputs for every external copy, then lets tweak change the answer.
func startBatch(t *testing.T, tweak func(*wireBatchResponse)) (*Client, *[]wireBatchRequest, *[]*http.Request) {
	t.Helper()

	var (
		got  []wireBatchRequest
		reqs []*http.Request
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs = append(reqs, r)

		w.Header().Set("Content-Type", "application/json")

		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"api_version":"v1","draft":"`+Draft+`","protocol":"batch_revision_v1","original_current":true,"full_fanout":true,`+
				`"controlled_via":true,"max_copies":32,"max_controlled_hops":1,"max_aggregate_message_bytes":268435456,"max_request_bytes":92617560,`+
				`"max_response_bytes":262144,"max_header_fields":3,"external_null_sender":false}`)

			return
		}

		var req wireBatchRequest

		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)

			return
		}

		got = append(got, req)
		resp := wireBatchResponse{APIVersion: "v1", Draft: Draft, Binding: req.Binding, OriginalSHA256: digest(req.Original.Message.Raw),
			Result: "pass", Disposition: "accept", Outputs: []wireBatchOutput{}}

		for _, cp := range req.Copies {
			if cp.Delivery == "external" {
				resp.Outputs = append(resp.Outputs, wireBatchOutput{ID: cp.ID, CurrentSHA256: digest(cp.Message.Raw),
					ResultSHA256: digest(append([]byte(batchMI+batchSig), cp.Message.Raw...)), Fields: [][]byte{[]byte(batchMI), []byte(batchSig)}})
			}
		}

		if tweak != nil {
			tweak(&resp)
		}

		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)

	c, err := New(Config{Endpoint: srv.URL, Capabilities: caps()})
	if err != nil {
		t.Fatal(err)
	}

	return c, &got, &reqs
}

// TestReviseBatch: one request carries the original with its received
// envelope and every copy, local ones without a context; the fields per
// external copy rebuild what the daemon names (M3.5 WP-7c4c).
func TestReviseBatch(t *testing.T) {
	c, got, reqs := startBatch(t, nil)

	limits, err := c.BatchCapabilities(context.Background())
	if err != nil || limits.MaxAggregate != 268435456 || limits.MaxRequest != 92617560 {
		t.Fatalf("capabilities %+v, %v", limits, err)
	}

	res, err := c.ReviseBatch(context.Background(), message, Envelope{MailFrom: "a@origin.example.test", RcptTo: []string{"team@forwarder.example.test"}}, batchCopies(), limits)
	if err != nil || !res.Accepted() || len(res.Fields) != 2 || string(res.Fields["c1"]) != batchMI+batchSig || string(res.Fields["c2"]) != batchMI+batchSig {
		t.Fatalf("result %+v, %v", res, err)
	}

	checkBatchRequest(t, (*got)[0], *reqs)
}

// checkBatchRequest: the request carries the plan; both requests carry
// the batch capability alone, the first a bodiless GET of the
// capabilities.
func checkBatchRequest(t *testing.T, r wireBatchRequest, reqs []*http.Request) {
	t.Helper()

	if r.Original.SMTP.MailFrom != "<a@origin.example.test>" || r.Original.SMTP.RcptTo[0] != "<team@forwarder.example.test>" || len(r.Copies) != 3 ||
		r.Copies[0].Delivery != "local" || r.Copies[0].Context != nil || r.Copies[1].Delivery != "external" || r.Copies[1].Context.Domain != "forwarder.example.test" ||
		r.Copies[2].SMTP.MailFrom != "<fwd@forwarder.example.test>" || len(r.Binding) != 64 ||
		r.Original.Message.Fidelity != "raw_rfc5322" || r.Copies[0].Message.Fidelity != "raw_rfc5322" || r.Copies[2].Message.Fidelity != "raw_rfc5322" {
		t.Fatalf("request %+v", r)
	}

	checkBatchHeaders(t, reqs)
}

// checkBatchHeaders: both requests carry the batch capability alone,
// the first is a bodiless GET of the capabilities.
func checkBatchHeaders(t *testing.T, reqs []*http.Request) {
	t.Helper()

	for _, hr := range reqs {
		if hr.Header.Get("X-DKIM2-Batch-Revise-Capability") != base64.RawURLEncoding.EncodeToString(caps()[RouteBatch]) || hr.Header.Get("X-DKIM2-Capability") != "" {
			t.Fatalf("headers %v", hr.Header)
		}
	}

	if reqs[0].Method != http.MethodGet || reqs[0].URL.Path != "/v1/revise/batch/capabilities" || reqs[0].ContentLength > 0 || reqs[1].URL.Path != "/v1/revise/batch" {
		t.Fatalf("requests %s %s", reqs[0].URL, reqs[1].URL)
	}
}

// TestReviseBatchAnswers: an answer that does not match the plan, the
// original or a copy, or fields that do not rebuild it, is invalid; a
// refusal carries no outputs.
func TestReviseBatchAnswers(t *testing.T) {
	in := Envelope{MailFrom: "a@origin.example.test", RcptTo: []string{"team@forwarder.example.test"}}

	for name, tc := range map[string]struct {
		tweak func(*wireBatchResponse)
		ok    bool
	}{
		"binding":        {func(r *wireBatchResponse) { r.Binding = strings.Repeat("0", 64) }, false},
		"original":       {func(r *wireBatchResponse) { r.OriginalSHA256 = strings.Repeat("0", 64) }, false},
		"incoherent":     {func(r *wireBatchResponse) { r.Result = "fail" }, false},
		"continue":       {func(r *wireBatchResponse) { r.Disposition, r.Outputs = "continue", []wireBatchOutput{} }, false},
		"missing output": {func(r *wireBatchResponse) { r.Outputs = r.Outputs[:1] }, false},
		"order":          {func(r *wireBatchResponse) { r.Outputs[0], r.Outputs[1] = r.Outputs[1], r.Outputs[0] }, false},
		"current":        {func(r *wireBatchResponse) { r.Outputs[0].CurrentSHA256 = strings.Repeat("0", 64) }, false},
		"result digest":  {func(r *wireBatchResponse) { r.Outputs[1].ResultSHA256 = strings.Repeat("0", 64) }, false},
		"offset":         {func(r *wireBatchResponse) { r.Outputs[0].InsertionOffset = 1 }, false},
		"other field": {func(r *wireBatchResponse) {
			r.Outputs[0].Fields = [][]byte{[]byte("X-Other: 1\r\n"), []byte(batchSig)}
		}, false},
		"instance last": {func(r *wireBatchResponse) { r.Outputs[0].Fields = [][]byte{[]byte(batchSig), []byte(batchMI)} }, false},
		"bare lf": {func(r *wireBatchResponse) {
			r.Outputs[0].Fields = [][]byte{[]byte(batchMI), []byte("DKIM2-Signature: i=2;\n\tb=x\r\n")}
		}, false},
		"no crlf": {func(r *wireBatchResponse) {
			r.Outputs[0].Fields = [][]byte{[]byte(batchMI), []byte("DKIM2-Signature: i=2")}
		}, false},
		"reject with outputs": {func(r *wireBatchResponse) { r.Result, r.Disposition = "fail", "reject" }, false},
		"reject":              {func(r *wireBatchResponse) { r.Result, r.Disposition, r.Outputs = "fail", "reject", []wireBatchOutput{} }, true},
		"tempfail": {func(r *wireBatchResponse) {
			r.Result, r.Disposition, r.Outputs = "temperror", "tempfail", []wireBatchOutput{}
		}, true},
	} {
		c, _, _ := startBatch(t, tc.tweak)

		res, err := c.ReviseBatch(context.Background(), message, in, batchCopies(), batchLimits)

		switch {
		case tc.ok && (err != nil || res.Accepted() || len(res.Fields) != 0):
			t.Errorf("%s: %+v, %v", name, res, err)
		case !tc.ok && !errors.Is(err, ErrContract):
			t.Errorf("%s: %+v, %v", name, res, err)
		}
	}
}

// TestReviseBatchPlan: a plan outside the daemon's limits is never sent.
func TestReviseBatchPlan(t *testing.T) {
	in := Envelope{MailFrom: "a@origin.example.test", RcptTo: []string{"team@forwarder.example.test"}}
	c, got, _ := startBatch(t, nil)

	many := make([]Copy, MaxBatchCopies+1)
	for i := range many {
		many[i] = batchCopies()[1]
		many[i].ID = "c" + strings.Repeat("x", i)
	}

	for name, tc := range map[string]struct {
		edit   func([]Copy) []Copy
		limits BatchLimits
		large  bool
	}{
		"local only":     {func(c []Copy) []Copy { return c[:1] }, batchLimits, false},
		"duplicate id":   {func(c []Copy) []Copy { c[2].ID = "c1"; return c }, batchLimits, false},
		"bad id":         {func(c []Copy) []Copy { c[1].ID = "a@b"; return c }, batchLimits, false},
		"two recipients": {func(c []Copy) []Copy { c[1].Out.RcptTo = append(c[1].Out.RcptTo, "z@far.example.test"); return c }, batchLimits, false},
		"null sender":    {func(c []Copy) []Copy { c[1].Out.MailFrom = ""; return c }, batchLimits, false},
		"no context":     {func(c []Copy) []Copy { c[1].Domain = ""; return c }, batchLimits, false},
		"too many":       {func([]Copy) []Copy { return many }, batchLimits, false},
		"aggregate":      {func(c []Copy) []Copy { return c }, BatchLimits{MaxAggregate: int64(4*len(message) - 1), MaxRequest: 1 << 20}, true},
		"request":        {func(c []Copy) []Copy { return c }, BatchLimits{MaxAggregate: 1 << 20, MaxRequest: 100}, true},
	} {
		_, err := c.ReviseBatch(context.Background(), message, in, tc.edit(batchCopies()), tc.limits)
		if err == nil || errors.Is(err, ErrTooLarge) != tc.large {
			t.Errorf("%s: %v", name, err)
		}
	}

	if len(*got) != 0 {
		t.Fatalf("%d requests sent", len(*got))
	}
}

// TestBatchCapabilities: an answer outside the pinned contract is
// invalid.
func TestBatchCapabilities(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"api_version":"v1","draft":"`+Draft+`","protocol":"batch_revision_v1","original_current":true,"full_fanout":true,`+
			`"controlled_via":true,"max_copies":32,"max_controlled_hops":1,"max_aggregate_message_bytes":268435456,"max_request_bytes":92617560,`+
			`"max_response_bytes":262144,"max_header_fields":3,"external_null_sender":true}`)
	}))
	t.Cleanup(srv.Close)

	c, err := New(Config{Endpoint: srv.URL, Capabilities: caps()})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.BatchCapabilities(context.Background()); !errors.Is(err, ErrContract) {
		t.Fatalf("null sender advertised: %v", err)
	}
}

// TestReviseBatchFold: a field folded with a space is a complete field.
func TestReviseBatchFold(t *testing.T) {
	f := []byte("DKIM2-Signature: i=2;\r\n b=x\r\n")
	c, _, _ := startBatch(t, func(r *wireBatchResponse) {
		for k := range r.Outputs {
			r.Outputs[k].Fields = [][]byte{f}
			r.Outputs[k].ResultSHA256 = digest(append(append([]byte{}, f...), message...))
		}
	})

	res, err := c.ReviseBatch(context.Background(), message, Envelope{MailFrom: "a@origin.example.test", RcptTo: []string{"team@forwarder.example.test"}}, batchCopies(), batchLimits)
	if err != nil || string(res.Fields["c1"]) != string(f) {
		t.Fatalf("%+v, %v", res, err)
	}
}

// TestBatchBody: the single-buffer body is the request's JSON, at its
// exact size.
func TestBatchBody(t *testing.T) {
	req, _, err := batchRequest(message, Envelope{MailFrom: "a@origin.example.test", RcptTo: []string{"team@forwarder.example.test"}}, batchCopies(), batchLimits)
	if err != nil {
		t.Fatal(err)
	}

	want, _ := json.Marshal(req)

	got, err := batchBody(req, int64(len(want)))
	if err != nil || string(got) != string(want) || cap(got) != len(want) {
		t.Fatalf("body %d of %d, cap %d, %v", len(got), len(want), cap(got), err)
	}

	if _, err := batchBody(req, int64(len(want)-1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("one octet over: %v", err)
	}
}
