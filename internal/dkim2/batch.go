package dkim2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// Batch bounds the pinned daemon advertises as fixed (BatchRevisionCapabilities).
const (
	// MaxBatchCopies is the most actual copies of one batch.
	MaxBatchCopies = 32
	// maxBatchFields is the most generated fields per external copy.
	maxBatchFields = 3
)

// Copy is one actual copy of a complete fan-out: its opaque ID, whether
// it is delivered locally, its exact current bytes and its outgoing
// envelope of one recipient. An external copy names its signing context.
type Copy struct {
	ID      string
	Local   bool
	Message []byte
	Out     Envelope
	Tenant  string
	Domain  string
}

// BatchLimits are the bounds a deployment enforces for one batch.
type BatchLimits struct {
	MaxAggregate int64 // decoded original plus every copy
	MaxRequest   int64 // the JSON body
}

// BatchResult is a batch revision outcome. On an accepted pass Fields
// holds, per external copy ID, the exact fields to prepend above its
// current bytes; otherwise it is empty.
type BatchResult struct {
	Result      string
	Disposition string
	Fields      map[string][]byte
}

// Accepted reports a result whose fields may be applied.
func (r BatchResult) Accepted() bool { return r.Result == "pass" && r.Disposition == "accept" }

// copyID is the daemon's BatchCopyID.
var copyID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type wireBatchOriginal struct {
	Message wireMessage `json:"message"`
	SMTP    wireSMTP    `json:"smtp"`
}

type wireBatchCopy struct {
	ID       string       `json:"id"`
	Delivery string       `json:"delivery"`
	Message  wireMessage  `json:"message"`
	SMTP     wireSMTP     `json:"smtp"`
	Context  *wireContext `json:"context,omitempty"`
}

type wireBatchRequest struct {
	APIVersion string            `json:"api_version"`
	Draft      string            `json:"draft"`
	Binding    string            `json:"binding"`
	Original   wireBatchOriginal `json:"original"`
	Copies     []wireBatchCopy   `json:"copies"`
}

type wireBatchOutput struct {
	ID              string   `json:"id"`
	CurrentSHA256   string   `json:"current_sha256"`
	ResultSHA256    string   `json:"result_sha256"`
	InsertionOffset int64    `json:"insertion_offset"`
	Fields          [][]byte `json:"header_fields_base64"`
}

type wireBatchResponse struct {
	APIVersion     string            `json:"api_version"`
	Draft          string            `json:"draft"`
	Binding        string            `json:"binding"`
	OriginalSHA256 string            `json:"original_sha256"`
	Result         string            `json:"result"`
	Disposition    string            `json:"disposition"`
	Outputs        []wireBatchOutput `json:"outputs"`
}

type wireBatchCapabilities struct {
	APIVersion         string `json:"api_version"`
	Draft              string `json:"draft"`
	Protocol           string `json:"protocol"`
	OriginalCurrent    bool   `json:"original_current"`
	FullFanout         bool   `json:"full_fanout"`
	ControlledVia      bool   `json:"controlled_via"`
	MaxCopies          int    `json:"max_copies"`
	MaxControlledHops  int    `json:"max_controlled_hops"`
	MaxAggregate       int64  `json:"max_aggregate_message_bytes"`
	MaxRequest         int64  `json:"max_request_bytes"`
	MaxResponse        int64  `json:"max_response_bytes"`
	MaxHeaderFields    int    `json:"max_header_fields"`
	ExternalNullSender bool   `json:"external_null_sender"`
}

// BatchCapabilities reads the bounds the deployment enforces for batch
// revision; the daemon answers only when it is ready. A client reads them
// instead of pinning constants (dkim2d "Complete fanout revision").
func (c *Client) BatchCapabilities(ctx context.Context) (BatchLimits, error) {
	status, _, body, err := c.send(ctx, RouteBatch, http.MethodGet, routes[RouteBatch].path+"/capabilities", nil)
	if err != nil {
		return BatchLimits{}, err
	}

	var w wireBatchCapabilities
	if status != http.StatusOK || strictDecode(body, &w) != nil {
		return BatchLimits{}, ErrContract
	}

	if w.APIVersion != apiVersion || w.Draft != Draft || w.Protocol != "batch_revision_v1" || !w.OriginalCurrent || !w.FullFanout ||
		w.MaxCopies != MaxBatchCopies || w.MaxHeaderFields != maxBatchFields || w.ExternalNullSender ||
		w.MaxAggregate < 1 || w.MaxRequest < 1 {
		return BatchLimits{}, ErrContract
	}

	return BatchLimits{MaxAggregate: w.MaxAggregate, MaxRequest: w.MaxRequest}, nil
}

// ReviseBatch revises the external copies of one complete fan-out in
// one call: original is the message as received with its received
// envelope in, copies every actual copy, local ones included. All
// external copies are signed together, or none is. The answer is bound
// to the plan, the original and each copy's bytes; fields that do not
// rebuild the copy the daemon names are an invalid answer.
func (c *Client) ReviseBatch(ctx context.Context, original []byte, in Envelope, copies []Copy, limits BatchLimits) (BatchResult, error) {
	req, external, err := batchRequest(original, in, copies, limits)
	if err != nil {
		return BatchResult{}, err
	}

	body, err := batchBody(req, limits.MaxRequest)
	if err != nil {
		return BatchResult{}, err
	}

	status, _, answer, err := c.send(ctx, RouteBatch, http.MethodPost, routes[RouteBatch].path, body)
	if err != nil {
		return BatchResult{}, err
	}

	var w wireBatchResponse
	if status != http.StatusOK || strictDecode(answer, &w) != nil {
		return BatchResult{}, ErrContract
	}

	return batchAnswer(w, req, original, external)
}

// batchAnswer checks an answer against the request: the plan, the
// original, a coherent result, and on an accepted pass one output per
// external copy in request order; a refusal carries none.
func batchAnswer(w wireBatchResponse, req wireBatchRequest, original []byte, external []Copy) (BatchResult, error) {
	if w.APIVersion != apiVersion || w.Draft != Draft || w.Binding != req.Binding || w.OriginalSHA256 != digest(original) || !coherent(w.Result, w.Disposition) ||
		w.Disposition == "continue" {
		return BatchResult{}, ErrContract
	}

	out := BatchResult{Result: w.Result, Disposition: w.Disposition, Fields: map[string][]byte{}}
	if !out.Accepted() {
		if len(w.Outputs) != 0 {
			return BatchResult{}, ErrContract
		}

		return out, nil
	}

	if len(w.Outputs) != len(external) {
		return BatchResult{}, ErrContract
	}

	for i, o := range w.Outputs {
		cp := external[i]

		fields, err := batchFields(o, cp)
		if err != nil {
			return BatchResult{}, err
		}

		out.Fields[cp.ID] = fields
	}

	return out, nil
}

// messageSlot is a message in the request skeleton, before its bytes.
const messageSlot = `"raw_rfc5322_base64":""`

// batchBody encodes the request into one buffer of its exact size: the
// skeleton without message bytes, with each message's base64 written
// into its slot. A request over max is refused before any message is
// encoded. json.Marshal of the whole request would hold the encoded
// messages twice.
func batchBody(req wireBatchRequest, maxBody int64) ([]byte, error) {
	msgs := [][]byte{req.Original.Message.Raw}
	req.Original.Message.Raw = []byte{}

	req.Copies = slices.Clone(req.Copies)
	for i := range req.Copies {
		msgs = append(msgs, req.Copies[i].Message.Raw)
		req.Copies[i].Message.Raw = []byte{}
	}

	skeleton, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	if bytes.Count(skeleton, []byte(messageSlot)) != len(msgs) {
		return nil, fmt.Errorf("%w: batch request skeleton", ErrContract)
	}

	size := int64(len(skeleton))
	for _, m := range msgs {
		size += int64(base64.StdEncoding.EncodedLen(len(m)))
	}

	if size > maxBody {
		return nil, fmt.Errorf("%w: batch request over the advertised bound", ErrTooLarge)
	}

	body := make([]byte, 0, size)
	rest := skeleton

	for _, m := range msgs {
		at := bytes.Index(rest, []byte(messageSlot)) + len(messageSlot) - 1
		body = append(body, rest[:at]...)
		body = base64.StdEncoding.AppendEncode(body, m)
		rest = rest[at:]
	}

	return append(body, rest...), nil
}

// batchRequest checks the plan and builds the request; it returns the
// external copies in request order.
func batchRequest(original []byte, in Envelope, copies []Copy, limits BatchLimits) (wireBatchRequest, []Copy, error) {
	bad := func(what string) error { return fmt.Errorf("dkim2: batch plan: %s", what) }

	inc, err := in.wire()
	if err != nil {
		return wireBatchRequest{}, nil, err
	}

	if len(copies) == 0 || len(copies) > MaxBatchCopies {
		return wireBatchRequest{}, nil, bad("copy count outside the daemon's limits")
	}

	req := wireBatchRequest{APIVersion: apiVersion, Draft: Draft, Original: wireBatchOriginal{Message: wireMessage{Raw: original, Fidelity: rawFidelity}, SMTP: inc}}
	seen := map[string]bool{}
	aggregate := int64(len(original))

	var external []Copy

	for _, cp := range copies {
		smtp, err := cp.Out.wire()
		if err != nil {
			return wireBatchRequest{}, nil, err
		}

		if !copyID.MatchString(cp.ID) || seen[cp.ID] || len(cp.Out.RcptTo) != 1 {
			return wireBatchRequest{}, nil, bad("copy identity or recipient")
		}

		seen[cp.ID] = true
		aggregate += int64(len(cp.Message))
		w := wireBatchCopy{ID: cp.ID, Delivery: "local", Message: wireMessage{Raw: cp.Message, Fidelity: rawFidelity}, SMTP: smtp}

		if !cp.Local {
			if cp.Out.MailFrom == "" || cp.Tenant == "" || cp.Domain == "" {
				return wireBatchRequest{}, nil, bad("external copy without a reverse-path or signing context")
			}

			w.Delivery, w.Context = "external", &wireContext{Tenant: cp.Tenant, Domain: cp.Domain}
			external = append(external, cp)
		}

		req.Copies = append(req.Copies, w)
	}

	if len(external) == 0 {
		return wireBatchRequest{}, nil, bad("no external copy")
	}

	if aggregate > limits.MaxAggregate {
		return wireBatchRequest{}, nil, fmt.Errorf("%w: batch over the advertised aggregate", ErrTooLarge)
	}

	req.Binding = binding(req)

	return req, external, nil
}

// binding is the caller-owned SHA-256 of the plan: the request with each
// message replaced by its digest.
func binding(req wireBatchRequest) string {
	type plan struct {
		Original string          `json:"original"`
		SMTP     wireSMTP        `json:"smtp"`
		Copies   []wireBatchCopy `json:"copies"`
	}

	p := plan{Original: digest(req.Original.Message.Raw), SMTP: req.Original.SMTP}
	for _, cp := range req.Copies {
		cp.Message = wireMessage{Raw: []byte(digest(cp.Message.Raw)), Fidelity: cp.Message.Fidelity}
		p.Copies = append(p.Copies, cp)
	}

	b, _ := json.Marshal(p)

	return digest(b)
}

// digest is the lower-case hex SHA-256 of b.
func digest(b []byte) string {
	sum := sha256.Sum256(b)

	return hex.EncodeToString(sum[:])
}

// batchFields checks one external output against its copy: the ID in
// request order, the copy's digest, insertion at the top, at most three
// complete Message-Instance or DKIM2-Signature fields, and the rebuilt
// copy's digest.
func batchFields(o wireBatchOutput, cp Copy) ([]byte, error) {
	if o.ID != cp.ID || o.CurrentSHA256 != digest(cp.Message) || o.InsertionOffset != 0 || len(o.Fields) == 0 || len(o.Fields) > maxBatchFields {
		return nil, ErrContract
	}

	var b bytes.Buffer

	for i, f := range o.Fields {
		name, ok := completeField(f)
		if !ok || name == "message-instance" && i != 0 {
			return nil, ErrContract
		}

		b.Write(f)
	}

	// A Message-Instance stands only directly before a signature.
	if name, _ := completeField(o.Fields[len(o.Fields)-1]); name != "dkim2-signature" {
		return nil, ErrContract
	}

	sum := sha256.New()
	sum.Write(b.Bytes())
	sum.Write(cp.Message)

	if hex.EncodeToString(sum.Sum(nil)) != o.ResultSHA256 {
		return nil, ErrContract
	}

	return b.Bytes(), nil
}

// completeField checks one complete generated field: a Message-Instance
// or DKIM2-Signature name, CRLF line ends with folding only before WSP,
// no other control characters, physical lines within 998 octets and a
// terminal CRLF. It returns the lower-case name.
func completeField(f []byte) (string, bool) {
	s := string(f)
	if !strings.HasSuffix(s, "\r\n") {
		return "", false
	}

	name, _, ok := strings.Cut(s, ":")
	name = strings.ToLower(name)

	if !ok || name != "message-instance" && name != "dkim2-signature" {
		return "", false
	}

	lines := strings.Split(strings.TrimSuffix(s, "\r\n"), "\r\n")
	for i, line := range lines {
		if len(line) > maxLine || !printable(line) || i > 0 && (line == "" || line[0] != ' ' && line[0] != '\t') {
			return "", false
		}
	}

	return name, true
}
