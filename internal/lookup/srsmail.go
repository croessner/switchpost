package lookup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/croessner/switchpost/smtp"
)

// SRSReturnMap is the one data set of an srsmail connection: whether an
// SRS address is a return target srsmail issued and still honors.
const SRSReturnMap = "srs_return"

// SRSMailConfig is one `lookup.connections` entry of type srsmail: the
// private API socket of the srsmail forwarding service and the bearer
// token of its return principal.
type SRSMailConfig struct {
	Socket        string
	Token         string
	MaxReply      int
	LookupTimeout time.Duration
}

// SRSMail validates SRS return addresses against srsmail
// (/v1/returns/validate, M6.1): a hit is a cryptographically valid,
// live and issued target; a refused token, binding or authorization is
// a miss, so RCPT rejects a forged or expired address; anything else is
// an error, so RCPT defers.
type SRSMail struct {
	cfg    SRSMailConfig
	client *http.Client
}

// NewSRSMail returns a client; it connects for each lookup.
func NewSRSMail(cfg SRSMailConfig) *SRSMail {
	// A redirection is never followed: it could repeat the request as
	// another or let another endpoint decide the RCPT; it is an error.
	return &SRSMail{cfg: cfg, client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("lookup: srsmail redirection refused")
	}, Transport: &http.Transport{
		Proxy: nil, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer

			return d.DialContext(ctx, "unix", cfg.Socket)
		},
	}}}
}

// Map returns the data set name; only SRSReturnMap exists.
func (s *SRSMail) Map(name string) Map { return srsReturns{s: s, known: name == SRSReturnMap} }

type srsReturns struct {
	s     *SRSMail
	known bool
}

// srsReturnMisses are the refusals that name the address, not the
// service: forged, not issued, expired or bound to another sender.
var srsReturnMisses = []string{"invalid_srs_token", "return_not_authorized", "return_binding_mismatch"}

// Lookup validates key as a return target for the null sender; a hit's
// value is "1", never the target.
func (m srsReturns) Lookup(ctx context.Context, key string) Result {
	if !m.known {
		return Result{Kind: Config, Detail: "srsmail serves only the map " + SRSReturnMap}
	}

	if len(key) < 3 || len(key) > 254 || strings.ContainsAny(key, "\x00\r\n") {
		return Result{Kind: Miss}
	}

	ctx, cancel := context.WithTimeout(ctx, m.s.cfg.LookupTimeout)
	defer cancel()

	raw, _ := json.Marshal(map[string]string{"mail_from": "", "recipient": key})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://srsmail/v1/returns/validate", bytes.NewReader(raw))
	if err != nil {
		return Result{Kind: Config, Detail: "srsmail request"}
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+m.s.cfg.Token)

	resp, err := m.s.client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return Result{Kind: Timeout, Detail: "srsmail"}
		}

		return Result{Kind: Unavailable, Detail: "srsmail unreachable"}
	}
	defer resp.Body.Close()

	var reply struct {
		Status    string `json:"status"`
		Code      string `json:"code"`
		Recipient string `json:"recipient"`
	}

	// The whole reply within the limit, and one JSON object: trailing
	// or cut data is a contract error, never a hit.
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(m.s.cfg.MaxReply)+1))
	if err != nil || len(body) > m.s.cfg.MaxReply || json.Unmarshal(body, &reply) != nil || !UniqueObject(body) {
		return Result{Kind: Contract, Detail: "srsmail reply"}
	}

	// A validation names no status or code at all, not even an empty
	// or null one.
	if resp.StatusCode == http.StatusOK && StatusFields(body) {
		return Result{Kind: Contract, Detail: "srsmail return with an error status"}
	}

	if detail := srsReturnContradiction(resp.StatusCode, reply.Status, reply.Code, reply.Recipient); detail != "" {
		return Result{Kind: Contract, Detail: detail}
	}

	return srsReturnResult(resp.StatusCode, reply.Code, reply.Recipient)
}

// srsReturnContradiction names a reply whose fields contradict its HTTP
// status, or is empty.
func srsReturnContradiction(status int, replyStatus, code, target string) string {
	switch {
	case status == http.StatusOK && (replyStatus != "" || code != ""):
		// A validation carries only the target and its times; a status
		// or code beside it contradicts the success.
		return "srsmail return with an error status"
	case status != http.StatusOK && (replyStatus != "error" || target != ""):
		// Only an error Result is a refusal: one that also names a
		// target or another status could be a miss read wrongly.
		return "srsmail refusal without its error status"
	}

	return ""
}

// srsReturnResult maps the API's answer like srsmail's own return map:
// only a policy refusal (403) that names the address is a miss, every other refusal
// an error. Its codes are fixed keys; the detail never carries the
// address.
func srsReturnResult(status int, code, target string) Result {
	switch {
	case status == http.StatusOK && SRSTarget(target):
		return Result{Kind: Hit, Value: []byte("1")}
	case status == http.StatusOK:
		// No mailbox, or none a bounce could reach: RCPT defers rather
		// than accept a return that cannot be delivered.
		return Result{Kind: Contract, Detail: "srsmail return without a usable target"}
	case status == http.StatusUnauthorized:
		return Result{Kind: Permission, Detail: "srsmail refused the return token"}
	case status == http.StatusForbidden && slices.Contains(srsReturnMisses, code):
		// srsmail refuses an address it never issued, or no longer
		// returns, as a policy refusal; the same code with another
		// status is a failure, never a miss.
		return Result{Kind: Miss}
	case status == http.StatusBadRequest:
		return Result{Kind: Contract, Detail: "srsmail refused the request"}
	}

	return Result{Kind: Unavailable, Detail: "srsmail " + http.StatusText(status)}
}

// SRSTarget reports a usable issued target: a mailbox by the RCPT path
// grammar (RFC 5321 §4.1.2) within the address limit.
func SRSTarget(v string) bool {
	if len(v) > 256 || !utf8.ValidString(v) {
		return false
	}

	_, err := smtp.ParseMailbox(v)

	return err == nil
}
