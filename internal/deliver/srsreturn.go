package deliver

import (
	"bytes"
	"context"
	"net/http"
	"strings"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/lookup"
)

// srsmail return reasons: fixed diagnostic keys.
const (
	reasonSRSSender  = "srsmail.sender"
	reasonSRSExpired = "srsmail.expired"
	reasonSRSTLS     = "srsmail.requiretls"
)

// srsReturnMisses are srsmail's refusals that name the return address:
// forged, not issued, expired or bound to another sender.
var srsReturnMisses = map[string]bool{"invalid_srs_token": true, "return_not_authorized": true, "return_binding_mismatch": true}

// srsReturn is the ReturnDelivery of one recipient (/v1/returns/deliver).
type srsReturn struct {
	ID              string        `json:"id"`
	Generation      string        `json:"generation"`
	NativeID        string        `json:"native_id"`
	MailFrom        string        `json:"mail_from"`
	Recipient       string        `json:"recipient"`
	Route           string        `json:"route"`
	OriginalMessage []byte        `json:"original_message"`
	Message         []byte        `json:"message"`
	Attributes      srsAttributes `json:"attributes"`
	DSN             srsRecipient  `json:"dsn"`
}

// viaSRSReturn hands each recipient, an SRS address srsmail issued, to
// srsmail, which decodes it and returns the bounce to the original
// sender (M6.1, the MX side of forwarding). Only the null sender
// returns. The queue keeps the message as received after the Milter
// stage: it goes as the original, and as the current message unless an
// outbound.transmit script edited this attempt's copy.
func (a *run) viaSRSReturn(ctx context.Context, s *SRSMail, queued, content []byte, sendIdx []int, results []queuewire.Result, release func()) []queuewire.Result {
	// release holds the working set an edited copy reserved.
	if release != nil {
		defer release()
	}

	if a.l.From != "" {
		// srsmail returns bounces only; anything else to its addresses
		// is no return (RCPT should already have refused it).
		for _, k := range sendIdx {
			results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 550, "5.7.1", reasonSRSSender
		}

		return results
	}

	if a.l.RequireTLS {
		// srsmail's return delivery carries no TLS requirement, so it
		// cannot promise one (RFC 8689 §4.2.1): fail rather than send
		// without it.
		for _, k := range sendIdx {
			results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 550, "5.7.30", reasonSRSTLS
		}

		return results
	}

	if release == nil {
		r, ok := a.srsFits(ctx, s, content, queued, sendIdx, results)
		if !ok {
			return results
		}
		defer r()
	}

	plan := a.srsPlan(content, "")
	plan.original = a.srsPlan(queued, "").message
	// Classic delivery needs the proven absence of DKIM2 fields
	// (ARCHITECTURE "Protect the return path"): none in the message as
	// received, before a Milter, hook or rule changed it, none queued and
	// none in this copy.
	classic := s.ClassicLocal != "" && !a.l.DKIM2 && !dkim2Fields(plan.original) && !dkim2Fields(plan.message)

	for _, k := range sendIdx {
		if ctx.Err() != nil {
			results[k].Outcome, results[k].Reason = queuewire.OutcomeDeferred, reasonSRSSkipped

			continue
		}

		a.srsReturnOne(ctx, s, plan, classic, k, &results[k])
	}

	return results
}

// srsReturnOne returns the bounce of recipient k. The ID and
// generation derive from this instance, the queue ID and the
// recipient, so a retry is the same return and srsmail never sends it
// twice.
func (a *run) srsReturnOne(ctx context.Context, s *SRSMail, plan srsPlan, classic bool, k int, res *queuewire.Result) {
	r := a.l.Recipients[k]

	route, ok := a.srsReturnRoute(ctx, s, classic, r.Address, res)
	if !ok {
		return
	}

	id := "sp-" + a.srsDerive("switchpost-srsmail-return", k)[:40]
	in := srsReturn{
		ID: id, Generation: "sp-" + a.srsDerive("switchpost-srsmail-return-generation", k), NativeID: srsNativeID(a.l.QueueID, id),
		Recipient: r.Address, Route: route, OriginalMessage: plan.original, Message: plan.message, Attributes: plan.attrs, DSN: srsRecipientDSN(r),
	}

	if _, ok := srsORCPT(r.ORCPT); !ok {
		res.Outcome, res.Code, res.Enhanced, res.Reason = queuewire.OutcomeFailed, 554, "5.3.3", reasonSRSORCPT

		return
	}

	if !a.srsHandoff(ctx, k, res) {
		return
	}

	reply, err := s.call(ctx, "/v1/returns/deliver", in)
	if srsLost(err, res) || a.srsReturnFailed(err, reply, res) {
		return
	}

	if reply.Status != "accepted" {
		// As for a redirect: never proof that srsmail did not take it.
		res.Outcome, res.Reason = queuewire.OutcomeUncertain, reasonSRSUnconfirmed

		return
	}

	res.Outcome, res.Code, res.Enhanced, res.DSN = queuewire.OutcomeRelayed, 250, "2.0.0", true
}

// srsReturnRoute is srsmail's route for the return to address: the
// classic local route when it may take it and the issued target is in
// a local domain, which srsmail's validation names; else the primary.
func (a *run) srsReturnRoute(ctx context.Context, s *SRSMail, classic bool, address string, res *queuewire.Result) (string, bool) {
	if !classic {
		return s.Route, true
	}

	reply, err := s.call(ctx, "/v1/returns/validate", map[string]string{"mail_from": "", "recipient": address})

	// Validation hands nothing over: an address srsmail no longer
	// honors fails as at RCPT, any other refusal, failed call or answer
	// other than 200 defers, never uncertain and never a final failure.
	switch {
	case err == nil && reply.Kind == "policy" && srsReturnMisses[reply.Code]:
		res.Outcome, res.Code, res.Enhanced, res.Reason = queuewire.OutcomeFailed, 550, "5.1.1", reasonSRSExpired

		return "", false
	case err != nil || reply.HTTP != http.StatusOK:
		res.Outcome, res.Reason = queuewire.OutcomeDeferred, reasonSRSTemporary

		return "", false
	}

	// The same mailbox check as at RCPT: a malformed target defers
	// before any handoff, never choosing a route.
	at := strings.LastIndexByte(reply.Recipient, '@')
	if !lookup.SRSTarget(reply.Recipient) {
		res.Outcome, res.Reason = queuewire.OutcomeDeferred, reasonSRSTemporary

		return "", false
	}

	if s.Local[config.DomainKey(reply.Recipient[at+1:])] {
		return s.ClassicLocal, true
	}

	return s.Route, true
}

// srsReturnFailed maps a failed return call: an address srsmail no
// longer honors fails, as RCPT would have refused it; the rest as for
// a redirect.
func (a *run) srsReturnFailed(err error, r srsReply, res *queuewire.Result) bool {
	if err == nil && r.Kind == "policy" && srsReturnMisses[r.Code] {
		res.Outcome, res.Code, res.Enhanced, res.Reason = queuewire.OutcomeFailed, 550, "5.1.1", reasonSRSExpired

		return true
	}

	if err == nil && r.Kind == "conflict" && r.Code == "return_context_retired" {
		res.Outcome, res.Reason = queuewire.OutcomeUncertain, reasonSRSRetired

		return true
	}

	return a.srsFailed(err, r, res)
}

// dkim2Fields reports a DKIM2-Signature or Message-Instance field in
// the header section, the fields whose presence makes srsmail propagate
// a return through its DKIM2 peer. The header section ends where
// cleanup ends it (fieldNames).
func dkim2Fields(message []byte) bool {
	for n := range fieldNames(message) {
		if bytes.EqualFold(n, []byte("DKIM2-Signature")) || bytes.EqualFold(n, []byte("Message-Instance")) {
			return true
		}
	}

	return false
}
