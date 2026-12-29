package receive

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/cleanupwire"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/internal/nauthilus"
	"github.com/croessner/switchpost/internal/relay"
	"github.com/croessner/switchpost/internal/relay/relayv1"
	"github.com/croessner/switchpost/internal/relay/submissionv1"
	"github.com/croessner/switchpost/smtp"
)

// The native submission service takes messages of a JMAP service's users
// (M17.1). A submission is an ordinary transaction of a session on the listener
// "jmap", logged in as the user the service names: the same mail, relay,
// recipient, content and quota rules decide it. The service's certificate takes
// the place of connect, HELO and AUTH.

// submitClaim is queue.SubmissionClaim, which the store applies as well; the
// receive role does not link the queue.
const submitClaim = 7 * 24 * time.Hour

// submitSettle is how long beyond queue.handoff_timeout a publication may take
// that nobody waits for any more; tests shorten it.
var submitSettle = clarifyWindow

// submitAccess is what a generation decides about native submissions.
type submitAccess struct {
	submitters *relay.Registry
	submitTLS  *tls.Config
}

func newSubmitAccess(ic config.Instance, profiles map[string]config.TLSProfile) (submitAccess, error) {
	j := ic.JMAPSubmit
	if !j.Enabled {
		return submitAccess{}, nil
	}

	tc, err := grpcTLS(profiles[string(j.TLSProfile)])
	if err != nil {
		return submitAccess{}, fmt.Errorf("jmap.submit: %w", err)
	}

	services := map[string]*relay.Service{}
	for id, p := range j.Producers() {
		services[id] = &relay.Service{ID: id, Methods: []string{relay.MethodMTLS}, Permissions: []string{relay.PermSubmit}, DNSSANs: []string{p.AuthorizedSAN}, OwnJobs: id != j.ServiceID}
	}

	return submitAccess{submitTLS: tc, submitters: &relay.Registry{
		Methods: []string{relay.MethodMTLS}, ClientCAs: tc.ClientCAs, Now: time.Now,
		Services: services,
	}}, nil
}

// serveSubmit opens the native submission service, if the instance has one, and
// returns the call that ends it after the running submissions.
func (r *role) serveSubmit(wg *sync.WaitGroup) (func(), error) {
	j := r.o.Config.JMAPSubmit
	if !j.Enabled {
		return func() {}, nil
	}

	srv := relay.NewSubmitServer(relay.SubmitConfig{
		Instance: r.o.Instance, MaxActive: int(j.MaxActive), Claim: submitClaim, Total: relayTotal, Now: time.Now, Log: r.o.Log,
		Pin: r.pinSubmit, Find: r.findSubmission, OnSubmit: r.tel.submitted,
	})

	stop, err := r.serveGRPC(wg, config.JMAPListener, j.Listen, int(j.MaxActive), func(g *generation) *tls.Config { return g.submitTLS }, func(s *grpc.Server) {
		submissionv1.RegisterSubmissionServiceServer(s, srv)
	})
	if err != nil {
		return nil, fmt.Errorf("jmap.submit: %w", err)
	}

	return stop, nil
}

// pinSubmit gives an RPC the active generation until its end.
func (r *role) pinSubmit() relay.SubmitGeneration {
	g := r.gens.acquire()
	j := g.cfg.JMAPSubmit

	return relay.SubmitGeneration{
		Registry: g.submitters, Release: func() { r.gens.release(g) },
		Open:   func(ctx context.Context, svc *relay.Service) relay.Submission { return r.openSubmit(ctx, g, svc) },
		Retain: j.ReplayWindow.Std(), Idle: j.Timeout.Std(), Settle: g.cfg.HandoffTimeout.Std() + submitSettle,
		MaxBytes: g.cfg.Limits.MaxMessageBytes, MaxRecipients: int(g.cfg.Limits.MaxAcceptedRecipients), MaxLine: int(g.cfg.Limits.MaxDataLineBytes),
	}
}

// findTime bounds the question for a submission's record.
const findTime = 15 * time.Second

var errNoRecordAnswer = errors.New("cleanup did not answer for the submission")

// findSubmission asks the queue manager, through cleanup, for a submission's
// record.
func (r *role) findSubmission(ctx context.Context, q queuewire.SubmissionQuery) (*queuewire.SubmissionRecord, error) {
	g := r.gens.acquire()
	defer r.gens.release(g)

	c, err := dialCleanup(ctx, g.p)
	if err != nil {
		return nil, err
	}

	defer func() { _ = c.Close() }()

	if err := errors.Join(c.SetDeadline(time.Now().Add(findTime)), c.WriteMessage(cleanupwire.OpSubmission, q), c.Flush()); err != nil {
		return nil, err
	}

	m, err := c.ReadMessage()
	if err != nil {
		return nil, err
	}

	if m.Op == cleanupwire.OpSubmissionRecord {
		var rec queuewire.SubmissionRecord

		return &rec, ipc.DecodeBody(m, &rec)
	}

	var e cleanupwire.Error
	if m.Op == cleanupwire.OpError && ipc.DecodeBody(m, &e) == nil && e.Code == cleanupwire.CodeUnknown {
		return nil, nil //nolint:nilnil // no record is no failure
	}

	return nil, errNoRecordAnswer
}

// grpcSession is a session for the message of an authenticated service.
func (r *role) grpcSession(ctx context.Context, g *generation, listener, ingress string) *session {
	client := ""

	var remote netip.Addr

	p, ok := peer.FromContext(ctx)
	if ok {
		if ap, err := netip.ParseAddrPort(p.Addr.String()); err == nil {
			remote = ap.Addr().Unmap()
			client = remote.String()
		}
	}

	s := newSession(g.p, client, false)
	s.fixed, s.tel, s.peer = g, r.tel, remote
	s.listener, s.ingress = listener, ingress
	s.srsModes, s.srsBindings = g.srsModes, g.srsBindings
	s.protocol = cleanupwire.ProtocolHandoff
	s.journal = r.journals.start(manage.SessionRecord{Session: s.sid, Listener: s.listener, Client: client})

	if ok {
		if info, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			s.tls = &cleanupwire.TLS{Version: tls.VersionName(info.State.Version), Cipher: tls.CipherSuiteName(info.State.CipherSuite)}
		}
	}

	return s
}

func (r *role) openSubmit(ctx context.Context, g *generation, svc *relay.Service) relay.Submission {
	s := r.grpcSession(ctx, g, config.JMAPListener, cleanupwire.IngressJMAP)
	s.auth = &sessionAuth{svc: g.auth, listener: s.listener, service: svc.ID, domains: g.cfg.JMAPSubmit.Producers()[svc.ID].AccountDomains, facts: nauthilus.Facts{SessionID: s.sid, ClientIP: s.client}}
	// The service's own address is no business of the recipients, and no blind
	// copy leaves in the header section (RFC 8621 §7.5).
	s.hideClient, s.removeBcc = true, true

	return &submitSession{handoffSession{s: s}}
}

// submitSession is one native submission as a transaction.
type submitSession struct{ handoffSession }

var (
	replyUnknownUser = smtp.Reply{Code: 535, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 8}, Lines: []string{"The account may not submit"}}
	replyUserLater   = smtp.Reply{Code: 454, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7}, Lines: []string{"The account could not be checked"}}
)

// Admit logs the user in and runs MAIL, RCPT and the submission.jmap calls.
func (h *submitSession) Admit(ctx context.Context, b *submissionv1.Begin, id *queuewire.Submission) (smtp.Reply, []smtp.Reply) {
	if rp := h.s.delegate(ctx, b.GetJob().GetAccount()); rp.Code != 0 {
		return rp, nil
	}

	h.s.submission = id

	in := &relayv1.Begin{
		SourceInstance: h.s.auth.service, ReversePath: b.GetReversePath(), Ret: b.GetRet(), Envid: b.GetEnvid(),
		EightBit: b.GetEightBit(), Smtputf8: b.GetSmtputf8(), RequireTls: b.GetRequireTls(), Size: b.GetLength(),
	}

	for i, r := range b.GetRecipients() {
		in.Recipients = append(in.Recipients, &relayv1.Recipient{Id: strconv.Itoa(i), Address: r.GetAddress(), Notify: r.GetNotify(), Orcpt: r.GetOrcpt()})
	}

	out := h.handoffSession.Admit(ctx, in)

	for _, rp := range out {
		if rp.Code/100 != 2 {
			return smtp.Reply{}, out
		}
	}

	if h.s.p.Rules.hasCalls("submission.jmap") && h.s.p.Rules.callGate(ctx, "submission.jmap", h.s.facts(), extRequest{stage: "jmap"}) == "defer" {
		return replyDataDefer, nil
	}

	return smtp.Reply{}, out
}

// Content runs DATA as for a handoff.
func (h *submitSession) Content(ctx context.Context, body io.Reader) relay.SubmitResult {
	rp, qid, known := h.handoffSession.Content(ctx, body)

	return relay.SubmitResult{Reply: rp, QueueID: qid, Known: known, Replayed: h.s.replayed, Stale: h.s.stale}
}

// delegate logs in the user an authenticated service submits for, resolved with
// Nauthilus as a proxy login is.
func (s *session) delegate(ctx context.Context, user string) smtp.Reply {
	a := s.auth

	v := nauthilus.Verdict{Result: nauthilus.Invalid, Cause: nauthilus.CauseAuthzIDMismatch}

	if a.permitted(user) {
		ctx, cancel := context.WithTimeout(ctx, a.svc.timeout)
		defer cancel()

		f := a.facts
		f.Method, f.Attempt = "plain", 1
		f.TLSProtocol, f.TLSCipher, _ = s.tlsFacts()
		f.ClientVerify = "SUCCESS"
		v = a.svc.password.Lookup(ctx, user, f)
	}

	s.tel.authChecked(a.listener, "DELEGATED", v.Result)
	s.journal.login("DELEGATED", v)

	if v.Result == nauthilus.OK {
		a.account, a.mech = v.Account, "DELEGATED"

		return smtp.Reply{}
	}

	a.svc.log.Warn("submission account refused", "session", s.sid, "listener", a.listener, "service", a.service, "cause", v.Cause)

	if v.Result == nauthilus.Invalid {
		return s.soft(phaseMail, replyUnknownUser)
	}

	return replyUserLater
}

// submitted counts a finished native submission by its result.
func (t *Telemetry) submitted(result string, took time.Duration) {
	if t == nil {
		return
	}

	t.submits.Inc(result)
	t.submitTime.Observe(took.Seconds(), result)
}
