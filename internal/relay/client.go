package relay

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/relay/relayv1"
	"github.com/croessner/switchpost/smtp"
)

// ClientConfig is one relay host.
type ClientConfig struct {
	Endpoint string
	// TLS verifies the host's name and chain; with mTLS it presents the
	// service's certificate.
	TLS     *tls.Config
	Method  string
	Service string
	Secret  string
	// Token returns a current access token (oauth2).
	Token func(ctx context.Context) (string, error)
	// Timeout is the deadline of one RPC, Idle closes a channel without an
	// active one.
	Timeout, Idle time.Duration
	// PingEvery and PingTimeout are the optional keepalive, PingIdle also
	// without an active RPC; zero sends none.
	PingEvery, PingTimeout time.Duration
	PingIdle               bool
	// Window and MaxCalls bound the RPCs started in any sliding window,
	// retries of the queue included; zero sets no bound.
	Window   time.Duration
	MaxCalls int
	// Calls holds the started RPCs; clients that replace each other at a
	// reload share one, so a reload opens no new window.
	Calls *Calls
	Now   func() time.Time
	// Dial connects to a resolved address; nil uses the system's dialer.
	Dial func(ctx context.Context, address string) (net.Conn, error)
}

// Client hands messages to one relay host over a shared channel, which
// opens with the first handoff.
type Client struct {
	cfg  ClientConfig
	conn *grpc.ClientConn
	api  relayv1.RelayServiceClient
}

// MaxWindow is the longest ClientConfig.Window.
const MaxWindow = time.Hour

// Calls are the RPCs started to one relay host in the last MaxWindow, in order.
type Calls struct {
	mu sync.Mutex
	at []time.Time
}

// ChunkSize is the content of one stream part.
const ChunkSize = 64 << 10

// NewClient returns a client; nothing connects yet.
func NewClient(c ClientConfig) (*Client, error) {
	if c.TLS == nil || c.TLS.ServerName == "" || c.TLS.InsecureSkipVerify {
		return nil, errors.New("relay: the host's certificate must be verified")
	}

	if c.Now == nil {
		c.Now = time.Now
	}

	if c.Calls == nil {
		c.Calls = &Calls{}
	}

	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(credentials.NewTLS(c.TLS.Clone())),
		grpc.WithIdleTimeout(c.Idle),
		grpc.WithUserAgent("switchpost"),
		// The queue alone decides about another attempt: the library never
		// repeats an RPC, and no resolver changes that.
		grpc.WithDisableRetry(), grpc.WithDisableServiceConfig(), grpc.WithNoProxy(),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(4 << 20)),
	}

	if c.Dial != nil {
		opts = append(opts, grpc.WithContextDialer(c.Dial))
	}

	if c.PingEvery > 0 {
		opts = append(opts, grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: c.PingEvery, Timeout: c.PingTimeout, PermitWithoutStream: c.PingIdle}))
	}

	conn, err := grpc.NewClient("dns:///"+c.Endpoint, opts...)
	if err != nil {
		return nil, err
	}

	return &Client{cfg: c, conn: conn, api: relayv1.NewRelayServiceClient(conn)}, nil
}

// Close ends the channel and every RPC on it.
func (c *Client) Close() { _ = c.conn.Close() }

// State is the channel's state, for diagnostics and tests.
func (c *Client) State() connectivity.State { return c.conn.GetState() }

// ErrCallLimit reports a handoff the call window has no room for now; no
// RPC was started. Next is when one fits.
type ErrCallLimit struct{ Next time.Time }

func (e *ErrCallLimit) Error() string { return "relay: call window full" }

// start counts an RPC in the call window.
func (c *Client) start() error {
	if c.cfg.MaxCalls <= 0 || c.cfg.Window <= 0 {
		return nil
	}

	l := c.cfg.Calls

	l.mu.Lock()
	defer l.mu.Unlock()

	now := c.cfg.Now()
	// Kept for the longest window there is: a reload may widen this one.
	l.at = slices.DeleteFunc(l.at, func(t time.Time) bool { return !t.After(now.Add(-MaxWindow)) })

	first, _ := slices.BinarySearchFunc(l.at, now.Add(-c.cfg.Window), func(t, start time.Time) int {
		if t.After(start) {
			return 1
		}

		return -1
	})

	if within := l.at[first:]; len(within) >= c.cfg.MaxCalls {
		// Room comes when all but MaxCalls-1 of them have left the window.
		return &ErrCallLimit{Next: within[len(within)-c.cfg.MaxCalls].Add(c.cfg.Window)}
	}

	l.at = append(l.at, now)

	return nil
}

// credentials adds the service login to an RPC's metadata.
func (c *Client) credentials(ctx context.Context) (context.Context, error) {
	switch c.cfg.Method {
	case MethodSecret:
		return metadata.AppendToOutgoingContext(ctx, metaService, c.cfg.Service, metaSecret, c.cfg.Secret), nil
	case MethodOAuth2:
		t, err := c.cfg.Token(ctx)
		if err != nil {
			return nil, err
		}

		return metadata.AppendToOutgoingContext(ctx, metaService, c.cfg.Service, metaBearer, "Bearer "+t), nil
	case MethodMTLS:
		return metadata.AppendToOutgoingContext(ctx, metaService, c.cfg.Service), nil
	}

	return nil, errors.New("relay: unknown authentication method")
}

// Health asks the host whether instance serves.
func (c *Client) Health(ctx context.Context, instance string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()

	ctx, err := c.credentials(ctx)
	if err != nil {
		return false, err
	}

	r, err := c.api.Health(ctx, &relayv1.HealthRequest{DestinationInstance: instance})

	return r.GetServing(), err
}

// ErrLogin reports that no credential for the RPC could be obtained.
var ErrLogin = errors.New("relay: no service credential")

// Handoff runs one attempt and returns its result as an SMTP transaction
// would: per recipient the admission's refusal or the common final reply. A
// result without a final reply after the content was completed is
// uncertain (ARCHITECTURE "Common acceptance semantics for SMTP and gRPC").
// beforeEnd records the handoff risk immediately before End, with the
// indexes of the admitted recipients; its error abandons the handoff.
func (c *Client) Handoff(ctx context.Context, b *relayv1.Begin, body io.Reader, beforeEnd func(admitted []int) error) (smtp.Result, string) {
	res := smtp.Result{Recipients: make([]smtp.RecipientResult, len(b.GetRecipients())), RcptWritten: make([]bool, len(b.GetRecipients()))}

	h := &handoff{c: c, b: b, res: &res}

	if err := c.start(); err != nil {
		h.all(smtp.PhaseGreeting, err)

		return res, ""
	}

	// ctx ends with the lease or the shutdown budget, also while the final
	// reply is awaited: the result is uncertain then, and no RPC outlives the
	// attempt that owns it.
	rctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()

	cctx, err := c.credentials(rctx)
	if err != nil {
		h.all(smtp.PhaseAuth, errors.Join(ErrLogin, err))

		return res, ""
	}

	stream, err := c.api.Handoff(cctx)
	if err != nil {
		h.fail(smtp.PhaseGreeting, err)

		return res, ""
	}

	h.stream = stream

	return res, h.run(body, beforeEnd)
}

// handoff is one running attempt.
type handoff struct {
	c      *Client
	b      *relayv1.Begin
	res    *smtp.Result
	stream grpc.BidiStreamingClient[relayv1.HandoffRequest, relayv1.HandoffResponse]
	open   []int // admitted recipients without a final reply
}

func (h *handoff) run(body io.Reader, beforeEnd func([]int) error) string {
	if err := h.stream.Send(&relayv1.HandoffRequest{Part: &relayv1.HandoffRequest_Begin{Begin: h.b}}); err != nil {
		h.fail(smtp.PhaseMail, h.reason(err))

		return ""
	}

	for i := range h.res.RcptWritten {
		h.res.RcptWritten[i] = true
	}

	m, err := h.stream.Recv()
	if err != nil {
		h.fail(smtp.PhaseMail, err)

		return ""
	}

	if !h.admission(m.GetAdmission()) || len(h.open) == 0 {
		return ""
	}

	if !h.content(body, beforeEnd) {
		return ""
	}

	return h.final()
}

// reason is the server's status behind a broken send.
func (h *handoff) reason(err error) error {
	if !errors.Is(err, io.EOF) {
		return err
	}

	if _, rerr := h.stream.Recv(); rerr != nil {
		return rerr
	}

	return err
}

// admission records the decision of every recipient; each must be answered
// once, or nothing of the answer counts.
func (h *handoff) admission(a *relayv1.Admission) bool {
	at := map[string]int{}
	for i, r := range h.b.GetRecipients() {
		at[r.GetId()] = i
	}

	replies := make([]smtp.Reply, len(h.res.Recipients))
	ok := a != nil && len(a.GetDecisions()) == len(at)

	for _, d := range a.GetDecisions() {
		i, known := at[d.GetId()]

		rp, valid := reply(d.GetReply())
		if !known || !valid || replies[i].Code != 0 {
			ok = false

			break
		}

		replies[i] = rp
	}

	if !ok {
		h.all(smtp.PhaseRcpt, errProtocol)

		return false
	}

	for i, rp := range replies {
		if rp.Code/100 == 2 {
			h.open = append(h.open, i)

			continue
		}

		h.res.Recipients[i] = smtp.RecipientResult{Outcome: refusal(rp), Phase: smtp.PhaseRcpt, Reply: rp}
	}

	return true
}

var errProtocol = errors.New("relay: answer outside the contract")

// content streams the message and End.
func (h *handoff) content(body io.Reader, beforeEnd func([]int) error) bool {
	sum := sha256.New()
	buf := make([]byte, ChunkSize)

	var n uint64

	for {
		k, end, err := fill(body, buf)
		if err != nil {
			// The local source failed or ended early: the stream ends without
			// End, so the receiver keeps nothing.
			h.fail(smtp.PhaseContent, err)

			return false
		}

		if k > 0 {
			_, _ = sum.Write(buf[:k])
			n += uint64(k)

			// The library may keep a sent message: each part has its own
			// octets.
			if serr := h.stream.Send(&relayv1.HandoffRequest{Part: &relayv1.HandoffRequest_Chunk{Chunk: slices.Clone(buf[:k])}}); serr != nil {
				return h.early(serr)
			}
		}

		if end {
			break
		}
	}

	if err := beforeEnd(h.open); err != nil {
		for _, i := range h.open {
			h.res.Recipients[i] = smtp.RecipientResult{Outcome: smtp.OutcomeTemporary, Phase: smtp.PhaseContent, Local: true}
		}

		h.res.Err = err

		return false
	}

	// From here on the receiver may accept the message.
	h.res.Terminated = true

	if err := h.stream.Send(&relayv1.HandoffRequest{Part: &relayv1.HandoffRequest_End{End: &relayv1.End{Length: n, Sha256: sum.Sum(nil)}}}); err != nil {
		return h.early(err)
	}

	_ = h.stream.CloseSend()

	return true
}

// fill reads the next part of the content. Only the reader's own io.EOF is
// its end: any other error, io.ErrUnexpectedEOF of a broken source
// included, is a failure.
func fill(r io.Reader, buf []byte) (n int, end bool, err error) {
	for n < len(buf) {
		k, err := r.Read(buf[n:])
		n += k

		if err == io.EOF { // a wrapped EOF is a broken source
			return n, true, nil
		}

		if err != nil {
			return n, false, err
		}
	}

	return n, false, nil
}

// early handles a stream the receiver ended while content was still sent: a
// final refusal it gave counts.
func (h *handoff) early(err error) bool {
	if errors.Is(err, io.EOF) {
		if m, rerr := h.stream.Recv(); rerr == nil && m.GetFinal() != nil {
			if rp, ok := reply(m.GetFinal().GetReply()); ok && rp.Code/100 != 2 {
				h.decide(rp)

				return false
			}

			err = errProtocol
		} else if rerr != nil {
			err = rerr
		}
	}

	h.fail(smtp.PhaseContent, err)

	return false
}

// final waits for the common reply of all admitted recipients.
func (h *handoff) final() string {
	m, err := h.stream.Recv()
	if err != nil {
		h.fail(smtp.PhaseFinal, err)

		return ""
	}

	rp, ok := reply(m.GetFinal().GetReply())
	if !ok {
		h.fail(smtp.PhaseFinal, errProtocol)

		return ""
	}

	h.decide(rp)

	if rp.Code/100 == 2 && token.MatchString(m.GetFinal().GetQueueId()) {
		return m.GetFinal().GetQueueId()
	}

	return ""
}

func (h *handoff) decide(rp smtp.Reply) {
	o := smtp.OutcomeAccepted
	if rp.Code/100 != 2 {
		o = refusal(rp)
	}

	for _, i := range h.open {
		h.res.Recipients[i] = smtp.RecipientResult{Outcome: o, Phase: smtp.PhaseFinal, Reply: rp}
	}

	h.open = nil
}

// all decides every recipient locally as temporary.
func (h *handoff) all(phase smtp.Phase, err error) {
	h.res.Err = err

	for i := range h.res.Recipients {
		h.res.Recipients[i] = smtp.RecipientResult{Outcome: smtp.OutcomeTemporary, Phase: phase, Local: true}
	}
}

// fail records a broken RPC: before the admission every recipient, after it
// the admitted ones. Once End may have been sent the outcome is uncertain.
func (h *handoff) fail(phase smtp.Phase, err error) {
	h.res.Err = err

	o := smtp.OutcomeTemporary
	if h.res.Terminated {
		o = smtp.OutcomeUncertain
	}

	idx := h.open
	if idx == nil {
		for i := range h.res.Recipients {
			idx = append(idx, i)
		}
	}

	for _, i := range idx {
		h.res.Recipients[i] = smtp.RecipientResult{Outcome: o, Phase: phase}
	}
}

// reply reads an answer of the contract: a code of class 2, 4 or 5 whose
// enhanced code, if any, has the same class.
func reply(r *relayv1.Reply) (smtp.Reply, bool) {
	rp := smtp.Reply{Code: int(r.GetCode()), Lines: []string{text(r.GetText())}}
	if c := rp.Code / 100; rp.Code > 599 || c != 2 && c != 4 && c != 5 {
		return rp, false
	}

	if e := r.GetEnhanced(); e != "" {
		f := strings.Split(e, ".")
		if len(f) != 3 {
			return rp, false
		}

		var v [3]int

		for i, s := range f {
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 || n > 999 {
				return rp, false
			}

			v[i] = n
		}

		if v[0] != rp.Code/100 {
			return rp, false
		}

		rp.Enhanced = smtp.EnhancedCode{Class: v[0], Subject: v[1], Detail: v[2]}
	}

	return rp, true
}

// text bounds a peer's text as a reply line does.
func text(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return -1
		}

		return r
	}, s)

	return s[:min(len(s), 400)]
}

func refusal(rp smtp.Reply) smtp.Outcome {
	if rp.Code/100 == 5 {
		return smtp.OutcomePermanent
	}

	return smtp.OutcomeTemporary
}

// Permanent reports an RPC failure that repeating cannot heal without a
// change of configuration, for the operator's log.
func Permanent(err error) bool {
	switch status.Code(err) {
	case codes.Unauthenticated, codes.PermissionDenied, codes.FailedPrecondition, codes.InvalidArgument, codes.Unimplemented:
		return true
	}

	return errors.Is(err, errProtocol)
}
