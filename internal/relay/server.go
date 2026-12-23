package relay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/relay/relayv1"
	"github.com/croessner/switchpost/smtp"
)

// Features this build knows in Begin.required.
const (
	FeatureDSN        = "dsn"
	FeatureRequireTLS = "require_tls"
	FeatureUTF8       = "smtputf8"
)

var features = []string{FeatureDSN, FeatureRequireTLS, FeatureUTF8}

// Session carries out one handoff under the receiver's own rules, as an
// SMTP transaction does.
type Session interface {
	// Admit decides the transaction and each recipient; the replies are in
	// the order of b.Recipients.
	Admit(ctx context.Context, b *relayv1.Begin) []smtp.Reply
	// Content takes the message for the admitted recipients. known is false
	// when the publication could not be resolved: then no reply is final.
	Content(ctx context.Context, body io.Reader) (rp smtp.Reply, queueID string, known bool)
	// Close ends the handoff, also one without content.
	Close()
}

// ServerConfig configures the receiving side of one instance.
type ServerConfig struct {
	Instance string
	// Pin returns the active configuration generation; an RPC uses the one
	// for its login, its rights, its limits and the whole transaction, and
	// releases it at its end.
	Pin func() Generation
	// Serving reports whether the instance takes mail, for Health.
	Serving func() bool
	// MaxActive bounds the handoffs of all services together; one beyond it
	// is refused at once, never queued.
	MaxActive int
	// Idle bounds the wait for each part of a stream, Total the stream.
	Idle, Total time.Duration
	Log         *slog.Logger
	// OnHandoff counts a finished handoff: its result is admitted, refused,
	// accepted, rejected, unknown, cut or a refusal before the admission.
	OnHandoff func(service, result string, took time.Duration)
}

// Generation is what one configuration generation decides about an RPC.
type Generation struct {
	Registry *Registry
	// Open begins a handoff of an authenticated service.
	Open func(ctx context.Context, s *Service) Session
	// MaxBytes, MaxRecipients and MaxLine bound a message as smtpd.limits do;
	// MaxLine counts the CRLF.
	MaxBytes      int64
	MaxRecipients int
	MaxLine       int
	Release       func()
}

// Server implements the receiving side of the contract.
type Server struct {
	relayv1.UnimplementedRelayServiceServer

	cfg ServerConfig
	door
}

// door admits the RPCs of a service.
type door struct {
	log   *slog.Logger
	slots chan struct{}
	// logins bounds the RPCs whose service is not known yet, and those that
	// only ask.
	logins chan struct{}
}

func newDoor(active int, log *slog.Logger) door {
	return door{log: log, slots: make(chan struct{}, active), logins: make(chan struct{}, active+8)}
}

// enter takes a slot for a message.
func (d *door) enter() bool {
	select {
	case d.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

func (d *door) leave() { <-d.slots }

// loginTime bounds the login of an RPC, the read of an issuer's keys
// included.
const loginTime = 15 * time.Second

// NewServer returns a server for registration with a grpc.Server.
func NewServer(c ServerConfig) *Server {
	return &Server{cfg: c, door: newDoor(c.MaxActive, c.Log)}
}

// login authenticates an RPC and checks its permission.
func (d *door) login(ctx context.Context, r *Registry, perm string) (*Service, error) {
	select {
	case d.logins <- struct{}{}:
		defer func() { <-d.logins }()
	default:
		return nil, status.Error(codes.ResourceExhausted, "too many logins")
	}

	ctx, cancel := context.WithTimeout(ctx, loginTime)
	defer cancel()

	svc, err := r.Authenticate(ctx)
	if err != nil {
		d.log.Warn("relay login refused", "cause", cause(err))

		return nil, status.Error(codes.Unauthenticated, "service not authenticated")
	}

	if !svc.Allows(perm) {
		d.log.Warn("relay request refused", "service", svc.ID, "permission", perm)

		return nil, status.Error(codes.PermissionDenied, "the service lacks the "+perm+" permission")
	}

	return svc, nil
}

// cause is a login failure's local reason without its fixed first line.
func cause(err error) string {
	return strings.ReplaceAll(strings.TrimPrefix(err.Error(), ErrUnauthenticated.Error()+"\n"), "\n", ": ")
}

// Health implements relayv1.RelayServiceServer.
func (s *Server) Health(ctx context.Context, r *relayv1.HealthRequest) (*relayv1.HealthResponse, error) {
	g := s.cfg.Pin()
	defer g.Release()

	if _, err := s.login(ctx, g.Registry, PermHealth); err != nil {
		return nil, err
	}

	return &relayv1.HealthResponse{Serving: r.GetDestinationInstance() == s.cfg.Instance && s.cfg.Serving()}, nil
}

// Handoff implements relayv1.RelayServiceServer.
func (s *Server) Handoff(stream grpc.BidiStreamingServer[relayv1.HandoffRequest, relayv1.HandoffResponse]) error {
	start := time.Now()

	g := s.cfg.Pin()
	defer g.Release()

	svc, err := s.login(stream.Context(), g.Registry, PermSubmit)
	if err != nil {
		return err
	}

	result := "refused"

	defer func() {
		if s.cfg.OnHandoff != nil {
			s.cfg.OnHandoff(svc.ID, result, time.Since(start))
		}
	}()

	if !s.enter() {
		result = "busy"

		return status.Error(codes.ResourceExhausted, "too many active handoffs")
	}

	defer s.leave()

	ctx, cancel := context.WithTimeout(stream.Context(), s.cfg.Total)
	defer cancel()

	in := &parts[*relayv1.HandoffRequest]{ctx: ctx, stream: stream, idle: s.cfg.Idle}

	first, err := in.next()
	if err != nil {
		return err
	}

	b := first.GetBegin()
	if b == nil {
		return status.Error(codes.InvalidArgument, "the stream does not start with begin")
	}

	if err := s.checkBegin(g, svc, b); err != nil {
		s.cfg.Log.Warn("handoff refused", "service", svc.ID, "handoff_id", printable(b.GetHandoffId()), "cause", status.Convert(err).Message())

		return err
	}

	result, err = s.carry(ctx, g, svc, b, in, stream)

	return err
}

// carry runs the admitted stages of one handoff and names its result.
func (s *Server) carry(ctx context.Context, g Generation, svc *Service, b *relayv1.Begin, in *parts[*relayv1.HandoffRequest], out interface {
	Send(*relayv1.HandoffResponse) error
}) (string, error) {
	sess := g.Open(ctx, svc)
	defer sess.Close()

	replies := s.admit(ctx, svc, sess, b)
	adm := &relayv1.Admission{}
	admitted := 0

	for i, rp := range replies {
		if rp.Code/100 == 2 {
			admitted++
		}

		adm.Decisions = append(adm.Decisions, &relayv1.Decision{Id: b.GetRecipients()[i].GetId(), Reply: wireReply(rp)})
	}

	if err := out.Send(&relayv1.HandoffResponse{Part: &relayv1.HandoffResponse_Admission{Admission: adm}}); err != nil {
		return "cut", err
	}

	if admitted == 0 {
		return "refused", nil
	}

	body := &content{piece: handoffPiece(in), max: g.MaxBytes, line: g.MaxLine, sum: sha256.New()}
	rp, qid, known := sess.Content(ctx, body)

	switch {
	case body.err != nil && !errors.Is(body.err, errContent):
		// The stream broke before its end: nothing was published, and nobody
		// is left to answer.
		return "cut", body.err
	case body.err != nil:
		// The session gave the message up at the reader's error.
		rp, qid, known = smtp.Reply{Code: 554, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 6}, Lines: []string{"Message content refused"}}, "", true
	}

	if !known {
		// No decision may be claimed either way (Common acceptance
		// semantics, "Uncertain local commit").
		return "unknown", status.Error(codes.Unavailable, "the outcome is not known")
	}

	if rp.Code/100 != 2 {
		qid = ""
	}

	s.cfg.Log.Info("handoff finished", "service", svc.ID, "handoff_id", b.GetHandoffId(), "attempt_id", b.GetAttemptId(), "source_instance", b.GetSourceInstance(), "source_queue_id", b.GetQueueId(),
		"admitted", admitted, "code", rp.Code, "queue_id", qid)

	if err := out.Send(&relayv1.HandoffResponse{Part: &relayv1.HandoffResponse_Final{Final: &relayv1.Final{Reply: wireReply(rp), QueueId: qid}}}); err != nil {
		return "cut", err
	}

	if rp.Code/100 != 2 {
		return "rejected", nil
	}

	return "accepted", nil
}

var replyDestination = smtp.Reply{Code: 550, Enhanced: smtp.EnhancedCode{Class: 5, Subject: 7, Detail: 1}, Lines: []string{"The service may not address this domain"}}

// admit asks the session about the recipients the service may address and
// refuses the others.
func (s *Server) admit(ctx context.Context, svc *Service, sess Session, b *relayv1.Begin) []smtp.Reply {
	out := make([]smtp.Reply, len(b.GetRecipients()))
	ask := &relayv1.Begin{
		Required: b.GetRequired(), HandoffId: b.GetHandoffId(), AttemptId: b.GetAttemptId(), SourceInstance: b.GetSourceInstance(), QueueId: b.GetQueueId(), Provenance: b.GetProvenance(),
		ReversePath: b.GetReversePath(), Ret: b.GetRet(), Envid: b.GetEnvid(), EightBit: b.GetEightBit(), Smtputf8: b.GetSmtputf8(), RequireTls: b.GetRequireTls(), TlsOptional: b.GetTlsOptional(), Size: b.GetSize(),
	}

	var at []int

	for i, r := range b.GetRecipients() {
		if a := r.GetAddress(); !svc.SendsTo(a[strings.LastIndexByte(a, '@')+1:]) {
			out[i] = replyDestination

			continue
		}

		ask.Recipients, at = append(ask.Recipients, r), append(at, i)
	}

	if len(at) == 0 {
		return out
	}

	for k, rp := range sess.Admit(ctx, ask) {
		out[at[k]] = rp
	}

	return out
}

// token is an opaque identifier of the contract.
var token = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func printable(s string) string {
	if !token.MatchString(s) {
		return "invalid"
	}

	return s
}

// checkBegin refuses a handoff this receiver cannot judge or the service
// may not make, before any recipient is admitted.
func (s *Server) checkBegin(g Generation, svc *Service, b *relayv1.Begin) error {
	for _, f := range b.GetRequired() {
		if !slices.Contains(features, f) {
			return status.Error(codes.FailedPrecondition, "a required feature is not supported")
		}
	}

	switch {
	case b.GetDestinationInstance() != s.cfg.Instance:
		return status.Error(codes.FailedPrecondition, "another destination instance")
	case !token.MatchString(b.GetHandoffId()) || !token.MatchString(b.GetAttemptId()) || !token.MatchString(b.GetSourceInstance()) || !token.MatchString(b.GetQueueId()):
		return status.Error(codes.InvalidArgument, "malformed identifier")
	case !svc.SendsFrom(b.GetSourceInstance()):
		return status.Error(codes.PermissionDenied, "the service may not submit for this source queue")
	case len(b.GetRecipients()) == 0 || len(b.GetRecipients()) > g.MaxRecipients:
		return status.Error(codes.InvalidArgument, "number of recipients")
	case b.GetSize() > uint64(g.MaxBytes): //nolint:gosec // a positive limit
		return status.Error(codes.InvalidArgument, "message exceeds the size limit")
	case !validEnvelope(b) || !validProvenance(b.GetProvenance()):
		return status.Error(codes.InvalidArgument, "malformed envelope")
	}

	return nil
}

// validEnvelope checks the addresses and parameters as the queue does.
func validEnvelope(b *relayv1.Begin) bool {
	utf8 := b.GetSmtputf8()

	if !validReversePath(b.GetReversePath(), utf8) || !queuewire.ValidDSN(b.GetRet(), b.GetEnvid()) {
		return false
	}

	seen := map[string]bool{}

	for _, r := range b.GetRecipients() {
		if !token.MatchString(r.GetId()) || seen[r.GetId()] || r.GetRemainingMs() < 0 {
			return false
		}

		seen[r.GetId()] = true

		if !validRecipient(r, utf8) {
			return false
		}
	}

	return true
}

func validRecipient(r *relayv1.Recipient, utf8 bool) bool {
	if n, o := r.GetNotify(), r.GetOrcpt(); n != "" && !smtp.ValidNotify(n) || o != "" && !smtp.ValidORCPT(o) {
		return false
	}

	_, ok := Mailbox(r.GetAddress(), utf8)

	return ok && queuewire.ValidAddress(r.GetOriginal(), queuewire.MaxAddress, true)
}

func validReversePath(v string, utf8 bool) bool {
	_, ok := Mailbox(v, utf8)

	return ok || v == ""
}

// Mailbox reads one address of the contract. It must be exactly one mailbox
// in the SMTP grammar: nothing of it may end the path early and become a
// parameter (RFC 5321 §4.1.2).
func Mailbox(v string, utf8 bool) (smtp.Path, bool) {
	if !queuewire.ValidAddress(v, queuewire.MaxAddress, false) || !utf8 && !queuewire.ASCII(v) {
		return smtp.Path{}, false
	}

	to, err := smtp.ParseRcptTo("TO:<"+v+">", smtp.RcptOptions{SMTPUTF8: utf8})
	if err != nil || len(to.Params) != 0 || to.Path.Local+"@"+to.Path.Domain != v {
		return smtp.Path{}, false
	}

	return to.Path, true
}

func validProvenance(p *relayv1.Provenance) bool {
	return p != nil && slices.Contains([]string{"external", "system"}, p.GetOrigin()) && slices.Contains([]string{"mail", "report", "alert"}, p.GetMessageKind()) &&
		(p.GetReportOf() == "" || token.MatchString(p.GetReportOf())) && (p.GetAccount() == "" || queuewire.ValidAccount(p.GetAccount())) && p.GetAcceptedAtMs() >= 0 &&
		(p.GetSession() == "" || token.MatchString(p.GetSession())) && (p.GetIngress() == "" || token.MatchString(p.GetIngress()))
}

func wireReply(rp smtp.Reply) *relayv1.Reply {
	return &relayv1.Reply{Code: uint32(rp.Code), Enhanced: enhanced(rp.Enhanced), Text: strings.Join(rp.Lines, " ")} //nolint:gosec // a three-digit code
}

func enhanced(e smtp.EnhancedCode) string {
	if e.IsZero() {
		return ""
	}

	return e.String()
}

// parts reads a stream with a deadline per part.
type parts[T any] struct {
	ctx    context.Context //nolint:containedctx // the stream's own
	stream interface{ Recv() (T, error) }
	idle   time.Duration
}

// next waits for a part. Returning after a timeout ends the RPC, which ends
// the pending receive.
func (p *parts[T]) next() (T, error) {
	type part struct {
		m   T
		err error
	}

	var none T

	got := make(chan part, 1)

	go func() {
		m, err := p.stream.Recv()
		got <- part{m, err}
	}()

	t := time.NewTimer(p.idle)
	defer t.Stop()

	select {
	case r := <-got:
		if errors.Is(r.err, io.EOF) {
			return none, status.Error(codes.Aborted, "the stream ended early")
		}

		return r.m, r.err
	case <-t.C:
		return none, status.Error(codes.DeadlineExceeded, "no data within the time limit")
	case <-p.ctx.Done():
		return none, status.FromContextError(p.ctx.Err()).Err()
	}
}

// errContent is content the receiver refuses for good.
var errContent = errors.New("relay: content refused")

// content reads the chunks up to the end that matches them. Only then it
// answers io.EOF, so a cut or altered stream never reaches a publication.
type content struct {
	// piece reads the next chunk, or reports the end after comparing what came.
	piece func(c *content) (chunk []byte, end bool, err error)
	max   int64
	line  int

	sum  hash.Hash
	n    int64
	rest []byte
	err  error
	done bool

	// The line being read: its length and whether its last octet was CR.
	col int
	cr  bool
}

func (c *content) Read(p []byte) (int, error) {
	for len(c.rest) == 0 && c.err == nil && !c.done {
		c.fill()
	}

	switch {
	case c.err != nil:
		return 0, c.err
	case len(c.rest) == 0:
		return 0, io.EOF
	}

	n := copy(p, c.rest)
	c.rest = c.rest[n:]

	return n, nil
}

func (c *content) fill() {
	chunk, end, err := c.piece(c)

	switch {
	case err != nil:
		c.err = err

		return
	case end:
		if c.col != 0 || c.cr {
			c.err = fmt.Errorf("%w: line format", errContent)
		}

		c.done = true

		return
	}

	c.n += int64(len(chunk))
	if c.n > c.max {
		c.err = fmt.Errorf("%w: size", errContent)

		return
	}

	if !c.lines(chunk) {
		c.err = fmt.Errorf("%w: line format", errContent)

		return
	}

	_, _ = c.sum.Write(chunk)
	c.rest = chunk
}

// matches compares what came with the announced length and checksum.
func (c *content) matches(length uint64, sum []byte) error {
	if length != uint64(c.n) || !bytes.Equal(sum, c.sum.Sum(nil)) { //nolint:gosec // a length
		return fmt.Errorf("%w: length or checksum", errContent)
	}

	return nil
}

// handoffPiece reads the content of a handoff up to its End.
func handoffPiece(in *parts[*relayv1.HandoffRequest]) func(*content) ([]byte, bool, error) {
	return func(c *content) ([]byte, bool, error) {
		m, err := in.next()
		if err != nil {
			return nil, false, err
		}

		switch v := m.GetPart().(type) {
		case *relayv1.HandoffRequest_Chunk:
			return v.Chunk, false, nil
		case *relayv1.HandoffRequest_End:
			return nil, true, c.matches(v.End.GetLength(), v.End.GetSha256())
		default:
			return nil, false, status.Error(codes.InvalidArgument, "unexpected part")
		}
	}
}

// lines checks what the SMTP layer checks of DATA (RFC 5321 §2.3.8): lines
// end with CRLF, neither octet stands alone and no line exceeds the limit.
func (c *content) lines(b []byte) bool {
	for _, o := range b {
		switch {
		case c.cr:
			if o != '\n' {
				return false
			}

			c.cr, c.col = false, 0

			continue
		case o == '\r':
			c.cr = true

			continue
		case o == '\n':
			return false
		}

		if c.col++; c.col+2 > c.line {
			return false
		}
	}

	return true
}
