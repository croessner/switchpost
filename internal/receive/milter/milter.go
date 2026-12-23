// Package milter is the MTA side of the Sendmail Milter protocol,
// version 6 (libmilter mfdef.h and mfapi.h; Postfix MILTER_README): one
// filter dialogue per SMTP session, events in protocol order, the
// negotiated steps and macro lists, and the modifications a filter
// returns at the end of a message. It never applies a modification; the
// caller checks each against the filter's grants.
package milter

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Version is the protocol version SwitchPost speaks.
const Version = 6

// Commands (MTA to filter).
const (
	cmdAbort   = 'A'
	cmdBody    = 'B'
	cmdConnect = 'C'
	cmdMacro   = 'D'
	cmdEOB     = 'E'
	cmdHelo    = 'H'
	cmdQuitNC  = 'K'
	cmdHeader  = 'L'
	cmdMail    = 'M'
	cmdEOH     = 'N'
	cmdOptNeg  = 'O'
	cmdQuit    = 'Q'
	cmdRcpt    = 'R'
	cmdData    = 'T'
)

// Replies (filter to MTA).
const (
	RespAccept     = 'a'
	RespContinue   = 'c'
	RespDiscard    = 'd'
	RespReject     = 'r'
	RespTempfail   = 't'
	RespReplyCode  = 'y'
	RespSkip       = 's'
	respProgress   = 'p'
	respConnFail   = 'f'
	respShutdown   = '4'
	ModAddRcpt     = '+'
	ModDelRcpt     = '-'
	ModAddRcptPar  = '2'
	ModReplBody    = 'b'
	ModChgFrom     = 'e'
	ModAddHeader   = 'h'
	ModInsHeader   = 'i'
	ModChgHeader   = 'm'
	ModQuarantine  = 'q'
	respSetSymList = 'l'
)

// Actions a filter may request (SMFIF_*).
const (
	ActAddHeaders  uint32 = 0x01
	ActChgBody     uint32 = 0x02
	ActAddRcpt     uint32 = 0x04
	ActDelRcpt     uint32 = 0x08
	ActChgHeaders  uint32 = 0x10
	ActQuarantine  uint32 = 0x20
	ActChgFrom     uint32 = 0x40
	ActAddRcptPar  uint32 = 0x80
	ActSetSymList  uint32 = 0x100
	actionsDefined        = 0x1ff
)

// Protocol steps (SMFIP_*): what the filter does not want to see or
// will not answer.
const (
	pNoConnect uint32 = 0x1
	pNoHelo    uint32 = 0x2
	pNoMail    uint32 = 0x4
	pNoRcpt    uint32 = 0x8
	pNoBody    uint32 = 0x10
	pNoHdrs    uint32 = 0x20
	pNoEOH     uint32 = 0x40
	pNRHdr     uint32 = 0x80
	pNoUnknown uint32 = 0x100
	pNoData    uint32 = 0x200
	pSkip      uint32 = 0x400
	pNRConn    uint32 = 0x1000
	pNRHelo    uint32 = 0x2000
	pNRMail    uint32 = 0x4000
	pNRRcpt    uint32 = 0x8000
	pNRData    uint32 = 0x10000
	pNRUnkn    uint32 = 0x20000
	pNREOH     uint32 = 0x40000
	pNRBody    uint32 = 0x80000
	// pHdrLeadSpc (SMFIP_HDR_LEADSPC): header values travel exactly as
	// they stand after the colon, in both directions. Filters that sign
	// or hash the exact field need it.
	pHdrLeadSpc uint32 = 0x100000
	// offered is every step SwitchPost can honor. It does not offer
	// rejected-recipient notification or larger body chunks.
	offered = pNoConnect | pNoHelo | pNoMail | pNoRcpt | pNoBody | pNoHdrs | pNoEOH | pNRHdr | pNoUnknown | pNoData | pSkip |
		pNRConn | pNRHelo | pNRMail | pNRRcpt | pNRData | pNRUnkn | pNREOH | pNRBody | pHdrLeadSpc
)

// Macro stages of a symbol list (SMFIM_*).
const (
	StageConnect = 0
	StageHelo    = 1
	StageMail    = 2
	StageRcpt    = 3
	StageData    = 4
	StageEOM     = 5
	StageEOH     = 6
)

// Limits.
const (
	// ChunkSize is the largest body chunk sent and the largest packet
	// SwitchPost expects, apart from a replacement body chunk.
	ChunkSize = 65535
	// maxPacket bounds any packet from the filter.
	maxPacket = 1 << 20
)

// ErrContract is a reply that breaks the protocol: an unknown or
// unexpected reply, a modification outside the negotiated actions, a
// malformed packet. The dialogue cannot continue after it.
var ErrContract = errors.New("milter: protocol violation")

// Config is one filter.
type Config struct {
	Network, Address string
	// Control, when set, checks each connection's address before it is
	// made (net.Dialer.Control).
	Control func(network, address string, c syscall.RawConn) error
	// Actions are the modifications the filter may request, as the
	// grants allow; SwitchPost offers only these.
	Actions uint32
	// Withheld are actions offered only because filters ask for them together
	// with others: a change that needs one is refused.
	Withheld uint32
	// ConnectTimeout bounds dialling and negotiation, CommandTimeout
	// each event with its reply, EOMTimeout the end of message with all
	// its replies. A context deadline that comes first wins.
	ConnectTimeout, CommandTimeout, EOMTimeout time.Duration
	// MaxBody bounds a replacement body in total.
	MaxBody int64
}

// Response is the filter's answer to one event. Code and Text are set
// for RespReplyCode; they are not shown to clients.
type Response struct {
	Action byte
	Code   int
	Text   string
}

// Modification is one change requested at the end of a message.
type Modification struct {
	Kind  byte
	Index uint32 // header occurrence (chgheader) or position (insheader)
	Name  string // header name
	Value string // header value, address, quarantine reason
	Args  string // ESMTP arguments of chgfrom and addrcpt_par
	Body  []byte // replacement body chunk
	// Verbatim: Value is everything after the colon (SMFIP_HDR_LEADSPC);
	// otherwise the MTA puts one space before it.
	Verbatim bool
}

// Session is one negotiated dialogue.
type Session struct {
	cfg      Config
	c        net.Conn
	r        *bufio.Reader
	actions  uint32 // granted by the filter's negotiation reply
	proto    uint32 // steps the filter does not want or will not answer
	symlists map[int]map[string]bool
	broken   bool
}

// Open dials the filter and negotiates. ctx and ConnectTimeout bound it.
func Open(ctx context.Context, cfg Config) (*Session, error) {
	ctx, cancel := bound(ctx, cfg.ConnectTimeout)
	defer cancel()

	d := net.Dialer{Control: cfg.Control}

	c, err := d.DialContext(ctx, cfg.Network, cfg.Address)
	if err != nil {
		return nil, err
	}

	s := &Session{cfg: cfg, c: c, r: bufio.NewReaderSize(c, 4096)}
	if err := s.negotiate(ctx); err != nil {
		_ = c.Close()

		return nil, err
	}

	return s, nil
}

func bound(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		return context.WithCancel(ctx)
	}

	return context.WithTimeout(ctx, d)
}

func (s *Session) negotiate(ctx context.Context) error {
	offer := make([]byte, 12)
	binary.BigEndian.PutUint32(offer[0:], Version)
	binary.BigEndian.PutUint32(offer[4:], s.cfg.Actions|ActSetSymList)
	binary.BigEndian.PutUint32(offer[8:], offered)

	var reply []byte

	err := s.exchange(ctx, func() error {
		if err := s.write(cmdOptNeg, offer); err != nil {
			return err
		}

		cmd, data, err := s.read()
		if err != nil {
			return err
		}

		if cmd != cmdOptNeg || len(data) < 12 {
			return fmt.Errorf("%w: negotiation reply", ErrContract)
		}

		reply = data

		return nil
	})
	if err != nil {
		return err
	}

	version := binary.BigEndian.Uint32(reply[0:])
	actions := binary.BigEndian.Uint32(reply[4:])
	proto := binary.BigEndian.Uint32(reply[8:])

	switch {
	case version != Version:
		return fmt.Errorf("%w: version %d", ErrContract, version)
	case proto&^offered != 0:
		return fmt.Errorf("%w: steps not offered", ErrContract)
	}

	// Some filters name every action they know, whatever was offered
	// (Rspamd does). What the grants lack stays refused: a modification
	// outside s.actions is a contract error when it is sent.
	s.actions, s.proto = actions&(s.cfg.Actions|ActSetSymList), proto

	return s.parseSymLists(reply[12:])
}

// parseSymLists reads the requested macro names per stage
// (SMFIF_SETSYMLIST): repeated stage number and a NUL-terminated list.
func (s *Session) parseSymLists(b []byte) error {
	if len(b) == 0 {
		return nil
	}

	if s.actions&ActSetSymList == 0 {
		return fmt.Errorf("%w: symbol lists without SETSYMLIST", ErrContract)
	}

	s.symlists = map[int]map[string]bool{}

	for len(b) > 0 {
		if len(b) < 5 {
			return fmt.Errorf("%w: symbol list", ErrContract)
		}

		stage := int(binary.BigEndian.Uint32(b))
		if stage > StageEOH {
			return fmt.Errorf("%w: symbol list stage %d", ErrContract, stage)
		}

		end := indexNUL(b[4:])
		if end < 0 {
			return fmt.Errorf("%w: symbol list", ErrContract)
		}

		set := map[string]bool{}
		for _, name := range strings.Fields(string(b[4 : 4+end])) {
			set[canonicalMacro(name)] = true
		}

		s.symlists[stage] = set
		b = b[4+end+1:]
	}

	return nil
}

// canonicalMacro treats "j" and "{j}" alike; a one-character name is
// written without braces, others with.
func canonicalMacro(name string) string {
	name = strings.TrimSuffix(strings.TrimPrefix(name, "{"), "}")
	if len(name) == 1 {
		return name
	}

	return "{" + name + "}"
}

func indexNUL(b []byte) int {
	for i, c := range b {
		if c == 0 {
			return i
		}
	}

	return -1
}

// Actions are the modifications the filter negotiated.
func (s *Session) Actions() uint32 { return s.actions }

// Close ends the dialogue (SMFIC_QUIT) and the connection.
func (s *Session) Close() {
	if !s.broken {
		_ = s.c.SetWriteDeadline(time.Now().Add(time.Second))
		_ = s.write(cmdQuit, nil)
	}

	_ = s.c.Close()
}

// Abort tells the filter that the message ended without an end of
// message (SMFIC_ABORT); the dialogue continues with the next MAIL.
// The protocol defines no reply.
func (s *Session) Abort(ctx context.Context) error {
	ctx, cancel := bound(ctx, s.cfg.CommandTimeout)
	defer cancel()

	return s.exchange(ctx, func() error { return s.write(cmdAbort, nil) })
}

// Macros are macro names and values; "j" and "{j}" are the same name.
type Macros map[string]string

// Event names the stage of a call, for macros and step negotiation.
type event struct {
	cmd       byte
	stage     int // macro stage, -1 for none
	no, nr    uint32
	modifying bool // end of message
}

var (
	evConnect = event{cmd: cmdConnect, stage: StageConnect, no: pNoConnect, nr: pNRConn}
	evHelo    = event{cmd: cmdHelo, stage: StageHelo, no: pNoHelo, nr: pNRHelo}
	evMail    = event{cmd: cmdMail, stage: StageMail, no: pNoMail, nr: pNRMail}
	evRcpt    = event{cmd: cmdRcpt, stage: StageRcpt, no: pNoRcpt, nr: pNRRcpt}
	evData    = event{cmd: cmdData, stage: StageData, no: pNoData, nr: pNRData}
	evHeader  = event{cmd: cmdHeader, stage: -1, no: pNoHdrs, nr: pNRHdr}
	evEOH     = event{cmd: cmdEOH, stage: StageEOH, no: pNoEOH, nr: pNREOH}
	evBody    = event{cmd: cmdBody, stage: -1, no: pNoBody, nr: pNRBody}
	evEOM     = event{cmd: cmdEOB, stage: StageEOM, modifying: true}
)

// Connect sends the client: host name ("unknown" without DNS), the
// address family ('4', '6'), port and address.
func (s *Session) Connect(ctx context.Context, m Macros, host string, family byte, port uint16, addr string) (Response, error) {
	b := append([]byte(host), 0, family)
	b = binary.BigEndian.AppendUint16(b, port)
	b = append(append(b, addr...), 0)

	return s.event(ctx, evConnect, m, b)
}

// Helo sends the hello name.
func (s *Session) Helo(ctx context.Context, m Macros, name string) (Response, error) {
	return s.event(ctx, evHelo, m, append([]byte(name), 0))
}

// Mail sends the reverse path in angle brackets and its ESMTP
// parameters.
func (s *Session) Mail(ctx context.Context, m Macros, path string, params []string) (Response, error) {
	return s.event(ctx, evMail, m, nulList(append([]string{path}, params...)))
}

// Rcpt sends one forward path in angle brackets and its parameters.
func (s *Session) Rcpt(ctx context.Context, m Macros, path string, params []string) (Response, error) {
	return s.event(ctx, evRcpt, m, nulList(append([]string{path}, params...)))
}

// Data announces the content.
func (s *Session) Data(ctx context.Context, m Macros) (Response, error) {
	return s.event(ctx, evData, m, nil)
}

// Header sends one field; value is the text after the colon, without
// one leading space unless LeadingSpace.
func (s *Session) Header(ctx context.Context, name, value string) (Response, error) {
	return s.event(ctx, evHeader, nil, nulList([]string{name, value}))
}

// EOH ends the header section.
func (s *Session) EOH(ctx context.Context, m Macros) (Response, error) {
	return s.event(ctx, evEOH, m, nil)
}

// Body sends one chunk of at most ChunkSize bytes, CRLF line ends.
func (s *Session) Body(ctx context.Context, chunk []byte) (Response, error) {
	if len(chunk) > ChunkSize {
		return Response{}, errors.New("milter: body chunk too large")
	}

	return s.event(ctx, evBody, nil, chunk)
}

// LeadingSpace reports whether the filter negotiated header values with
// their leading space.
func (s *Session) LeadingSpace() bool { return s.proto&pHdrLeadSpc != 0 }

// WantsBody reports whether the filter asked for body chunks.
func (s *Session) WantsBody() bool { return s.proto&pNoBody == 0 }

// WantsHeaders reports whether the filter asked for header fields.
func (s *Session) WantsHeaders() bool { return s.proto&pNoHdrs == 0 }

// EOM ends the message and collects the modifications before the final
// reply; EOMTimeout bounds the whole exchange, progress replies do not
// extend it.
func (s *Session) EOM(ctx context.Context, m Macros) (Response, []Modification, error) {
	ctx, cancel := bound(ctx, s.cfg.EOMTimeout)
	defer cancel()

	var (
		rp   Response
		mods []Modification
	)

	err := s.exchange(ctx, func() error {
		if err := s.sendMacros(evEOM, m); err != nil {
			return err
		}

		if err := s.write(cmdEOB, nil); err != nil {
			return err
		}

		var err error

		rp, mods, err = s.reply(evEOM)

		return err
	})

	return rp, mods, err
}

func nulList(parts []string) []byte {
	var b []byte
	for _, p := range parts {
		b = append(append(b, p...), 0)
	}

	return b
}

// event sends one command with its macros and reads the reply, unless
// the filter asked not to see it (Continue) or not to answer it.
func (s *Session) event(ctx context.Context, ev event, m Macros, data []byte) (Response, error) {
	if s.proto&ev.no != 0 {
		return Response{Action: RespContinue}, nil
	}

	ctx, cancel := bound(ctx, s.cfg.CommandTimeout)
	defer cancel()

	var rp Response

	err := s.exchange(ctx, func() error {
		if err := s.sendMacros(ev, m); err != nil {
			return err
		}

		if err := s.write(ev.cmd, data); err != nil {
			return err
		}

		if s.proto&ev.nr != 0 {
			rp = Response{Action: RespContinue}

			return nil
		}

		var err error

		rp, _, err = s.reply(ev)

		return err
	})

	return rp, err
}

// sendMacros sends the macros of a stage, filtered by the filter's
// symbol list for that stage when it gave one.
func (s *Session) sendMacros(ev event, m Macros) error {
	if ev.stage < 0 || len(m) == 0 {
		return nil
	}

	want := s.symlists[ev.stage]

	var parts []string

	for _, name := range sortedKeys(m) {
		c := canonicalMacro(name)
		if want != nil && !want[c] {
			continue
		}

		parts = append(parts, c, m[name])
	}

	if len(parts) == 0 {
		return nil
	}

	return s.write(cmdMacro, append([]byte{ev.cmd}, nulList(parts)...))
}

// exchange runs f with the connection bound to ctx; any failure breaks
// the dialogue for good.
func (s *Session) exchange(ctx context.Context, f func() error) error {
	if s.broken {
		return errors.New("milter: dialogue ended")
	}

	stop := context.AfterFunc(ctx, func() { _ = s.c.SetDeadline(time.Unix(1, 0)) })

	if end, ok := ctx.Deadline(); ok {
		_ = s.c.SetDeadline(end)
	} else {
		_ = s.c.SetDeadline(time.Time{})
	}

	err := f()

	if !stop() || ctx.Err() != nil {
		if err == nil {
			err = ctx.Err()
		}
	}

	if err != nil {
		s.broken = true

		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			return fmt.Errorf("milter: timeout: %w", context.DeadlineExceeded)
		}
	}

	return err
}

func isTimeout(err error) bool {
	var ne net.Error

	return errors.As(err, &ne) && ne.Timeout()
}

func (s *Session) write(cmd byte, data []byte) error {
	if len(data) >= maxPacket {
		return errors.New("milter: packet too large")
	}

	b := make([]byte, 5, 5+len(data))
	binary.BigEndian.PutUint32(b, uint32(len(data)+1)) //nolint:gosec // bounded by maxPacket above
	b[4] = cmd

	_, err := s.c.Write(append(b, data...))

	return err
}

func (s *Session) read() (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(s.r, hdr[:]); err != nil {
		return 0, nil, err
	}

	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxPacket {
		return 0, nil, fmt.Errorf("%w: packet length %d", ErrContract, n)
	}

	b := make([]byte, n)
	if _, err := io.ReadFull(s.r, b); err != nil {
		return 0, nil, err
	}

	return b[0], b[1:], nil
}

// Bounds of the non-body modifications of one end of message: their
// number and their name, value and address bytes together. The replacement body has its own bound, MaxBody.
const (
	maxModifications     = 1000
	maxModificationBytes = 1 << 20
)

// reply reads up to the final reply of an event; modifications are
// collected at the end of message only.
func (s *Session) reply(ev event) (Response, []Modification, error) {
	var (
		mods        []Modification
		body, other int64
	)

	for {
		cmd, data, err := s.read()
		if err != nil {
			return Response{}, nil, err
		}

		if cmd == respProgress {
			continue // no new deadline
		}

		if rp, final, err := s.final(ev, cmd, data); final || err != nil {
			return rp, mods, err
		}

		if !ev.modifying {
			return Response{}, nil, fmt.Errorf("%w: reply %q to event %q", ErrContract, cmd, ev.cmd)
		}

		m, err := s.modification(cmd, data)
		if err != nil {
			return Response{}, nil, err
		}

		if m.Kind == ModReplBody {
			if body += int64(len(m.Body)); s.cfg.MaxBody > 0 && body > s.cfg.MaxBody {
				return Response{}, nil, fmt.Errorf("%w: replacement body too large", ErrContract)
			}
		} else if other += int64(len(m.Name) + len(m.Value) + len(m.Args)); len(mods) >= maxModifications || other > maxModificationBytes {
			return Response{}, nil, fmt.Errorf("%w: too many modifications", ErrContract)
		}

		mods = append(mods, m)
	}
}

// final handles the replies that end an event: the plain ones, skip
// in the body, a reply code, and a filter that gives up.
func (s *Session) final(ev event, cmd byte, data []byte) (Response, bool, error) {
	switch cmd {
	case RespAccept, RespContinue, RespDiscard, RespReject, RespTempfail:
		if len(data) != 0 {
			return Response{}, true, fmt.Errorf("%w: data after reply %q", ErrContract, cmd)
		}

		return Response{Action: cmd}, true, nil
	case RespSkip:
		if ev.cmd != cmdBody || s.proto&pSkip == 0 {
			return Response{}, true, fmt.Errorf("%w: skip outside the body", ErrContract)
		}

		return Response{Action: RespSkip}, true, nil
	case RespReplyCode:
		rp, err := parseReplyCode(data)

		return rp, true, err
	case respConnFail, respShutdown:
		return Response{Action: RespTempfail}, true, nil
	}

	return Response{}, false, nil
}

// parseReplyCode accepts "4NN text" or "5NN text" with an optional
// enhanced code; the text is kept only for logs.
func parseReplyCode(data []byte) (Response, error) {
	end := indexNUL(data)
	if end < 0 || end != len(data)-1 {
		return Response{}, fmt.Errorf("%w: reply code", ErrContract)
	}

	text := string(data[:end])

	code, err := strconv.Atoi(text[:min(3, len(text))])
	if err != nil || len(text) < 3 || (len(text) > 3 && text[3] != ' ' && text[3] != '-') || code < 400 || code > 599 {
		return Response{}, fmt.Errorf("%w: reply code", ErrContract)
	}

	action := byte(RespTempfail)
	if code >= 500 {
		action = RespReject
	}

	return Response{Action: action, Code: code, Text: strings.TrimSpace(text[min(4, len(text)):])}, nil
}

// required maps a modification to the action the filter must have
// negotiated.
var required = map[byte]uint32{
	ModAddHeader: ActAddHeaders, ModInsHeader: ActAddHeaders, ModChgHeader: ActChgHeaders,
	ModAddRcpt: ActAddRcpt, ModAddRcptPar: ActAddRcptPar, ModDelRcpt: ActDelRcpt,
	ModReplBody: ActChgBody, ModChgFrom: ActChgFrom, ModQuarantine: ActQuarantine,
}

func (s *Session) modification(cmd byte, data []byte) (Modification, error) {
	need, ok := required[cmd]
	if !ok {
		return Modification{}, fmt.Errorf("%w: reply %q", ErrContract, cmd)
	}

	if s.actions&need == 0 {
		return Modification{}, fmt.Errorf("%w: modification %q not negotiated", ErrContract, cmd)
	}

	if s.cfg.Withheld&need != 0 {
		return Modification{}, fmt.Errorf("%w: modification %q not granted", ErrContract, cmd)
	}

	m := Modification{Kind: cmd}

	switch cmd {
	case ModReplBody:
		m.Body = append([]byte(nil), data...)

		return m, nil
	case ModInsHeader, ModChgHeader:
		if len(data) < 4 {
			return Modification{}, fmt.Errorf("%w: header index", ErrContract)
		}

		m.Index = binary.BigEndian.Uint32(data)
		data = data[4:]
	}

	m.Verbatim = need&(ActAddHeaders|ActChgHeaders) != 0 && s.LeadingSpace()

	parts, err := splitNUL(data)
	if err != nil {
		return Modification{}, err
	}

	return withStrings(m, parts)
}

// withStrings fills the strings of a modification.
func withStrings(m Modification, parts []string) (Modification, error) {
	cmd := m.Kind

	switch cmd {
	case ModAddHeader, ModInsHeader, ModChgHeader:
		if len(parts) != 2 || parts[0] == "" {
			return Modification{}, fmt.Errorf("%w: header modification", ErrContract)
		}

		m.Name, m.Value = parts[0], parts[1]
	case ModAddRcpt, ModDelRcpt, ModQuarantine:
		if len(parts) != 1 || parts[0] == "" {
			return Modification{}, fmt.Errorf("%w: modification %q", ErrContract, cmd)
		}

		m.Value = parts[0]
	case ModChgFrom, ModAddRcptPar:
		if len(parts) < 1 || len(parts) > 2 || parts[0] == "" {
			return Modification{}, fmt.Errorf("%w: modification %q", ErrContract, cmd)
		}

		m.Value = parts[0]
		if len(parts) == 2 {
			m.Args = parts[1]
		}
	}

	return m, nil
}

// splitNUL splits NUL-terminated strings; the data must end with NUL.
func splitNUL(b []byte) ([]string, error) {
	if len(b) == 0 || b[len(b)-1] != 0 {
		return nil, fmt.Errorf("%w: unterminated string", ErrContract)
	}

	return strings.Split(string(b[:len(b)-1]), "\x00"), nil
}

func sortedKeys(m Macros) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}

	slices.Sort(keys)

	return keys
}
