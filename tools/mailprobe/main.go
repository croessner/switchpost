// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command mailprobe drives synthetic traffic for rehearsals such as the
// cutover rehearsal of M5.3. It is a test tool and not part of a role.
//
//	mailprobe send   offers numbered synthetic messages over SMTP and records
//	                 every message the server accepted
//	mailprobe sink   is an SMTP or LMTP peer that records every message it
//	                 accepted, by Message-ID and size only
//	mailprobe check  compares what was accepted with what arrived: every
//	                 accepted message exactly once
//	mailprobe authfake serves a synthetic Nauthilus AuthService that answers
//	                 password checks from a file of test identities
//
// Records are JSON lines without content. The Message-ID of a probe is
// <run.sequence@mailprobe.invalid>, so records of different runs never mix.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// main dispatches to the subcommand.
func main() {
	if len(os.Args) < 2 {
		usage()
	}

	var err error

	switch os.Args[1] {
	case "send":
		err = send(os.Args[2:])
	case "sink":
		err = sink(os.Args[2:])
	case "check":
		err = check(os.Args[2:], os.Stdout)
	case "authfake":
		err = authfake(os.Args[2:])
	default:
		usage()
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "mailprobe:", err)
		os.Exit(1)
	}
}

// usage prints the subcommands and exits.
func usage() {
	fmt.Fprintln(os.Stderr, "usage: mailprobe send|sink|check|authfake [flags]")
	os.Exit(2)
}

// record is one line of a sent or received file.
type record struct {
	Time      time.Time `json:"time"`
	MessageID string    `json:"message_id"`
	From      string    `json:"from,omitempty"`
	To        []string  `json:"to,omitempty"`
	Size      int       `json:"size,omitempty"`
	Attempts  int       `json:"attempts,omitempty"`
	// Millis is the accepting transaction's time from the dial to the
	// final reply after the content, without QUIT, in milliseconds.
	Millis float64 `json:"ms,omitempty"`
	Reply  string  `json:"reply,omitempty"`
	Peer   string  `json:"peer,omitempty"`
	// TLS records that the sink received the message over STARTTLS.
	TLS bool `json:"tls,omitempty"`
	// Content is the message as received, for a sink started with
	// -content; the rehearsals carry synthetic messages only.
	// JSON carries it in Base64, since 8BITMIME octets need not be UTF-8.
	Content []byte `json:"content,omitempty"`
}

// journal appends records to a file, one synced line each.
type journal struct {
	mu     sync.Mutex
	f      *os.File
	broken error
}

// openJournal opens path for appending.
func openJournal(path string) (*journal, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}

	return &journal{f: f}, nil
}

// add writes r and syncs, so a record survives a crash of the tool. A
// record that was not synced is cut off again, so a refused delivery never
// counts as accepted; when that fails too, the journal takes no more records
// and the run cannot pass. Records keep <, > and & as they are, so the
// journal can be searched for a Message-ID.
func (j *journal) add(r record) error {
	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(r); err != nil {
		return err
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	if j.broken != nil {
		return j.broken
	}

	st, err := j.f.Stat()
	if err != nil {
		return err
	}

	_, err = j.f.Write(buf.Bytes())
	if err == nil {
		err = syncFile(j.f)
	}

	if err != nil {
		if terr := j.f.Truncate(st.Size()); terr != nil {
			j.broken = fmt.Errorf("journal: unsynced record left behind: %w", terr)
		} else if serr := syncFile(j.f); serr != nil {
			j.broken = fmt.Errorf("journal: unsynced record left behind: %w", serr)
		}
	}

	return err
}

// syncFile flushes f; tests replace it to simulate a failing disk.
var syncFile = func(f *os.File) error { return f.Sync() }

// sendConfig holds the flags of send.
type sendConfig struct {
	server, helo, from, run string
	to                      []string
	count, size, workers    int
	starttls                bool
	roots                   *x509.CertPool
	retryFor, pause         time.Duration
}

// send offers cfg.count messages and journals every accepted one.
func send(args []string) error {
	cfg, out, err := sendFlags(args)
	if err != nil {
		return err
	}

	j, err := openJournal(out)
	if err != nil {
		return err
	}

	var next, accepted, failed, unjournaled atomic.Int64

	var wg sync.WaitGroup

	for range cfg.workers {
		wg.Go(func() {
			for {
				n := next.Add(1)
				if n > int64(cfg.count) {
					return
				}

				r, err := offer(cfg, n)
				if err != nil {
					failed.Add(1)
					fmt.Fprintf(os.Stderr, "mailprobe: message %d: %v\n", n, err)

					continue
				}

				accepted.Add(1)

				if err := j.add(r); err != nil {
					// The server has the message; without its record the
					// check cannot account for it, so the run fails.
					unjournaled.Add(1)
					fmt.Fprintln(os.Stderr, "mailprobe: journal:", err)
				}

				time.Sleep(cfg.pause)
			}
		})
	}

	wg.Wait()
	fmt.Printf("sent run=%s accepted=%d failed=%d\n", cfg.run, accepted.Load(), failed.Load())

	if failed.Load() > 0 || unjournaled.Load() > 0 {
		return fmt.Errorf("%d messages not accepted, %d accepted without a record", failed.Load(), unjournaled.Load())
	}

	return nil
}

// sendFlags parses the flags of send and returns the journal's path.
func sendFlags(args []string) (sendConfig, string, error) {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	cfg := sendConfig{}
	to := fs.String("to", "", "comma-separated recipients")
	out := fs.String("out", "sent.jsonl", "journal of accepted messages")
	fs.StringVar(&cfg.server, "server", "127.0.0.1:25", "SMTP server host:port")
	fs.StringVar(&cfg.helo, "helo", "probe.invalid", "EHLO name")
	fs.StringVar(&cfg.from, "from", "probe@mailprobe.invalid", "envelope sender")
	fs.StringVar(&cfg.run, "run", "", "run name in every Message-ID (required)")
	fs.IntVar(&cfg.count, "count", 100, "messages to send")
	fs.IntVar(&cfg.size, "size", 1024, "approximate message size in bytes")
	fs.IntVar(&cfg.workers, "workers", 4, "concurrent senders")
	fs.BoolVar(&cfg.starttls, "starttls", false, "require STARTTLS")
	ca := fs.String("ca", "", "PEM file of the CA that signed the server's certificate (default: system roots)")
	fs.DurationVar(&cfg.retryFor, "retry-for", 2*time.Minute, "keep offering a refused message this long")
	fs.DurationVar(&cfg.pause, "pause", 0, "pause between messages of one sender")
	_ = fs.Parse(args)

	if cfg.run == "" || *to == "" {
		return cfg, "", errors.New("send: -run and -to are required")
	}

	if strings.Trim(cfg.run, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") != "" {
		return cfg, "", errors.New("send: -run takes letters, digits, '-', '_' and '.' only")
	}

	if cfg.count < 1 || cfg.workers < 1 {
		return cfg, "", errors.New("send: -count and -workers must be positive")
	}

	cfg.to = strings.Split(*to, ",")

	if *ca != "" {
		roots, err := loadRoots(*ca)
		if err != nil {
			return cfg, "", err
		}

		cfg.roots = roots
	}

	return cfg, *out, nil
}

// loadRoots reads the PEM certificates of a CA file.
func loadRoots(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("send: no certificate in %s", path)
	}

	return roots, nil
}

// offer sends message n, offering it again after a temporary refusal or a
// connection failure until cfg.retryFor has passed. A message whose final
// reply was lost is reported as an error and never offered again.
func offer(cfg sendConfig, n int64) (record, error) {
	id := fmt.Sprintf("<%s.%d@mailprobe.invalid>", cfg.run, n)
	deadline := time.Now().Add(cfg.retryFor)

	for attempt := 1; ; attempt++ {
		reply, took, err := transaction(cfg, id)
		if err == nil {
			ms := float64(took.Microseconds()) / 1000

			return record{Time: time.Now().UTC(), MessageID: id, From: cfg.from, To: cfg.to, Size: cfg.size, Attempts: attempt, Millis: ms, Reply: reply}, nil
		}

		var p *permanent
		if errors.As(err, &p) || errors.Is(err, errUnknown) || time.Now().After(deadline) {
			return record{}, fmt.Errorf("%s after %d attempts: %w", id, attempt, err)
		}

		time.Sleep(time.Second)
	}
}

// permanent is a 5xx reply.
type permanent struct{ reply string }

// Error returns the reply.
func (p *permanent) Error() string { return "refused: " + p.reply }

// errBareLF is content with a line that does not end in CRLF.
var errBareLF = errors.New("bare LF in content")

// errMalformed is a reply line without proper CRLF framing.
var errMalformed = errors.New("malformed reply line")

// errUnknown marks a transaction whose final reply was lost: the server may
// have accepted the message.
var errUnknown = errors.New("final reply lost")

// transaction runs one SMTP session that offers the message once; took
// runs from the dial to the final reply, before QUIT.
func transaction(cfg sendConfig, id string) (reply string, took time.Duration, err error) {
	start := time.Now()

	c, err := net.DialTimeout("tcp", cfg.server, 10*time.Second)
	if err != nil {
		return "", 0, err
	}
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
	s := &session{r: bufio.NewReader(c), w: c}

	if err := s.expect("", "220"); err != nil {
		return "", 0, err
	}

	if err := s.expect("EHLO "+cfg.helo, "250"); err != nil {
		return "", 0, err
	}

	if cfg.starttls {
		if s, err = startTLS(cfg, c, s); err != nil {
			return "", 0, err
		}
	}

	if err := s.expect("MAIL FROM:<"+cfg.from+">", "250"); err != nil {
		return "", 0, err
	}

	for _, r := range cfg.to {
		// 251 is the forwarding reply RCPT may give (RFC 5321 §3.4).
		if err := s.expect("RCPT TO:<"+r+">", "250", "251"); err != nil {
			return "", 0, err
		}
	}

	if err := s.expect("DATA", "354"); err != nil {
		return "", 0, err
	}

	if _, err := io.WriteString(s.w, content(cfg, id)+".\r\n"); err != nil {
		return "", 0, errUnknown
	}

	reply, err = final(s)
	if err != nil {
		return "", 0, err
	}

	took = time.Since(start)
	_ = s.expect("QUIT", "221")

	return reply, took, nil
}

// startTLS upgrades the session and repeats EHLO.
func startTLS(cfg sendConfig, c net.Conn, s *session) (*session, error) {
	if err := s.expect("STARTTLS", "220"); err != nil {
		return nil, err
	}

	host, _, _ := net.SplitHostPort(cfg.server)
	tc := tls.Client(c, &tls.Config{ServerName: host, RootCAs: cfg.roots, MinVersion: tls.VersionTLS13})
	s = &session{r: bufio.NewReader(tc), w: tc}

	return s, s.expect("EHLO "+cfg.helo, "250")
}

// final reads the reply after the content. Only a well-formed 250 is
// success, and only a well-formed 4xx or 5xx is a refusal; a lost or any
// other final reply leaves the outcome open (errUnknown).
func final(s *session) (string, error) {
	reply, err := s.read()

	switch {
	case err != nil:
		return "", errUnknown
	case wellFormed(reply) && strings.HasPrefix(reply, "250"):
		return firstLine(reply), nil
	case wellFormed(reply) && (reply[0] == '4' || reply[0] == '5'):
		return "", classify(reply)
	default:
		return "", errUnknown
	}
}

// content builds a synthetic message of about cfg.size bytes.
func content(cfg sendConfig, id string) string {
	var b strings.Builder

	fmt.Fprintf(&b, "From: <%s>\r\nTo: <%s>\r\nSubject: mailprobe %s\r\nMessage-ID: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\n",
		cfg.from, cfg.to[0], cfg.run, id, time.Now().UTC().Format(time.RFC1123Z))

	line := "synthetic rehearsal content line, no meaning\r\n"
	for b.Len() < cfg.size {
		b.WriteString(line)
	}

	return b.String()
}

// session is one SMTP or LMTP dialogue.
type session struct {
	r *bufio.Reader
	w io.Writer
}

// expect sends cmd (unless empty) and checks that the reply has one of codes.
func (s *session) expect(cmd string, codes ...string) error {
	if cmd != "" {
		if _, err := io.WriteString(s.w, cmd+"\r\n"); err != nil {
			return err
		}
	}

	reply, err := s.read()
	if err != nil {
		return err
	}

	for _, code := range codes {
		if strings.HasPrefix(reply, code) {
			return nil
		}
	}

	return classify(reply)
}

// read reads one possibly multiline reply.
func (s *session) read() (string, error) {
	var lines []string

	for {
		l, err := s.r.ReadString('\n')
		if err != nil {
			return "", err
		}

		// A reply line ends with CRLF and holds no other CR or LF; anything
		// else is not a reply (RFC 5321 §4.2), so its outcome stays open.
		l, ok := strings.CutSuffix(l, "\r\n")
		if !ok || strings.ContainsAny(l, "\r\n") {
			return "", errMalformed
		}

		lines = append(lines, l)

		if len(l) < 4 || l[3] != '-' {
			return strings.Join(lines, "\n"), nil
		}
	}
}

// wellFormed reports whether every line of a reply carries the same
// three-digit code from 2xx to 5xx, followed by a hyphen on every line but
// the last and by a space or nothing on the last (RFC 5321 §4.2.1).
func wellFormed(reply string) bool {
	lines := strings.Split(reply, "\n")

	code, ok := replyCode(lines[0])
	if !ok {
		return false
	}

	for i, l := range lines {
		if !strings.HasPrefix(l, code) {
			return false
		}

		last := i == len(lines)-1

		switch {
		case last && (len(l) == 3 || l[3] == ' '):
		case !last && len(l) > 3 && l[3] == '-':
		default:
			return false
		}
	}

	return true
}

// replyCode returns the three-digit code a line starts with: the first digit
// 2 to 5, the second 0 to 5 (RFC 5321 §4.2.1).
func replyCode(l string) (string, bool) {
	if len(l) < 3 || l[0] < '2' || l[0] > '5' || l[1] < '0' || l[1] > '5' || l[2] < '0' || l[2] > '9' {
		return "", false
	}

	return l[:3], true
}

// classify turns a refusal into a permanent error or a temporary one.
func classify(reply string) error {
	if strings.HasPrefix(reply, "5") {
		return &permanent{reply: firstLine(reply)}
	}

	return fmt.Errorf("deferred: %s", firstLine(reply))
}

// firstLine returns the first line of a reply.
func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")

	return l
}

// sink accepts mail and journals each message.
func sink(args []string) error {
	fs := flag.NewFlagSet("sink", flag.ExitOnError)
	listen := fs.String("listen", ":2525", "address to listen on (host:port or unix:/path)")
	lmtp := fs.Bool("lmtp", false, "speak LMTP")
	out := fs.String("out", "received.jsonl", "journal of accepted messages")
	name := fs.String("name", "sink", "peer name in each record")
	deferFile := fs.String("defer-file", "", "while this file exists, defer every recipient with 451")
	refuse := fs.String("refuse-local", "", "refuse every recipient with this local part with 550, so the sender gets a report")
	cert := fs.String("cert", "", "PEM file with the private key and certificate chain; offers STARTTLS")
	maxSize := fs.Int64("max-size", defaultMaxSize, "message size the peer announces with SIZE")
	content := fs.Bool("content", false, "journal each message's content (synthetic test mail only)")
	_ = fs.Parse(args)

	var tlsConf *tls.Config

	if *cert != "" {
		c, err := tls.LoadX509KeyPair(*cert, *cert)
		if err != nil {
			return fmt.Errorf("sink: %w", err)
		}

		tlsConf = &tls.Config{Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS12}
	}

	j, err := openJournal(*out)
	if err != nil {
		return err
	}

	network, addr := "tcp", *listen
	if p, ok := strings.CutPrefix(*listen, "unix:"); ok {
		network, addr = "unix", p

		if err := staleSocket(p); err != nil {
			return err
		}
	}

	l, err := net.Listen(network, addr)
	if err != nil {
		return err
	}

	if network == "unix" {
		_ = os.Chmod(addr, 0o666) // the rehearsal's roles connect as other users
	}

	p := &peer{j: j, lmtp: *lmtp, name: *name, deferFile: *deferFile, refuse: strings.ToLower(*refuse), tls: tlsConf, maxSize: *maxSize, content: *content}
	fmt.Printf("sink %s listening on %s\n", *name, *listen)

	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}

		go p.serve(c)
	}
}

// staleSocket removes a socket file at path that nobody serves, and
// refuses any other existing file or a socket in use.
func staleSocket(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return err
	}

	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("sink: %s exists and is no socket", path)
	}

	c, err := net.Dial("unix", path)
	if err == nil {
		_ = c.Close()

		return fmt.Errorf("sink: %s is in use", path)
	}

	// Only a refused connection proves that nobody serves the socket; a
	// permission or resource error may hide a live peer.
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("sink: %s: %w", path, err)
	}

	return os.Remove(path)
}

// peer is the sink's state.
type peer struct {
	j         *journal
	lmtp      bool
	name      string
	deferFile string
	refuse    string      // local part refused with 550; empty refuses none
	tls       *tls.Config // offers STARTTLS when set
	maxSize   int64       // announced with SIZE and enforced; 0 means defaultMaxSize
	content   bool        // journals the message content
}

// defaultMaxSize is the SIZE a sink announces without -max-size.
const defaultMaxSize = 52428800

// refused reports a recipient whose local part the sink refuses.
func (p *peer) refused(addr string) bool {
	local, _, ok := strings.Cut(addr, "@")

	return ok && p.refuse != "" && strings.ToLower(local) == p.refuse
}

// deferring reports whether the defer file exists.
func (p *peer) deferring() bool {
	if p.deferFile == "" {
		return false
	}

	_, err := os.Stat(p.deferFile)

	return err == nil
}

// serve runs one session.
func (p *peer) serve(c net.Conn) {
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(10 * time.Minute))
	ss := &sinkSession{p: p}
	ss.use(c)

	ss.w("220 " + p.name + " mailprobe ready")

	for {
		line, err := ss.r.ReadString('\n')
		if err != nil || !ss.command(strings.TrimRight(line, "\r\n")) {
			_ = ss.conn.Close()

			return
		}
	}
}

// use makes c the session's connection.
func (ss *sinkSession) use(c net.Conn) {
	ss.conn = c
	ss.r = bufio.NewReader(c)
	ss.w = func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
}

// starttls switches the session to TLS (RFC 3207 §4). It reports false when
// the session ends. The client must greet again, and nothing it pipelined
// after the command counts (RFC 3207 §4.2).
func (ss *sinkSession) starttls() bool {
	switch {
	case ss.p.tls == nil:
		ss.w("502 5.5.1 STARTTLS not offered")

		return true
	case ss.tls:
		ss.w("503 5.5.1 TLS already active")

		return true
	case ss.r.Buffered() > 0:
		ss.w("554 5.5.1 command pipelined after STARTTLS")

		return false
	}

	ss.w("220 2.0.0 ready to start TLS")

	tc := tls.Server(ss.conn, ss.p.tls)
	if err := tc.Handshake(); err != nil {
		return false
	}

	ss.use(tc)
	ss.tls, ss.greeted = true, false
	ss.reset()

	return true
}

// sinkSession is the state of one sink dialogue. A transaction runs from an
// accepted MAIL to the end of its DATA or to RSET (RFC 5321 §3.3); the null
// reverse path is a valid sender, so inTx is kept apart from from.
type sinkSession struct {
	p       *peer
	conn    net.Conn
	r       *bufio.Reader
	w       func(string)
	from    string
	to      []string
	greeted bool
	inTx    bool
	tls     bool
}

// command answers one command line and reports whether the session goes on.
func (ss *sinkSession) command(line string) bool {
	up := strings.ToUpper(line)

	switch {
	case strings.HasPrefix(up, "MAIL FROM:"):
		ss.mail(line[10:])
	case strings.HasPrefix(up, "RCPT TO:"):
		ss.rcpt(line[8:])
	case up == "DATA":
		return ss.data()
	case up == "STARTTLS":
		return ss.starttls()
	case up == "RSET":
		ss.reset()
		ss.w("250 2.0.0 ok")
	case up == "QUIT":
		ss.w("221 2.0.0 bye")

		return false
	default:
		// An accepted greeting clears the transaction like RSET
		// (RFC 5321 §4.1.1.1).
		if ss.p.other(up, ss.w, ss.p.tls != nil && !ss.tls) {
			ss.greeted = true
			ss.reset()
		}
	}

	return true
}

// replies is the number of final replies DATA owes: one for SMTP, one per
// accepted recipient for LMTP.
func (ss *sinkSession) replies() int {
	if ss.p.lmtp {
		return len(ss.to)
	}

	return 1
}

// reset ends the transaction.
func (ss *sinkSession) reset() {
	ss.from, ss.to, ss.inTx = "", nil, false
}

// mail starts a transaction after a greeting.
func (ss *sinkSession) mail(arg string) {
	switch {
	case !ss.greeted:
		ss.w("503 5.5.1 greet first")
	case ss.inTx:
		ss.w("503 5.5.1 nested MAIL command")
	default:
		ss.from, ss.to, ss.inTx = address(arg), nil, true
		ss.w("250 2.1.0 ok")
	}
}

// rcpt adds a recipient to the transaction, or defers it while the defer
// file exists.
func (ss *sinkSession) rcpt(arg string) {
	switch {
	case !ss.inTx:
		ss.w("503 5.5.1 need MAIL command")
	case ss.p.deferring():
		ss.w("451 4.3.0 deferred by the rehearsal")
	case ss.p.refused(address(arg)):
		ss.w("550 5.1.1 refused by the rehearsal")
	default:
		ss.to = append(ss.to, address(arg))
		ss.w("250 2.1.5 ok")
	}
}

// data reads one message, journals it and replies once (SMTP) or once per
// recipient (LMTP). It reports false when the session ends.
func (ss *sinkSession) data() bool {
	switch {
	case !ss.inTx:
		ss.w("503 5.5.1 need MAIL command")

		return true
	case len(ss.to) == 0:
		ss.w("554 5.5.1 no valid recipients")

		return true
	}

	ss.w("354 go ahead")

	id, size, content, err := readContent(ss.r, ss.p.content, ss.p.limit())
	if errors.Is(err, errBareLF) {
		// The rest of the content is unread, so the session ends; LMTP
		// still owes one reply per accepted recipient (RFC 2033 §4.2).
		for range ss.replies() {
			ss.w("554 5.6.0 bare LF in the content")
		}

		return false
	}

	if err != nil {
		return false
	}

	reply := "250 2.0.0 stored"

	if int64(size) > ss.p.limit() {
		reply = "552 5.3.4 message too big"
	} else if err := ss.p.j.add(record{Time: time.Now().UTC(), MessageID: id, From: ss.from, To: ss.to, Size: size, Peer: ss.p.name, TLS: ss.tls, Content: content}); err != nil {
		// Without its record the message is not taken over.
		fmt.Fprintln(os.Stderr, "mailprobe: journal:", err)

		reply = "451 4.3.0 journal unavailable"
	}

	for range ss.replies() {
		ss.w(reply)
	}

	ss.reset()

	return true
}

// limit is the largest message the peer takes.
func (p *peer) limit() int64 {
	if p.maxSize <= 0 {
		return defaultMaxSize
	}

	return p.maxSize
}

// other answers the greeting commands, NOOP and anything unknown, and
// reports whether the command was an accepted greeting. An LMTP sink takes
// only LHLO and an SMTP sink never LHLO (RFC 2033 §4.1), so a client routed
// to the wrong protocol fails instead of delivering.
func (p *peer) other(up string, w func(string), offerTLS bool) bool {
	lhlo := strings.HasPrefix(up, "LHLO ")
	smtp := strings.HasPrefix(up, "EHLO ") || strings.HasPrefix(up, "HELO ")

	switch {
	case lhlo != p.lmtp && (lhlo || smtp):
		w("500 5.5.1 wrong protocol for this peer")
	case lhlo || strings.HasPrefix(up, "EHLO "):
		w("250-" + p.name)
		w("250-8BITMIME")
		w("250-ENHANCEDSTATUSCODES")

		if offerTLS {
			w("250-STARTTLS")
		}

		w("250 SIZE " + strconv.FormatInt(p.limit(), 10))

		return true
	case smtp:
		w("250 " + p.name)

		return true
	case up == "NOOP":
		w("250 2.0.0 ok")
	default:
		w("502 5.5.2 not implemented")
	}

	return false
}

// address extracts the path from a MAIL or RCPT argument.
func address(arg string) string {
	arg = strings.TrimSpace(arg)
	if i := strings.IndexByte(arg, '>'); strings.HasPrefix(arg, "<") && i > 0 {
		return arg[1:i]
	}

	f := strings.Fields(arg)
	if len(f) == 0 {
		return ""
	}

	return f[0]
}

// readContent reads dot-stuffed content up to the terminator and returns
// the Message-ID field's value, the content size and, with keep, the
// content itself, which it drops once the size passes limit.
func readContent(r *bufio.Reader, keep bool, limit int64) (string, int, []byte, error) {
	var (
		id   string
		kept bytes.Buffer
	)

	size, header := 0, true

	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return "", 0, nil, err
		}

		// Content lines end with CRLF; a bare LF is no line end and no
		// terminator (RFC 5321 §4.1.1.4, §2.3.8).
		if !strings.HasSuffix(l, "\r\n") {
			return "", 0, nil, errBareLF
		}

		if l == ".\r\n" {
			return id, size, kept.Bytes(), nil
		}

		l = strings.TrimPrefix(l, ".")
		size += len(l)

		t := strings.TrimRight(l, "\r\n")
		if header && t == "" {
			header = false
		}

		if int64(size) > limit {
			keep, kept = false, bytes.Buffer{}
		}

		if keep {
			kept.WriteString(l)
		}

		if header && id == "" && len(t) > 11 && strings.EqualFold(t[:11], "Message-ID:") {
			id = strings.TrimSpace(t[11:])
		}
	}
}

// check compares the sent journal with the received journals.
func check(args []string, w io.Writer) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	sent := fs.String("sent", "sent.jsonl", "journal of accepted messages")
	run := fs.String("run", "", "only messages of this run")
	_ = fs.Parse(args)

	accepted, err := load(*sent, *run, false)
	if err != nil {
		return err
	}

	var arrived []record

	for _, path := range fs.Args() {
		rs, err := load(path, *run, false)
		if err != nil {
			return err
		}

		arrived = append(arrived, rs...)
	}

	return compare(accepted, arrived, w)
}

// load reads a journal, keeping records of run (all runs if empty) and
// their message content only if content is set.
func load(path, run string, content bool) ([]record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []record

	// A decoder, not a line scanner: a record with its content has
	// no useful length limit.
	dec := json.NewDecoder(f)

	for {
		var r record
		if err := dec.Decode(&r); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}

		if !content {
			r.Content = nil
		}

		if run == "" || runOf(r.MessageID) == run {
			out = append(out, r)
		}
	}
}

// runOf returns the run name of a probe's Message-ID
// <run.sequence@mailprobe.invalid>, or "" for any other Message-ID.
func runOf(id string) string {
	inner, ok := strings.CutPrefix(id, "<")
	if !ok {
		return ""
	}

	inner, ok = strings.CutSuffix(inner, "@mailprobe.invalid>")
	if !ok {
		return ""
	}

	i := strings.LastIndexByte(inner, '.')
	if i <= 0 {
		return ""
	}

	for _, c := range inner[i+1:] {
		if c < '0' || c > '9' {
			return ""
		}
	}

	if i == len(inner)-1 {
		return ""
	}

	return inner[:i]
}

// delivery is one recipient of one message.
type delivery struct{ id, rcpt string }

// mailbox spells an address for comparison: the domain in lower case, the
// local part as it is, since only the receiving host interprets its case
// (RFC 5321 §2.3.11).
func mailbox(addr string) string {
	if i := strings.LastIndexByte(addr, '@'); i >= 0 {
		return addr[:i] + strings.ToLower(addr[i:])
	}

	return addr
}

// compare reports missing, duplicated and unexpected deliveries, counted
// per recipient of each message (an LMTP peer may receive the recipients
// of one message in separate transactions), and fails unless every
// recipient of every accepted message arrived exactly once.
func compare(accepted, arrived []record, w io.Writer) error {
	got := map[delivery][]string{}

	for _, r := range arrived {
		for _, rcpt := range r.To {
			d := delivery{r.MessageID, mailbox(rcpt)}
			got[d] = append(got[d], r.Peer)
		}
	}

	var missing, dup []string

	want := map[delivery]bool{}

	for _, r := range accepted {
		for _, rcpt := range r.To {
			d := delivery{r.MessageID, mailbox(rcpt)}
			if want[d] {
				return fmt.Errorf("check: %s to %s accepted twice; use a new run name", d.id, d.rcpt)
			}

			want[d] = true

			switch n := len(got[d]); {
			case n == 0:
				missing = append(missing, d.id+" to "+d.rcpt)
			case n > 1:
				dup = append(dup, fmt.Sprintf("%s to %s at %s", d.id, d.rcpt, strings.Join(got[d], ",")))
			}
		}
	}

	if len(want) == 0 {
		return errors.New("check: no accepted delivery selected; check -sent and -run")
	}

	var extra []string

	for d := range got {
		if !want[d] {
			extra = append(extra, d.id+" to "+d.rcpt)
		}
	}

	sort.Strings(missing)
	sort.Strings(dup)
	sort.Strings(extra)

	fmt.Fprintf(w, "accepted=%d arrived=%d missing=%d duplicated=%d unexpected=%d\n", len(want), len(got), len(missing), len(dup), len(extra))

	for _, l := range [][]string{missing, dup, extra} {
		for _, s := range l {
			fmt.Fprintln(w, " ", s)
		}
	}

	if len(missing) > 0 || len(dup) > 0 {
		return errors.New("check failed")
	}

	return nil
}
