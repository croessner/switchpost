// Package miltertest is an in-process Milter filter for tests: it
// negotiates as configured, records every command with its macros and
// answers from a script. It never talks to a real filter.
package miltertest

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Event is one command the filter received.
type Event struct {
	Cmd    byte
	Args   []string          // NUL-separated strings of the command
	Raw    []byte            // the data as sent
	Macros map[string]string // macros sent for this command
}

// Packet is one raw reply: a command byte and its data.
type Packet struct {
	Cmd  byte
	Data []byte
}

// Continue, Accept, Reject and Tempfail are the plain replies.
var (
	Continue = Packet{Cmd: 'c'}
	Accept   = Packet{Cmd: 'a'}
	Reject   = Packet{Cmd: 'r'}
	Tempfail = Packet{Cmd: 't'}
	Discard  = Packet{Cmd: 'd'}
)

// ReplyCode is an SMFIR_REPLYCODE packet.
func ReplyCode(text string) Packet { return Packet{Cmd: 'y', Data: append([]byte(text), 0)} }

// AddHeader appends a header field.
func AddHeader(name, value string) Packet {
	return Packet{Cmd: 'h', Data: nul(name, value)}
}

// InsHeader inserts at index.
func InsHeader(index uint32, name, value string) Packet {
	return Packet{Cmd: 'i', Data: append(binary.BigEndian.AppendUint32(nil, index), nul(name, value)...)}
}

// ChgHeader changes the index-th occurrence of name; an empty value
// removes it.
func ChgHeader(index uint32, name, value string) Packet {
	return Packet{Cmd: 'm', Data: append(binary.BigEndian.AppendUint32(nil, index), nul(name, value)...)}
}

// AddRcpt adds a recipient.
func AddRcpt(addr string) Packet { return Packet{Cmd: '+', Data: nul(addr)} }

// DelRcpt removes a recipient.
func DelRcpt(addr string) Packet { return Packet{Cmd: '-', Data: nul(addr)} }

// ChgFrom changes the sender.
func ChgFrom(addr string) Packet { return Packet{Cmd: 'e', Data: nul(addr)} }

// ReplBody is one replacement body chunk.
func ReplBody(b []byte) Packet { return Packet{Cmd: 'b', Data: b} }

// Quarantine asks for a hold with a reason.
func Quarantine(reason string) Packet { return Packet{Cmd: 'q', Data: nul(reason)} }

// Progress asks for more time.
var Progress = Packet{Cmd: 'p'}

func nul(parts ...string) []byte {
	var b []byte
	for _, p := range parts {
		b = append(append(b, p...), 0)
	}

	return b
}

// Options configure the negotiation reply.
type Options struct {
	Version  uint32 // default 6
	Actions  uint32 // requested actions
	Protocol uint32 // steps not wanted or not answered
	SymLists map[uint32]string
	// Answer scripts the replies to an event; nil answers Continue to
	// everything that needs a reply. A nil result closes the
	// connection.
	Answer func(Event) []Packet
	// NoReply lists commands the filter does not answer (as with the
	// NR steps it negotiated).
	NoReply string
}

// Filter is a running test filter on a Unix socket.
type Filter struct {
	Socket string
	opts   Options
	l      net.Listener

	mu     sync.Mutex
	events [][]Event // per connection
}

// Start serves until the test ends.
func Start(t testing.TB, o Options) *Filter {
	t.Helper()

	if o.Version == 0 {
		o.Version = 6
	}

	dir, err := shortTemp()
	if err != nil {
		t.Fatal(err)
	}

	sock := filepath.Join(dir, "m.sock")

	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	f := &Filter{Socket: sock, opts: o, l: l}

	go f.serve()

	t.Cleanup(func() { _ = l.Close(); removeAll(dir) })

	return f
}

// Events returns the commands of every connection so far.
func (f *Filter) Events() [][]Event {
	f.mu.Lock()
	defer f.mu.Unlock()

	out := make([][]Event, len(f.events))
	for i, e := range f.events {
		out[i] = append([]Event(nil), e...)
	}

	return out
}

func (f *Filter) serve() {
	for {
		c, err := f.l.Accept()
		if err != nil {
			return
		}

		f.mu.Lock()
		f.events = append(f.events, nil)
		idx := len(f.events) - 1
		f.mu.Unlock()

		go f.handle(c, idx)
	}
}

func (f *Filter) handle(c net.Conn, idx int) {
	defer c.Close()

	r := bufio.NewReader(c)
	macros := map[byte]map[string]string{}

	for {
		cmd, data, err := readPacket(r)
		if err != nil {
			return
		}

		switch cmd {
		case 'O':
			if !f.writeAll(c, []Packet{f.negotiation()}) {
				return
			}

			continue
		case 'D':
			if len(data) > 0 {
				macros[data[0]] = parseMacros(data[1:])
			}

			continue
		}

		ev := Event{Cmd: cmd, Raw: data, Macros: macros[cmd]}
		if len(data) > 0 && data[len(data)-1] == 0 {
			ev.Args = strings.Split(string(data[:len(data)-1]), "\x00")
		}

		f.mu.Lock()
		f.events[idx] = append(f.events[idx], ev)
		f.mu.Unlock()

		if cmd == 'Q' {
			return
		}

		if cmd == 'A' || strings.IndexByte(f.opts.NoReply, cmd) >= 0 {
			continue
		}

		replies := []Packet{Continue}
		if f.opts.Answer != nil {
			replies = f.opts.Answer(ev)
		}

		if replies == nil || !f.writeAll(c, replies) {
			return
		}
	}
}

// parseMacros reads name and value pairs of an SMFIC_MACRO packet.
func parseMacros(b []byte) map[string]string {
	parts := strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")
	m := map[string]string{}

	for i := 0; i+1 < len(parts); i += 2 {
		m[parts[i]] = parts[i+1]
	}

	return m
}

func (f *Filter) negotiation() Packet {
	b := binary.BigEndian.AppendUint32(nil, f.opts.Version)
	b = binary.BigEndian.AppendUint32(b, f.opts.Actions)
	b = binary.BigEndian.AppendUint32(b, f.opts.Protocol)

	for stage, list := range f.opts.SymLists {
		b = binary.BigEndian.AppendUint32(b, stage)
		b = append(append(b, list...), 0)
	}

	return Packet{Cmd: 'O', Data: b}
}

func (f *Filter) writeAll(c net.Conn, ps []Packet) bool {
	for _, p := range ps {
		b := binary.BigEndian.AppendUint32(nil, uint32(len(p.Data)+1)) //nolint:gosec // test packets are small
		b = append(append(b, p.Cmd), p.Data...)

		if _, err := c.Write(b); err != nil {
			return false
		}
	}

	return true
}

func readPacket(r *bufio.Reader) (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}

	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > 1<<20 {
		return 0, nil, io.ErrUnexpectedEOF
	}

	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, err
	}

	return b[0], b[1:], nil
}

// shortTemp is a directory with a path short enough for a Unix socket.
func shortTemp() (string, error) { return os.MkdirTemp("", "mt") }

func removeAll(dir string) { _ = os.RemoveAll(dir) }
