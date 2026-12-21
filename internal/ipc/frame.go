// Package ipc is the local transport between SwitchPost role processes of
// one instance: Unix stream sockets in the instance's runtime directory,
// peer-credential checks before any byte is read, length-prefixed frames
// and a strict versioned handshake.
//
// A frame is a 4-octet big-endian payload length, a 1-octet type and the
// payload. Control frames carry one JSON object {"op": ..., "body": ...}
// with a fixed schema; content frames carry raw message octets. Unknown
// frame types, oversized frames, unknown JSON fields and trailing data close
// the connection. Errors never contain payload octets.
package ipc

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"time"
)

// FrameType identifies a frame's payload.
type FrameType byte

// Frame types.
const (
	FrameControl FrameType = 1
	FrameContent FrameType = 2
)

// Frame limits.
const (
	MaxControl = 64 << 10
	MaxContent = 256 << 10
	headerSize = 5
)

// Errors of the frame layer. They never contain payload octets.
var (
	ErrFrameTooLarge = errors.New("ipc: frame too large")
	ErrFrameType     = errors.New("ipc: unexpected frame type")
	ErrMalformed     = errors.New("ipc: malformed control frame")
)

// Message is a decoded control frame. Body is decoded by the receiver with
// DecodeBody once Op selected its schema.
type Message struct {
	Op   string          `json:"op"`
	Body json.RawMessage `json:"body,omitempty"`
}

// Conn frames one connection. It is not safe for concurrent use by more
// than one reader and one writer.
type Conn struct {
	nc net.Conn
	br *bufio.Reader
	bw *bufio.Writer
}

// NewConn wraps nc.
func NewConn(nc net.Conn) *Conn {
	return &Conn{nc: nc, br: bufio.NewReaderSize(nc, 64<<10), bw: bufio.NewWriterSize(nc, 64<<10)}
}

// NetConn returns the underlying connection.
func (c *Conn) NetConn() net.Conn { return c.nc }

// SetDeadline sets the read and write deadline of the connection.
func (c *Conn) SetDeadline(t time.Time) error { return c.nc.SetDeadline(t) }

// Close closes the connection.
func (c *Conn) Close() error { return c.nc.Close() }

// ReadFrame reads one frame. The payload is owned by the caller.
func (c *Conn) ReadFrame() (FrameType, []byte, error) {
	var hdr [headerSize]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return 0, nil, err
	}

	n := binary.BigEndian.Uint32(hdr[:4])
	t := FrameType(hdr[4])

	switch {
	case t == FrameControl && n <= MaxControl:
	case t == FrameContent && n > 0 && n <= MaxContent:
	case t == FrameContent && n == 0:
		return 0, nil, ErrMalformed
	case t == FrameControl || t == FrameContent:
		return 0, nil, ErrFrameTooLarge
	default:
		return 0, nil, ErrFrameType
	}

	p := make([]byte, n)
	if _, err := io.ReadFull(c.br, p); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}

		return 0, nil, err
	}

	return t, p, nil
}

// ReadMessage reads one control frame. A content frame is ErrFrameType.
func (c *Conn) ReadMessage() (Message, error) {
	t, p, err := c.ReadFrame()
	if err != nil {
		return Message{}, err
	}

	if t != FrameControl {
		return Message{}, ErrFrameType
	}

	return ParseMessage(p)
}

// ParseMessage decodes the payload of a control frame.
func ParseMessage(p []byte) (Message, error) {
	var m Message
	if err := strictDecode(p, &m); err != nil || m.Op == "" {
		return Message{}, ErrMalformed
	}

	return m, nil
}

// DecodeBody decodes a message body strictly into v.
func DecodeBody(m Message, v any) error {
	if len(m.Body) == 0 {
		return ErrMalformed
	}

	if err := strictDecode(m.Body, v); err != nil {
		return ErrMalformed
	}

	return nil
}

// strictDecode decodes one JSON object into v. The object must start with
// "{"; keys must match the field names exactly and appear once, at every
// level, so a peer cannot smuggle a second value past a check.
func strictDecode(p []byte, v any) error {
	if t := bytes.TrimLeft(p, " \t\r\n"); len(t) == 0 || t[0] != '{' {
		return ErrMalformed
	}

	if err := checkKeys(json.NewDecoder(bytes.NewReader(p)), reflect.TypeOf(v)); err != nil {
		return ErrMalformed
	}

	dec := json.NewDecoder(bytes.NewReader(p))
	dec.DisallowUnknownFields()

	if err := dec.Decode(v); err != nil {
		return err
	}

	// Exactly one value: anything but white space after it is malformed.
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return ErrMalformed
	}

	return nil
}

// WriteMessage buffers one control frame with op and body (nil for none).
func (c *Conn) WriteMessage(op string, body any) error {
	m := Message{Op: op}

	if body != nil {
		b, err := marshal(body)
		if err != nil {
			return fmt.Errorf("ipc: encode %s: %w", op, err)
		}

		m.Body = b
	}

	p, err := marshal(m)
	if err != nil {
		return fmt.Errorf("ipc: encode %s: %w", op, err)
	}

	if len(p) > MaxControl {
		return ErrFrameTooLarge
	}

	return c.writeFrame(FrameControl, p)
}

// marshal encodes v without HTML escaping, so that '&', '<' and '>' take
// one octet and frame budgets hold for printable ASCII.
func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(v); err != nil {
		return nil, err
	}

	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// WriteContent buffers p as content frames of at most MaxContent octets.
func (c *Conn) WriteContent(p []byte) error {
	for len(p) > 0 {
		n := min(len(p), MaxContent)
		if err := c.writeFrame(FrameContent, p[:n]); err != nil {
			return err
		}

		p = p[n:]
	}

	return nil
}

func (c *Conn) writeFrame(t FrameType, p []byte) error {
	var hdr [headerSize]byte

	binary.BigEndian.PutUint32(hdr[:4], uint32(len(p))) //nolint:gosec // bounded by MaxControl and MaxContent
	hdr[4] = byte(t)

	if _, err := c.bw.Write(hdr[:]); err != nil {
		return err
	}

	_, err := c.bw.Write(p)

	return err
}

// Flush writes buffered frames.
func (c *Conn) Flush() error { return c.bw.Flush() }

var (
	rawMessageType = reflect.TypeFor[json.RawMessage]()
	timeType       = reflect.TypeFor[time.Time]()
	errKeys        = errors.New("ipc: unexpected key")
)

// checkKeys walks one JSON value against t and refuses duplicate keys and
// keys that are not exactly a field's JSON name.
func checkKeys(dec *json.Decoder, t reflect.Type) error {
	t = deref(t)

	tok, err := dec.Token()
	if err != nil {
		return err
	}

	d, isDelim := tok.(json.Delim)

	switch {
	case t == rawMessageType || t.Kind() == reflect.Interface:
		return skip(dec, tok)
	case tok == nil || !isDelim:
		return nil // a scalar or null; Decode checks its type
	case t.Kind() == reflect.Struct && t != timeType && d == '{':
		return checkObject(dec, func(k string) (reflect.Type, bool) { return field(t, k) })
	case t.Kind() == reflect.Map && d == '{':
		return checkObject(dec, func(string) (reflect.Type, bool) { return t.Elem(), true })
	case (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) && d == '[':
		return checkArray(dec, t.Elem())
	default:
		return errKeys
	}
}

func deref(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	return t
}

func checkArray(dec *json.Decoder, elem reflect.Type) error {
	for dec.More() {
		if err := checkKeys(dec, elem); err != nil {
			return err
		}
	}

	_, err := dec.Token()

	return err
}

func checkObject(dec *json.Decoder, typeOf func(string) (reflect.Type, bool)) error {
	seen := map[string]bool{}

	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}

		k, _ := tok.(string)

		ft, ok := typeOf(k)
		if !ok || seen[k] {
			return errKeys
		}

		seen[k] = true

		if err := checkKeys(dec, ft); err != nil {
			return err
		}
	}

	_, err := dec.Token()

	return err
}

// field returns the type of the field whose JSON name is exactly k.
func field(t reflect.Type, k string) (reflect.Type, bool) {
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}

		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}

		if name == "" {
			name = f.Name
		}

		if name == k {
			return f.Type, true
		}
	}

	return nil, false
}

// skip consumes the rest of a value that started with tok.
func skip(dec *json.Decoder, tok json.Token) error {
	d, ok := tok.(json.Delim)
	if !ok || (d != '{' && d != '[') {
		return nil
	}

	for depth := 1; depth > 0; {
		t, err := dec.Token()
		if err != nil {
			return err
		}

		if d, ok := t.(json.Delim); ok {
			if d == '{' || d == '[' {
				depth++
			} else {
				depth--
			}
		}
	}

	return nil
}
