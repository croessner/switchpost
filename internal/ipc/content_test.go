package ipc

import (
	"errors"
	"io"
	"net"
	"testing"
)

func pipeWrite(t *testing.T, write func(c *Conn)) *Conn {
	t.Helper()

	a, b := net.Pipe()

	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })

	go func() {
		c := NewConn(a)
		write(c)
		_ = c.Flush()
		_ = a.Close()
	}()

	return NewConn(b)
}

func TestContentReader(t *testing.T) {
	big := make([]byte, MaxContent+10)
	for i := range big {
		big[i] = byte(i)
	}

	c := pipeWrite(t, func(c *Conn) {
		_ = c.WriteContent(big)
		_ = c.WriteMessage("end", map[string]int{"length": len(big)})
		_ = c.WriteMessage("next", nil)
	})

	r := c.Content("end")

	got, err := io.ReadAll(r)
	if err != nil || len(got) != len(big) || got[MaxContent] != big[MaxContent] {
		t.Fatalf("%v %d", err, len(got))
	}

	if m, ok := r.Last(); !ok || m.Op != "end" {
		t.Fatalf("last %+v", m)
	}

	// The connection stays in sync after the end frame.
	if m, err := c.ReadMessage(); err != nil || m.Op != "next" {
		t.Fatalf("%+v %v", m, err)
	}
}

func TestContentReaderEnds(t *testing.T) {
	c := pipeWrite(t, func(c *Conn) {
		_ = c.WriteContent([]byte("abc"))
		_ = c.WriteMessage("error", map[string]string{"code": "integrity"})
	})

	r := c.Content("end")
	if err := r.Drain(); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("interrupted: %v", err)
	}

	if m, _ := r.Last(); m.Op != "error" {
		t.Fatalf("last %+v", m)
	}

	c = pipeWrite(t, func(c *Conn) { _ = c.WriteContent([]byte("abc")) })
	if err := c.Content("end").Drain(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("connection end is not the end of content: %v", err)
	}

	if _, ok := c.Content("end").Last(); ok {
		t.Fatal("last without a control frame")
	}
}

// Strict decoding refuses null bodies, duplicate and inexact keys at every
// level (review m11).
func TestStrictDecode(t *testing.T) {
	type inner struct {
		A string `json:"a"`
	}

	type body struct {
		Name  string  `json:"name"`
		Items []inner `json:"items"`
	}

	bad := []string{
		`null`, `[]`, `"x"`,
		`{"name":"a","name":"b"}`,
		`{"NAME":"a"}`,
		`{"items":[{"a":"x","a":"y"}]}`,
		`{"items":[{"A":"x"}]}`,
		`{"items":{"a":"x"}}`,
		`{"name":"a"} {}`,
	}

	for _, in := range bad {
		var b body
		if err := DecodeBody(Message{Op: "x", Body: []byte(in)}, &b); err == nil {
			t.Errorf("%s accepted", in)
		}
	}

	var b body
	if err := DecodeBody(Message{Op: "x", Body: []byte(` {"name":"a","items":[{"a":"x"}],"items2":null}`)}, &b); err == nil {
		t.Error("unknown key accepted")
	}

	if err := DecodeBody(Message{Op: "x", Body: []byte(`{"name":"a","items":[{"a":"x"}]}`)}, &b); err != nil || b.Items[0].A != "x" {
		t.Errorf("valid body: %v", err)
	}

	if _, err := ParseMessage([]byte(`{"op":"x","OP":"y"}`)); err == nil {
		t.Error("case-folded duplicate op accepted")
	}
}
