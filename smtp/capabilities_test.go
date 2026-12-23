package smtp

import (
	"context"
	"strings"
	"testing"
)

// withholder leaves the part of the offer that keep returns.
type withholder struct {
	Handler
	keep  func(Capabilities) Capabilities
	offer Capabilities
}

func (w *withholder) Hello(ctx context.Context, h Hello) Reply {
	w.offer = h.Offers()

	return w.Handler.Hello(ctx, h)
}

func (w *withholder) Capabilities() Capabilities { return w.keep(w.offer) }

// TestWithhold: an extension the handler leaves out is neither announced nor
// served, a lower SIZE holds, and the next hello offers everything again.
func TestWithhold(t *testing.T) {
	round := 0
	w := &withholder{Handler: &recHandler{}, keep: func(c Capabilities) Capabilities {
		if round++; round > 1 {
			return nil
		}

		out := Capabilities{}

		for k, v := range c {
			switch k {
			case "CHUNKING", "8BITMIME", "PIPELINING", "DSN":
			case "SIZE":
				out[k] = "100"
			default:
				out[k] = v
			}
		}

		return out
	}}

	cfg := ServerConfig{Hostname: "mx.example.test", MaxMessageBytes: 1000, EightBitMIME: true, SMTPUTF8: true, Chunking: true, DSN: true}

	out, _, _ := run(t, cfg, w, chunks("EHLO c.test\r\n", "MAIL FROM:<a@b.test> BODY=8BITMIME\r\n", "MAIL FROM:<a@b.test> SIZE=101\r\n", "MAIL FROM:<a@b.test> RET=HDRS\r\n",
		"EHLO c.test\r\n", "MAIL FROM:<a@b.test> BODY=8BITMIME SIZE=101 RET=HDRS\r\n", "QUIT\r\n"))

	first, rest, _ := strings.Cut(out, "250 ENHANCEDSTATUSCODES\r\n")
	for _, k := range []string{"CHUNKING", "8BITMIME", "PIPELINING", "SMTPUTF8", "DSN", "SIZE 1000"} {
		if strings.Contains(first, k) {
			t.Errorf("%s announced:\n%s", k, first)
		}
	}

	if !strings.Contains(first, "SIZE 100\r\n") || w.offer["SIZE"] != "1000" {
		t.Errorf("offer %v:\n%s", w.offer, first)
	}

	replies, second, _ := strings.Cut(rest, "250-mx.example.test")

	var codes []string
	for l := range strings.SplitSeq(strings.TrimSpace(replies), "\r\n") {
		codes = append(codes, l[:3])
	}

	if strings.Join(codes, " ") != "555 552 555" {
		t.Errorf("withheld extensions:\n%s", replies)
	}

	if !strings.Contains(second, "SIZE 1000\r\n") || !strings.Contains(second, "CHUNKING") || !strings.Contains(second, "\r\n250 2.") {
		t.Errorf("the next hello:\n%s", second)
	}
}

// TestWithheldSize: without SIZE in the offer MAIL takes no SIZE (RFC 1870 §4),
// and the limit itself stays.
func TestWithheldSize(t *testing.T) {
	s := &session{full: ServerConfig{MaxMessageBytes: 100}}
	s.restore()
	s.remove("SIZE")

	if !s.noSize || s.cfg.MaxMessageBytes != 100 {
		t.Errorf("SIZE withheld %t, limit %d", s.noSize, s.cfg.MaxMessageBytes)
	}

	s.offers("EHLO")

	if !s.noSize {
		t.Error("asking for the offer brought SIZE back")
	}

	s.restore()

	if s.noSize {
		t.Error("the next hello offers no SIZE")
	}
}
