package smtp

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

const ehloChunking = "250-peer.test\r\n250-8BITMIME\r\n250-CHUNKING\r\n250 ENHANCEDSTATUSCODES\r\n"

// TestClientChunking (RFC 3030 §2, M11.1): content goes in counted chunks
// without transparency, each answered before the next; only the empty last
// chunk, sent after the handoff-risk hook, can make the peer accept.
func TestClientChunking(t *testing.T) {
	cfg := clientConfig()
	cfg.Chunking = true

	big := strings.Repeat(strings.Repeat("a", 62)+"\r\n", chunkSize/64) // one full chunk
	env := envelope("a@x.test", "b@y.test")
	before := func(replies ...string) []step {
		return chunks(append([]string{"220 p\r\n", ehloChunking, "250 ok\r\n", "250 ok\r\n"}, replies...)...)
	}

	for name, tc := range map[string]struct {
		content, want, outcome string
		steps                  []step
		terminated             bool
	}{
		"one chunk": {
			"Hi\r\n.dot\r\n", "BDAT 10\r\nHi\r\n.dot\r\nBDAT 0 LAST\r\nQUIT\r\n", "accepted@final",
			before("250 10 octets\r\n", "250 2.0.0 queued\r\n", "221 bye\r\n"), true,
		},
		"no content": {"", "BDAT 0 LAST\r\nQUIT\r\n", "accepted@final", before("250 queued\r\n", "221 bye\r\n"), true},
		"two chunks": {
			big + "x\r\n", "BDAT 262144\r\n" + big + "BDAT 3\r\nx\r\nBDAT 0 LAST\r\nQUIT\r\n", "accepted@final",
			before("250 ok\r\n", "250 ok\r\n", "250 queued\r\n", "221 bye\r\n"), true,
		},
		"first chunk refused": {
			big + "x\r\n", "BDAT 262144\r\n" + big + "QUIT\r\n", "permanent@data",
			before("554 5.6.0 no\r\n", "221 bye\r\n"), false,
		},
		"last content refused":   {"x\r\n", "BDAT 3\r\nx\r\nQUIT\r\n", "temporary@data", before("452 4.3.1 full\r\n", "221 bye\r\n"), false},
		"strange chunk reply":    {"x\r\n", "BDAT 3\r\nx\r\n", "temporary@data", before("354 go\r\n"), false},
		"no reply to the chunk":  {"x\r\n", "BDAT 3\r\nx\r\n", "temporary@content", before(), false},
		"final refusal":          {"x\r\n", "BDAT 3\r\nx\r\nBDAT 0 LAST\r\nQUIT\r\n", "permanent@final", before("250 ok\r\n", "550 5.7.1 no\r\n", "221 bye\r\n"), true},
		"no final reply":         {"x\r\n", "BDAT 3\r\nx\r\nBDAT 0 LAST\r\n", "uncertain@final", before("250 ok\r\n"), true},
		"bare LF":                {"x\ny\r\n", "", "permanent@content", before(), false},
		"no line end at the end": {"x", "", "permanent@content", before(), false},
	} {
		risk := 0
		res, c := send(t, cfg, env, tc.content, Hooks{BeforeFinalDot: func([]int) error {
			risk++

			return nil
		}}, tc.steps)

		_, got, _ := strings.Cut(c.out.String(), "RCPT TO:<b@y.test>\r\n")
		if got != tc.want || outcomes(res) != tc.outcome || res.Terminated != tc.terminated || (risk == 1) != tc.terminated {
			t.Errorf("%s: %s, terminated %v, hook %d, sent %.200q", name, outcomes(res), res.Terminated, risk, got)
		}
	}

	// The hook's error leaves the message unfinished.
	res, c := send(t, cfg, env, "x\r\n", Hooks{BeforeFinalDot: func([]int) error { return errors.New("no lease") }}, before("250 ok\r\n"))
	if strings.Contains(c.out.String(), "LAST") || outcomes(res) != "temporary@content" {
		t.Errorf("%s %q", outcomes(res), c.out.String())
	}

	// Not offered, or not wanted: DATA.
	off := cfg
	off.Chunking = false

	for _, tc := range []struct {
		cfg  ClientConfig
		ehlo string
	}{{off, ehloChunking}, {cfg, ehloFull}} {
		_, c := send(t, tc.cfg, env, "x\r\n", Hooks{}, chunks("220 p\r\n", tc.ehlo, "250 ok\r\n", "250 ok\r\n", "354 go\r\n", "250 queued\r\n", "221 bye\r\n"))
		if !strings.Contains(c.out.String(), "DATA\r\n") || strings.Contains(c.out.String(), "BDAT") {
			t.Errorf("%q", c.out.String())
		}
	}
}

// TestClientServerChunking sends chunked messages between this client and
// this server, over SMTP and LMTP.
func TestClientServerChunking(t *testing.T) {
	for _, lmtp := range []bool{false, true} {
		content := strings.Repeat(".line\r\n", 100000)

		h := &recHandler{}
		done := make(chan struct{})

		a, b := net.Pipe()

		go func() {
			defer close(done)
			defer func() { _ = b.Close() }()

			cfg := ServerConfig{Hostname: "mx.example.test", MaxMessageBytes: 1 << 20, Chunking: true, LMTP: lmtp}
			_ = cfg.Serve(context.Background(), b, h)
		}()

		cc := ClientConfig{LocalName: "out.example.test", Chunking: true, LMTP: lmtp}
		res := cc.Send(context.Background(), a, envelope("a@x.test", "b@y.test"), bufio.NewReader(strings.NewReader(content)), Hooks{})
		_ = a.Close()

		<-done

		if outcomes(res) != "accepted@final" || len(h.bodies) != 1 || h.bodies[0] != content {
			t.Errorf("LMTP %v: %s, %d messages, %v", lmtp, outcomes(res), len(h.bodies), res.Err)
		}
	}
}
