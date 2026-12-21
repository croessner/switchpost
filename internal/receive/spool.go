package receive

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"unicode/utf8"

	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/luareg"
	"github.com/croessner/switchpost/smtp"
)

// SpoolDirectory is receive's private directory below the runtime
// directory for messages that content-stage entries read.
const SpoolDirectory = "receive-spool"

// spool is one spooled message: a private file, removed after the
// transaction.
type spool struct {
	f      *os.File
	n      int64
	edited bool // a Milter change replaced the content
}

// errUnsafeSpool marks a spool path that is not a real directory owned
// by this process with mode 0700.
var errUnsafeSpool = errors.New("spool: not a private directory of this user")

// checkSpool accepts only a real directory, not a symbolic link, owned
// by the effective user and closed to everyone else.
func checkSpool(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}

	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || st.Uid != uint32(os.Geteuid()) || fi.Mode().Perm() != 0o700 { //nolint:gosec // user IDs are non-negative
		return errUnsafeSpool
	}

	return nil
}

// clearSpool removes leftovers of an earlier run. The directory itself
// is created only when a content-stage entry first needs it, so a role
// without such entries needs no write access to the runtime directory.
func clearSpool(dir string) error {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err := checkSpool(dir); err != nil {
		return err
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}

	for _, e := range entries {
		if !e.Type().IsRegular() {
			return fmt.Errorf("spool: unexpected entry %q", e.Name())
		}

		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}

	return nil
}

// openSpool opens a spool file when an end-of-message entry needs the
// content; nil otherwise.
func (s *session) openSpool() (*spool, error) {
	if s.pending == nil {
		return nil, nil //nolint:nilnil // no spool is the common case
	}

	if s.p.SpoolDir == "" {
		return nil, errors.New("no spool directory")
	}

	if err := os.Mkdir(s.p.SpoolDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("spool: %w", err)
	}

	if err := checkSpool(s.p.SpoolDir); err != nil {
		return nil, err
	}

	f, err := os.CreateTemp(s.p.SpoolDir, "msg-*")
	if err != nil {
		return nil, fmt.Errorf("spool: %w", err)
	}

	return &spool{f: f}, nil
}

func (sp *spool) remove() {
	if sp == nil {
		return
	}

	_ = sp.f.Close()
	_ = os.Remove(sp.f.Name())
}

// needsContent reports whether an entry of the stage reads content: an
// enforced one, or an observed inline one (a Milter dialogue). Other
// observed entries never change the path.
func (st *stage) needsContent() bool {
	return st.contentEntry(true)
}

// enforcedNeedsContent reports whether an enforced entry reads content;
// without one a failed spool only costs the observed entries their view.
func (st *stage) enforcedNeedsContent() bool {
	return st.contentEntry(false)
}

func (st *stage) contentEntry(observedInline bool) bool {
	for _, c := range st.rules {
		if c.ext != nil && (c.mode != "observe" || (observedInline && c.ext.inline())) && c.ext.ext.needsContent() {
			return true
		}
	}

	return false
}

// receiveContent reads the message into the spool or, without one,
// straight to cleanup. done reports a final reply: a content error, a
// lost client or a failed write.
func (s *session) receiveContent(ctx context.Context, body io.Reader, h hash.Hash, scan *headerScan, sp *spool) (int64, smtp.Reply, bool) {
	buf := make([]byte, ipc.MaxContent)
	ck := s.chunker()

	var n int64

	for {
		k, err := body.Read(buf)
		if k > 0 && ck.latch() == "" {
			// Each read still reaches cleanup at once, so a slow sender's
			// content keeps moving; the pieces are
			// inspected apart from it, before the end frame.
			if ck.feed(ctx, buf[:k]) {
				// Latched: cleanup gives the content up now, the rest is
				// read and dropped, so the DATA framing stays in step
				// (ARCHITECTURE "inbound.body_chunk").
				_ = s.cancel()
			}
		}

		if k > 0 && ck.latch() == "" {
			n += int64(k)
			_, _ = h.Write(buf[:k])

			scan.write(buf[:k])

			if !s.sink(sp, buf[:k]) {
				return n, replyUnavailable, true
			}
		}

		if errors.Is(err, io.EOF) && ck.latch() == "" && ck.flush(ctx) {
			_ = s.cancel()
		}

		switch {
		case err != nil && ck.latch() != "":
			// Cleanup already gave the content up.
			return n, chunkReply(ck.latch()), true
		case errors.Is(err, io.EOF):
			return n, smtp.Reply{}, false
		case err != nil:
			// Content error or lost client: never publishable.
			return n, s.cancel(), true
		}
	}
}

// maxBodyChunk bounds the piece of content one inbound.body_chunk call
// sees; chunkSize lowers it to what every binding's input limit takes.
const maxBodyChunk = 16 << 10

// chunkSize is the piece size for the inbound.body_chunk calls: JSON may
// encode an octet in up to six (a control character as \u00XX), and the
// other fields and meta need room, so the smallest effective
// lua.max_input_bytes of the calls decides. The
// configuration refuses a binding whose limit cannot hold the smallest
// piece.
// Only enforced calls decide it: an observed call cuts its own smaller
// pieces from each, so enabling observation never changes how enforced
// calls see the content.
func (r *rules) chunkSize() int {
	size, observed := int64(maxBodyChunk), int64(maxBodyChunk)

	for _, c := range r.calls["inbound.body_chunk"] {
		if c.mode == "observe" {
			observed = min(observed, callChunk(c))
		} else {
			size = min(size, callChunk(c))
		}
	}

	if !r.enforcedChunks() {
		size = observed
	}

	return int(size)
}

// enforcedChunks reports an enforced inbound.body_chunk call.
func (r *rules) enforcedChunks() bool {
	for _, c := range r.calls["inbound.body_chunk"] {
		if c.mode != "observe" {
			return true
		}
	}

	return false
}

// callChunk is the largest piece a call's input takes.
func callChunk(c luaCall) int64 {
	size := int64(maxBodyChunk)

	if e, ok := c.ext.ext.(*luaEntry); ok {
		size = min(size, (e.b.MaxInput-ChunkOverhead)/6)
	}

	return max(size, MinBodyChunk)
}

// chunkGate runs the inbound.body_chunk calls over one piece in order:
// an enforced call sees it whole, an observed one in sub-pieces its input
// takes. The first result other than continue decides.
func (r *rules) chunkGate(ctx context.Context, f sessionFacts, piece []byte, offset int64) string {
	for _, c := range r.calls["inbound.body_chunk"] {
		if c.mode != "observe" {
			if a := r.entryAction(ctx, c.ext, c.mode, c.id, f, extRequest{stage: "body_chunk", chunk: piece, offset: offset}); a != "continue" {
				return a
			}

			continue
		}

		for _, w := range subPieces(piece, int(callChunk(c))) {
			r.entryAction(ctx, c.ext, c.mode, c.id, f, extRequest{stage: "body_chunk", chunk: piece[w[0]:w[1]], offset: offset + int64(w[0])})
		}
	}

	return "continue"
}

// ChunkOverhead and MinBodyChunk are luareg's, which the configuration
// checks a body_chunk binding's input limit against.
const (
	ChunkOverhead = luareg.BodyChunkOverhead
	MinBodyChunk  = luareg.BodyChunkMin
)

// chunker cuts the content into inspection pieces. A piece repeats the
// last quarter of the previous one, so a pattern shorter than that which
// straddles a boundary is still seen whole, and never ends inside a
// UTF-8 sequence.
type chunker struct {
	s       *session
	size    int
	buf     []byte
	start   int64  // offset of buf[0] in the message
	fresh   int    // octets of buf not inspected yet
	latched string // the first result other than continue
}

// chunker is the session's piece cutter, or nil without body_chunk
// calls.
func (s *session) chunker() *chunker {
	// A prepared copy (M6.1) passes no content check of its own.
	if s.prepared || !s.p.Rules.hasCalls("inbound.body_chunk") {
		return nil
	}

	size := s.p.Rules.chunkSize()

	return &chunker{s: s, size: size, buf: make([]byte, 0, size)}
}

// latch is the latched result, or "" (also without body_chunk calls).
func (c *chunker) latch() string {
	if c == nil {
		return ""
	}

	return c.latched
}

// feed adds content and inspects every full piece; true reports a latch.
func (c *chunker) feed(ctx context.Context, p []byte) bool {
	if c == nil {
		return false
	}

	for len(p) > 0 {
		take := min(c.size-len(c.buf), len(p))
		c.buf, p, c.fresh = append(c.buf, p[:take]...), p[take:], c.fresh+take

		if len(c.buf) == c.size && c.inspect(ctx, runeCut(c.buf)) {
			return true
		}
	}

	return false
}

// flush inspects what is left at the end of the content; true reports a
// latch.
func (c *chunker) flush(ctx context.Context) bool {
	if c == nil || c.fresh == 0 {
		return false
	}

	return c.inspect(ctx, len(c.buf))
}

// inspect calls on buf[:cut] and keeps its last quarter, and the octets
// past cut, for the next piece.
func (c *chunker) inspect(ctx context.Context, cut int) bool {
	a := c.s.p.Rules.chunkGate(ctx, c.s.facts(), c.buf[:cut], c.start)
	if a != "continue" {
		c.latched = a

		return true
	}

	keep := max(cut-c.size/4, 0)
	for i := 0; i < utf8.UTFMax-1 && keep < cut && !utf8.RuneStart(c.buf[keep]); i++ {
		keep++ // the overlap starts on a rune too
	}

	c.fresh = len(c.buf) - cut
	c.buf = append(c.buf[:0], c.buf[keep:]...)
	c.start += int64(keep)

	return false
}

// subPieces cuts piece into windows of at most step octets as the
// chunker cuts the content: each repeats the last quarter of the one
// before and none starts or ends inside a UTF-8 sequence.
func subPieces(piece []byte, step int) [][2]int {
	var out [][2]int

	for start := 0; start < len(piece); {
		end := min(start+step, len(piece))
		if end < len(piece) {
			end = start + runeCut(piece[start:end])
		}

		out = append(out, [2]int{start, end})

		if end == len(piece) {
			break
		}

		next := max(end-step/4, start+1)
		for i := 0; i < utf8.UTFMax-1 && next < end && !utf8.RuneStart(piece[next]); i++ {
			next++
		}

		start = next
	}

	return out
}

// runeCut is len(p) less an incomplete UTF-8 sequence at its end.
func runeCut(p []byte) int {
	for i := len(p) - 1; i >= 0 && i >= len(p)-utf8.UTFMax; i-- {
		if utf8.RuneStart(p[i]) {
			if !utf8.FullRune(p[i:]) {
				return i
			}

			break
		}
	}

	return len(p)
}

// chunkReply answers a latched inbound.body_chunk refusal with the
// message replies.
func chunkReply(action string) smtp.Reply {
	if action == "reject" {
		return replyMessageDenied
	}

	return replyDataDefer
}

// sink writes one chunk to the spool or to cleanup. Content to cleanup
// is flushed per chunk, so a slow sender's content keeps moving to the
// queue.
func (s *session) sink(sp *spool, p []byte) bool {
	if sp != nil {
		if _, err := sp.f.Write(p); err != nil {
			s.p.Rules.log.Error("spool write failed", "error", err)
			_ = s.cancel()

			return false
		}

		sp.n += int64(len(p))

		return true
	}

	if err := s.c.WriteContent(p); err != nil || s.c.Flush() != nil {
		s.closeCleanup()

		return false
	}

	return true
}

// streamSpool sends the spooled message to cleanup.
func (s *session) streamSpool(sp *spool) bool {
	buf := make([]byte, ipc.MaxContent)
	r := io.NewSectionReader(sp.f, 0, sp.n)

	for {
		k, err := r.Read(buf)
		if k > 0 {
			if werr := s.c.WriteContent(buf[:k]); werr != nil || s.c.Flush() != nil {
				return false
			}
		}

		if errors.Is(err, io.EOF) {
			return true
		}

		if err != nil {
			return false
		}
	}
}

// digest is the length and SHA-256 of the spooled message.
func (sp *spool) digest() (int64, hash.Hash, error) {
	h := sha256.New()

	n, err := io.Copy(h, io.NewSectionReader(sp.f, 0, sp.n))

	return n, h, err
}
