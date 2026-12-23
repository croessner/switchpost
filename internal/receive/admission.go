package receive

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/smtp"
)

// Admission counters (ARCHITECTURE "SMTP framing and admission
// safeguards", "Work before acceptance"): process-local per instance and
// client across its listeners and reconnects, in sliding windows kept as
// buckets, so an entry has a fixed size whatever the limits. The counters
// live on the role, so a reload keeps the running windows; each check
// reads the limits of the session's generation.

// admissionBuckets splits a window into slots; a count leaves the window
// up to one slot late, never early. A window touches one slot more than
// it has buckets (the partly covered oldest). admissionMaxSlots bounds a
// window's slots while generations with different windows overlap;
// beyond it the two oldest slots merge, so counts leave late, never
// early. admissionGenerationTTL is how long a window of a generation
// keeps the counts it needs after its last check: the longest session.
const (
	admissionBuckets       = 10
	admissionMaxSlots      = 64
	admissionGenerationTTL = int64(6 * time.Hour)
)

// Limits a refusal names, as metric label values.
const (
	limitRcptAttempts     = "rcpt_attempts"
	limitRcptRejections   = "rcpt_rejections"
	limitClientEntries    = "client_entries"
	limitConnections      = "connections_per_ip"
	limitConnectionStarts = "connection_starts"
	limitTLSStarts        = "tls_starts"
	limitAuthAttempts     = "auth_attempts"
)

// replyConnections refuses a connection over a client limit before the
// greeting; 421 closes it (RFC 5321 §3.8).
var replyConnections = smtp.Reply{Code: 421, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 0}, Lines: []string{"Too many connections from your address, try again later"}}

// replyTableFull refuses a client the full client table has no room for; it
// says nothing about the client's own behavior (RFC 3463 4.3.2).
var replyTableFull = smtp.Reply{Code: 421, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 3, Detail: 2}, Lines: []string{"Service busy, try again later"}}

// replyRcptBusy is replyTableFull for an RCPT command, at its reply boundary.
var replyRcptBusy = smtp.Reply{Code: 451, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 3, Detail: 2}, Lines: []string{"Service busy, try again later"}}

// replyAdmission refuses a counted command temporarily at its own reply
// boundary; the session's error budget closes a client that goes on.
var replyAdmission = smtp.Reply{Code: 450, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 1}, Lines: []string{"Too many recipient attempts, try again later"}}

// window is one sliding count in slots. A slot holds the events up to
// its end, a time independent of any window length, so generations with
// different windows share the counts: each reads them with its own
// window. A slot is dropped only when no window still in use (keep, the
// longest) counts it, so a shorter generation writing never drops what
// a longer one needs.
type window struct {
	slots []slot
}

type slot struct {
	end   int64 // Unix nanoseconds; the slot holds events before it
	width int64 // the slot width of the generation that opened it
	n     int64
}

// span is the window of limits a in nanoseconds, its slot width, and
// keep, the longest window in use, which decides what may be dropped.
type span struct{ win, width, keep int64 }

func spanOf(a config.Admission) span {
	win := int64(a.Window.Std())
	width := win / admissionBuckets

	if width < int64(time.Millisecond) {
		width = int64(time.Millisecond)
	}

	return span{win: win, width: width, keep: win}
}

// live reports whether sl still counts at now in a window of win.
func (sl slot) live(now, win int64) bool { return sl.n > 0 && sl.end > now-win }

func (w *window) sum(now int64, sp span) int64 {
	var n int64

	for _, sl := range w.slots {
		if sl.live(now, sp.win) {
			n += sl.n
		}
	}

	return n
}

// add counts one event at now. The newest slot takes it while it is
// open and no wider than this generation's slots, so a shorter window
// never puts new events into a longer window's slot.
func (w *window) add(now int64, sp span) {
	if k := len(w.slots); k > 0 {
		if cur := &w.slots[k-1]; now < cur.end && cur.width <= sp.width {
			cur.n++

			return
		}
	}

	kept := w.slots[:0]

	for _, sl := range w.slots {
		if sl.live(now, sp.keep) {
			kept = append(kept, sl)
		}
	}

	w.slots = append(kept, slot{end: (now/sp.width + 1) * sp.width, width: sp.width, n: 1})

	if len(w.slots) > admissionMaxSlots {
		w.merge()
	}
}

// merge adds the slot that ends first to the one that ends next, which
// ends later, so its events leave late rather than early.
func (w *window) merge() {
	first, next := -1, -1

	for i, sl := range w.slots {
		switch {
		case first < 0 || sl.end < w.slots[first].end:
			first, next = i, first
		case next < 0 || sl.end < w.slots[next].end:
			next = i
		}
	}

	w.slots[next].n += w.slots[first].n
	w.slots = append(w.slots[:first], w.slots[first+1:]...)
}

// clientCounts are the windows of one client.
type clientCounts struct {
	rcpts, rejections, starts, tls, auth window
	open                                 int64 // open connections; the entry is kept while any is
}

// idle reports whether c holds nothing at now: no open connection and no
// count that any window in use still needs.
func (c *clientCounts) idle(now int64, sp span) bool {
	if c.open > 0 {
		return false
	}

	for _, w := range []*window{&c.rcpts, &c.rejections, &c.starts, &c.tls, &c.auth} {
		for _, sl := range w.slots {
			if sl.live(now, sp.keep) {
				return false
			}
		}
	}

	return true
}

// admissionProbe bounds the entries a full table examines for one new
// client, so refusing on saturation stays cheap for everyone else.
const admissionProbe = 32

// admission holds the counters of every client of the instance.
type admission struct {
	mu      sync.Mutex
	clients map[netip.Prefix]*clientCounts
	now     func() time.Time
	// windows are the window lengths in use, with the time each was last
	// checked; a few entries, one per generation's window.
	windows map[int64]int64
}

func newAdmission() *admission {
	return &admission{clients: map[netip.Prefix]*clientCounts{}, now: time.Now, windows: map[int64]int64{}}
}

// span is spanOf(a) at now with keep, the longest window checked within
// admissionGenerationTTL, and new slots wide enough for keep; b.mu is
// held. A shorter window then reads its counts up to one such slot
// late.
func (b *admission) span(now int64, a config.Admission) span {
	sp := spanOf(a)
	b.windows[sp.win] = now

	for win, last := range b.windows {
		switch {
		case last < now-admissionGenerationTTL:
			delete(b.windows, win)
		case win > sp.keep:
			sp.keep = win
		}
	}

	// Slots at least this wide keep every count the longest window needs
	// within admissionMaxSlots, so merging stays a transition and never
	// keeps moving counts forward under steady traffic.
	sp.width = max(sp.width, sp.keep/(admissionMaxSlots-2))

	return sp
}

// clientKey is the address, an IPv6 address by its /64, so rotating
// addresses within one network does not open new budgets; ok is false for
// a client without an address (a Unix socket), which is not counted.
func clientKey(client string) (netip.Prefix, bool) {
	a, err := netip.ParseAddr(client)
	if err != nil {
		return netip.Prefix{}, false
	}

	a = a.Unmap()
	if a.Is4() {
		return netip.PrefixFrom(a, 32), true
	}

	p, err := a.Prefix(64)

	return p, err == nil
}

// entry returns the counts of key, adding them when there is room; b.mu
// is held. A full table examines at most admissionProbe entries (Go
// starts each map iteration at a random place) and removes the idle
// ones; when none is, the new client is refused.
func (b *admission) entry(key netip.Prefix, now int64, sp span, max int64) *clientCounts {
	if c, ok := b.clients[key]; ok {
		return c
	}

	if int64(len(b.clients)) >= max {
		probed := 0

		for k, c := range b.clients {
			if c.idle(now, sp) {
				delete(b.clients, k)
			}

			if probed++; probed >= admissionProbe {
				break
			}
		}

		if int64(len(b.clients)) >= max {
			return nil
		}
	}

	c := &clientCounts{}
	b.clients[key] = c

	return c
}

// rcpt counts an RCPT of client before it is decided. It returns the
// limit that refuses it, or "" when it may proceed: a client at its
// rejection limit is refused before any lookup, and every RCPT that
// proceeds counts as an attempt.
func (b *admission) rcpt(client string, a config.Admission) string {
	key, ok := clientKey(client)
	if !ok || b == nil || a.MaxRcptRejections <= 0 && a.MaxRcptAttempts <= 0 {
		return ""
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.now().UnixNano()
	sp := b.span(now, a)

	c := b.entry(key, now, sp, a.MaxClientEntries)
	if c == nil {
		return limitClientEntries
	}

	switch {
	case a.MaxRcptRejections > 0 && c.rejections.sum(now, sp) >= a.MaxRcptRejections:
		return limitRcptRejections
	case a.MaxRcptAttempts > 0 && c.rcpts.sum(now, sp) >= a.MaxRcptAttempts:
		return limitRcptAttempts
	}

	c.rcpts.add(now, sp)

	return ""
}

// rejected counts a recipient refused as unknown or as relay denied.
func (b *admission) rejected(client string, a config.Admission) {
	key, ok := clientKey(client)
	if !ok || b == nil {
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if c := b.clients[key]; c != nil {
		now := b.now().UnixNano()
		c.rejections.add(now, b.span(now, a))
	}
}

// take counts one unit of work of client in w (selected from its
// counts) when the window has room below max, and returns the limit
// that refuses it otherwise. max <= 0 is not checked.
func (b *admission) take(client string, a config.Admission, limit string, max int64, w func(*clientCounts) *window) string {
	key, ok := clientKey(client)
	if !ok || b == nil || max <= 0 {
		return ""
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.now().UnixNano()
	sp := b.span(now, a)

	c := b.entry(key, now, sp, a.MaxClientEntries)
	if c == nil {
		return limitClientEntries
	}

	cw := w(c)
	if cw.sum(now, sp) >= max {
		return limit
	}

	cw.add(now, sp)

	return ""
}

// active counts the open connections of client, 0 when it is not counted.
func (b *admission) active(client string) int64 {
	key, ok := clientKey(client)
	if b == nil || !ok {
		return 0
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if c := b.clients[key]; c != nil {
		return c.open
	}

	return 0
}

// connect admits a new connection of client: its open connections and
// its connection starts. On success the returned function ends the
// connection; on refusal it names the limit.
func (b *admission) connect(client string, a config.Admission) (func(), string) {
	key, ok := clientKey(client)
	if !ok || b == nil || a.MaxConnectionsPerIP <= 0 && a.MaxConnectionStarts <= 0 {
		return func() {}, ""
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.now().UnixNano()
	sp := b.span(now, a)

	c := b.entry(key, now, sp, a.MaxClientEntries)
	if c == nil {
		return nil, limitClientEntries
	}

	switch {
	case a.MaxConnectionsPerIP > 0 && c.open >= a.MaxConnectionsPerIP:
		return nil, limitConnections
	case a.MaxConnectionStarts > 0 && c.starts.sum(now, sp) >= a.MaxConnectionStarts:
		return nil, limitConnectionStarts
	}

	c.starts.add(now, sp)
	c.open++

	var once sync.Once

	return func() {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()

			c.open--
		})
	}, ""
}

// tlsStart counts a TLS handshake of client.
func (b *admission) tlsStart(client string, a config.Admission) string {
	return b.take(client, a, limitTLSStarts, a.MaxTLSStarts, func(c *clientCounts) *window { return &c.tls })
}

// authAttempt counts an AUTH exchange of client.
func (b *admission) authAttempt(client string, a config.Admission) string {
	return b.take(client, a, limitAuthAttempts, a.MaxAuthAttempts, func(c *clientCounts) *window { return &c.auth })
}

// rcptExempt reports whether client is in one of the exempt prefixes.
func rcptExempt(client string, cidrs []string) bool {
	a, err := netip.ParseAddr(client)

	return err == nil && len(cidrs) > 0 && inPrefixes(prefixes(cidrs), a)
}

// replyAuthAdmission refuses an AUTH command of a client over its limit
// before the exchange (RFC 4954 §6).
var replyAuthAdmission = smtp.Reply{Code: 454, Enhanced: smtp.EnhancedCode{Class: 4, Subject: 7, Detail: 0}, Lines: []string{"Temporary authentication failure"}}

// Gate charges AUTH and RCPT commands to the client's admission windows
// before the SMTP core parses them (smtp.CommandGate), so malformed and
// failed attempts count across reconnects. An authenticated session's
// recipients are not counted; a refused RCPT has no parsed address, so
// it reaches no recipient hook.
func (s *session) Gate(_ context.Context, verb string) smtp.Reply {
	if s.adm == nil {
		return smtp.Reply{}
	}

	switch verb {
	case "AUTH":
		if limit := s.adm.authAttempt(s.client, s.admLimits); limit != "" {
			s.admissionRefused(limit)

			return replyAuthAdmission
		}
	case "RCPT":
		if s.account() != "" || s.admExempt {
			return smtp.Reply{}
		}

		if limit := s.adm.rcpt(s.client, s.admLimits); limit != "" {
			s.admissionRefused(limit)

			if limit == limitClientEntries {
				return replyRcptBusy
			}

			return replyAdmission
		}
	}

	return smtp.Reply{}
}

// admissionRefused counts a refusal and logs the first of the session,
// with the limit and never the address, account or recipient.
func (s *session) admissionRefused(limit string) {
	s.tel.admission(s.listener, limit)

	if !s.admNoted {
		s.admNoted = true
		s.logger().Info("command refused by admission limit", "listener", s.listener, "limit", limit)
	}
}
