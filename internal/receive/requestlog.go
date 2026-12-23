package receive

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/timing"
	"github.com/croessner/switchpost/smtp"
)

// The lines of the operational log about requests (ARCHITECTURE "Operational logging
// and identities"): "recipient" for every RCPT, "message" for every message, "request
// refused" for any other refusal, those of the SMTP layer included, and "session ended". They hold the metadata as it
// was sent, and no secret, header field or content.

// clock measures one command, or one message from its MAIL on.
type clock struct {
	start  time.Time
	totals *timing.Totals
}

func newClock(up *timing.Totals) clock {
	return clock{start: time.Now(), totals: &timing.Totals{Up: up}}
}

func (c clock) with(ctx context.Context) context.Context { return timing.WithTotals(ctx, c.totals) }

func (c clock) attrs() []any {
	return append([]any{slog.Duration("duration", time.Since(c.start))}, c.totals.Attrs()...)
}

// who are the fields that say who asked, on every line.
func (s *session) who() []any {
	out := []any{"session", s.sid, "listener", s.listener, "client", s.client}

	add := func(key, value string) {
		if value != "" {
			out = append(out, key, value)
		}
	}

	if s.hooks != nil {
		if s.hooks.conn.clientPort != 0 {
			out = append(out, "client_port", s.hooks.conn.clientPort)
		}

		if s.hooks.conn.server.IsValid() {
			add("server", s.hooks.conn.server.String())
		}
	}

	add("client_name", s.clientName)

	if s.peer.IsValid() && s.peer.Unmap() != s.clientAddr.Unmap() {
		out = append(out, "peer", s.peer.String(), "client_from", clientSource(s))
	}

	add("helo", s.helo)
	add("protocol", s.protocol)

	if s.tls != nil {
		out = append(out, "tls", strings.TrimPrefix(s.tls.Version, "TLS "), "cipher", s.tls.Cipher)
	}

	if a := s.account(); a != "" {
		out = append(out, "account", a, "mechanism", s.auth.mech)
	}

	add("partner", s.partner)
	add("service", s.service)

	return out
}

// clientSource says who named a client that is not the peer.
func clientSource(s *session) string {
	if s.delegated {
		return "xclient"
	}

	return "proxy"
}

func replyAttrs(rp smtp.Reply) []any {
	if rp.Code == 0 {
		return []any{"code", 250}
	}

	return []any{"code", rp.Code, "enhanced", rp.Enhanced.String(), "reply", strings.Join(rp.Lines, "\n")}
}

// line writes one request line.
func (s *session) line(msg string, c clock, more ...any) {
	s.logger().Info(msg, append(append(s.who(), more...), c.attrs()...)...)
}

// refused notes a refusal of a command other than RCPT.
func (s *session) refused(command string, rp smtp.Reply, c clock, more ...any) {
	if rp.Code >= 400 {
		s.noted = true

		s.line("request refused", c, append(append([]any{"command", command}, more...), replyAttrs(rp)...)...)
	}
}

// rcptLine notes an RCPT with the addresses and routes it leads to.
func (s *session) rcptLine(to smtp.RcptTo, rp smtp.Reply, before int, c clock) {
	s.noted = true

	attrs := []any{"queue_id", s.qid, "from", s.from, "to", to.Path.String()}

	if rp.Code/100 <= 2 && s.origins > before {
		var effective, routes []string

		for _, r := range s.rcpts {
			for _, v := range r.Via {
				if v.Origin == s.origins-1 {
					effective, routes = append(effective, r.Effective), append(routes, r.Route)
				}
			}
		}

		attrs = append(attrs, "effective", effective, "routes", routes)
	}

	s.line("recipient", c, append(attrs, replyAttrs(rp)...)...)
}

// messageAttrs describe the message whose content was read.
func (s *session) messageAttrs() []any {
	attrs := []any{"queue_id", s.qid, "from", s.from}

	if s.sender != "" {
		attrs = append(attrs, "effective_from", s.sender)
	}

	attrs = append(attrs, "recipients", s.origins, "size", s.dataBytes)

	if s.envID != "" {
		attrs = append(attrs, "envid", s.envID)
	}

	if s.trace != nil {
		attrs = append(attrs, timing.TraceAttr(s.trace.SpanContext())...)
	}

	return attrs
}

// contentDone keeps the line about a message until its final reply is written, which
// the SMTP layer may have replaced: the transaction may be reset by then.
func (s *session) contentDone(res smtp.DataResult) {
	who, attrs, c, qid := s.who(), s.messageAttrs(), s.message, s.qid
	log := func(more ...any) {
		s.logger().Info("message", append(append(append(who, attrs...), more...), c.attrs()...)...)
	}

	if res.Close || len(res.Replies) == 0 {
		// Nobody knows whether the message is stored: the client gets no reply.
		log("outcome", "unknown")

		return
	}

	done := func(rp smtp.Reply) {
		if rp.Code/100 == 2 {
			s.stored++
		}

		s.journal.reply("end_of_message", qid, rp)
		log(replyAttrs(rp)...)
	}

	if s.fixed != nil {
		done(res.Replies[0]) // a handoff has no SMTP layer

		return
	}

	s.finalLine = done
}

// ended notes the end of the connection.
func (s *session) ended(reason error) {
	attrs := append(s.who(), "messages", s.stored, slog.Duration("duration", time.Since(s.began)))
	if reason != nil {
		attrs = append(attrs, "reason", reason)
	}

	s.logger().Info("session ended", attrs...)
}
