package deliver

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/luahost"
	"github.com/croessner/switchpost/smtp"
)

// signatureFields carry signatures over header fields: a change to a
// field they name, or a new one of that name, would break them.
var signatureFields = []string{"dkim-signature", "arc-message-signature", "arc-seal", "dkim2-signature", "message-instance"}

// policyFields steer this attempt's transport policy from the stored
// message: TLS-Required: No relaxes DANE and MTA-STS for it (RFC 8689
// §4.2.2), and the lease decided that before the edit.
var policyFields = []string{"tls-required"}

// blindFields would tell a recipient about blind ones: no edit of a copy adds
// them. Receive removes those a user's program wrote.
var blindFields = []string{"bcc", "resent-bcc"}

// errSignedField is a change that would invalidate a signature the copy
// carries.
var errSignedField = errors.New("lua: change to a signed header field")

// errBlindField is a change that would name blind recipients.
var errBlindField = errors.New("lua: a copy may not name blind recipients")

// luaTransmit runs outbound.transmit once per attempt on the copy, before
// signing and before the route's delivery header fields (M4.4 WP-3b):
// enforced edits change only this attempt's header section, observed
// ones never; the queued original stays as it is. A defer or a failed
// call under lua.on_error defer holds the recipients without an attempt.
// It returns the recipients still to send.
func (a *run) luaTransmit(ctx context.Context, route Route, data *queueConn, env *smtp.Envelope, sendIdx []int, results []queuewire.Result) []int {
	l := a.g.lua
	if !l.has("outbound.transmit") || a.hiddenLease() || a.l.Prepared {
		// Nor does a script edit a copy srsmail prepared (M6.1).
		return sendIdx
	}

	stop := context.AfterFunc(ctx, func() { _ = data.c.SetDeadline(time.Unix(1, 0)) })
	head, rest, err := a.headerSection(data)

	stop()

	if errors.Is(err, errHeaderTooLong) {
		for _, k := range sendIdx {
			results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 554, "5.3.4", reasonHeaderTooLong
		}

		return nil
	}

	if err != nil {
		a.fill(results, sendIdx, queuewire.OutcomeDeferred, "queue.unavailable")

		return nil
	}

	fields := splitFields(head)
	current, changed, deferred := a.luaEdits(ctx, route, env, fields)

	if deferred {
		luaDeferFill(results, sendIdx)

		return nil
	}

	if !changed {
		// No edit took effect: the copy leaves byte for byte as stored.
		a.stream = io.MultiReader(bytes.NewReader(head), rest)

		return sendIdx
	}

	var out bytes.Buffer
	for _, f := range current {
		out.Write(f.Raw)
	}

	a.edited = int64(out.Len() - len(head))
	env.Size += a.edited

	if !queuewire.ASCII(out.String()) {
		env.UTF8Header = true
	}

	a.stream = io.MultiReader(&out, rest)

	return sendIdx
}

// luaContent runs outbound.transmit on a copy srsmail takes whole, as
// luaTransmit does on a streamed one (M6.1): enforced edits change only
// this attempt's copy, a defer holds the recipients. It returns the
// copy and the recipients still to send. A changed edit after an
// uncertain handoff reaches srsmail as another request under the same
// context, which it refuses as a conflict, never as a second copy.
//
// reserve, if not nil, takes the edited copy's size as srsmail gets it
// before the copy is built; false leaves its refusal in results.
func (a *run) luaContent(ctx context.Context, route Route, env *smtp.Envelope, content []byte, sendIdx []int, results []queuewire.Result, reserve func(int64) bool) ([]byte, []int) {
	if !a.g.lua.has("outbound.transmit") || a.hiddenLease() || a.l.Prepared {
		return content, sendIdx
	}

	n := headerEnd(content)
	if n < 0 {
		n = len(content) // a message of header fields only
	}

	if n > maxHeaderPeek {
		for _, k := range sendIdx {
			results[k].Outcome, results[k].Code, results[k].Enhanced, results[k].Reason = queuewire.OutcomeFailed, 554, "5.3.4", reasonHeaderTooLong
		}

		return nil, nil
	}

	current, changed, deferred := a.luaEdits(ctx, route, env, splitFields(content[:n]))
	if deferred {
		luaDeferFill(results, sendIdx)

		return nil, nil
	}

	if !changed {
		return content, sendIdx
	}

	size := int64(len(content) - n)

	for _, f := range current {
		size += int64(len(f.Raw))
	}

	if n == len(content) {
		size += 2 // the empty body line of a message of fields only
	}

	if reserve != nil && !reserve(size) {
		return nil, nil
	}

	var out bytes.Buffer
	out.Grow(int(size))

	for _, f := range current {
		out.Write(f.Raw)
	}

	out.Write(content[n:])

	return out.Bytes(), sendIdx
}

// hiddenLease reports a lease of automatic copies: scripts never see
// their addresses or change their copy, as at cleanup; a lease never mixes them with visible recipients.
func (a *run) hiddenLease() bool {
	return len(a.l.Recipients) > 0 && a.l.Recipients[0].Hidden
}

// luaEdits runs the bindings in order over the section as changed so
// far; changed reports an edit that took effect, deferred a defer.
func (a *run) luaEdits(ctx context.Context, route Route, env *smtp.Envelope, current []luahost.Field) (out []luahost.Field, changed, deferred bool) {
	l := a.g.lua
	signed := signedNames(current)

	for _, bd := range l.calls["outbound.transmit"] {
		in := a.transmitFields(route, env, current)

		if bd.Mode == "observe" {
			l.enqueue("outbound.transmit", bd, a.luaIDs(), in, func(res luaapi.Result) {
				if res.Action != "continue" {
					l.log.Info("stage entry observed", "stage", "outbound.transmit", "rule", bd.ID, "kind", "lua", "queue_id", a.l.QueueID, "intended", res.Action, "reason", res.Reason)
				}
			})

			continue
		}

		res, err := l.call(ctx, bd, a.luaIDs(), in, &a.lb)
		if err == nil && res.Action == "edit" {
			var edited []luahost.Field

			if edited, err = applyTransmit(bd, current, res.Changes, signed); err == nil {
				current, changed = edited, true
			}
		}

		switch {
		case err != nil:
			l.log.Warn("stage entry failed", "stage", "outbound.transmit", "rule", bd.ID, "kind", "lua", "queue_id", a.l.QueueID, "error", err)

			if bd.OnError != "continue" {
				return nil, false, true
			}
		case res.Action == "defer":
			l.log.Info("outbound plan deferred", "stage", "outbound.transmit", "rule", bd.ID, "queue_id", a.l.QueueID, "reason", res.Reason)

			return nil, false, true
		}
	}

	return current, changed, false
}

// transmitFields are the facts of outbound.transmit.
func (a *run) transmitFields(route Route, env *smtp.Envelope, current []luahost.Field) map[string]any {
	rcpts := make([]any, len(env.To))
	for i, p := range env.To {
		rcpts[i] = map[string]any{"id": "r" + strconv.Itoa(i+1), "address": luaMailbox(p)}
	}

	return map[string]any{
		"route": luaRoute(a.l.Route, route), "sender": luaMailbox(env.From), "recipients": rcpts,
		"headers": luahost.Snapshot(current), "message_bytes": a.l.Length, "protocol": luaProtocol(route),
	}
}

// applyTransmit applies an edit unless it touches a field a signature
// of the copy names, a signature or transport policy field, or the copy carries a DKIM2
// chain, whose next signer revises only what it can verify.
func applyTransmit(bd luaapi.Binding, current []luahost.Field, changes []luaapi.Change, signed map[string]bool) ([]luahost.Field, error) {
	if signed["dkim2-signature"] {
		return nil, errSignedField
	}

	for _, c := range changes {
		name := c.Name

		if c.Op != "add_header" {
			if i := luahost.HeaderIndex(c.ID); i >= 1 && i <= len(current) {
				name = current[i-1].Name
			}
		}

		if n := strings.ToLower(name); signed[n] || slices.Contains(signatureFields, n) || slices.Contains(policyFields, n) {
			return nil, errSignedField
		}

		if n := strings.ToLower(name); slices.Contains(blindFields, n) && c.Op != "remove_header" {
			return nil, errBlindField
		}
	}

	return luahost.Apply(bd.HeaderNames, current, changes)
}

// signedNames are the lower-case names of the signature fields the
// section carries and of the fields their h= tags name.
func signedNames(fields []luahost.Field) map[string]bool {
	out := map[string]bool{}

	for _, f := range fields {
		n := strings.ToLower(f.Name)
		if !slices.Contains(signatureFields, n) {
			continue
		}

		out[n] = true
		_, value, _ := strings.Cut(luahost.Unfold(string(f.Raw)), ":")

		for tag := range strings.SplitSeq(value, ";") {
			k, v, ok := strings.Cut(tag, "=")
			if !ok || strings.TrimSpace(k) != "h" {
				continue
			}

			for name := range strings.SplitSeq(v, ":") {
				out[strings.ToLower(strings.Join(strings.Fields(name), ""))] = true
			}
		}
	}

	return out
}

// splitFields splits a header section as headerSection returns it into
// fields; continuation lines stay with their field.
func splitFields(head []byte) []luahost.Field {
	var out []luahost.Field

	for len(head) > 0 {
		end := len(head)
		if i := bytes.IndexByte(head, '\n'); i >= 0 {
			end = i + 1
		}

		line := head[:end]
		head = head[end:]

		if (line[0] == ' ' || line[0] == '\t') && len(out) > 0 {
			out[len(out)-1].Raw = append(out[len(out)-1].Raw, line...)

			continue
		}

		name, _, _ := bytes.Cut(line, []byte(":"))
		out = append(out, luahost.Field{Name: string(bytes.TrimSpace(name)), Raw: slices.Clone(line)})
	}

	// A section that ends without a line end ends its last field, so an
	// added field starts a line of its own.
	if n := len(out); n > 0 && !bytes.HasSuffix(out[n-1].Raw, []byte("\n")) {
		out[n-1].Raw = append(out[n-1].Raw, '\r', '\n')
	}

	return out
}
