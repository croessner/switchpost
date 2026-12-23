package service

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// forwardDSN derives the NOTIFY and ORCPT parameters deliver sends for
// recipient i to a next hop that offers DSN (RFC 3461 §5.2, M3.5 WP-1;
// docs/addresses-and-provenance.md "Reports and blind recipients"):
//
//   - an automatic copy gets NOTIFY=NEVER, so no report reveals it;
//   - a recipient an envelope change added has no RCPT and gets none;
//   - otherwise the union of its visible origins' requests, each without
//     SUCCESS when that origin was split into several recipients
//     (§5.2.7.3: the split itself is reported, not each branch), so the
//     result does not depend on RCPT order; NEVER only
//     when every origin asks for none;
//   - the first received ORCPT; without one, a recipient that no origin
//     names directly gets its first origin's address in rfc822 form when
//     it is ASCII (§4.2).
func forwardDSN(env queue.Envelope, splits map[int]bool, i int) (notify, orcpt string) {
	r := env.Recipients[i]
	if len(r.Via) == 0 {
		return "", "" // published before origins were kept
	}

	if r.Hidden() {
		return "NEVER", ""
	}

	var (
		visible []queue.Via
		flags   = map[string]bool{}
		given   bool
		direct  bool
	)

	for _, v := range r.Via {
		if !v.Asks() {
			continue
		}

		visible = append(visible, v)
		given = addNotify(flags, splits[v.Origin], v) || given
		direct = direct || v.Address == r.Effective
	}

	if len(visible) == 0 {
		return "", ""
	}

	if given {
		notify = joinNotify(flags)
	}

	orcpt = firstORCPT(visible, splits)

	if orcpt == "" && !direct && visible[0].Address != "" {
		if x, ok := queuewire.EncodeXtext(visible[0].Address); ok {
			orcpt = "rfc822;" + x
		}
	}

	return notify, orcpt
}

// firstORCPT is the first ORCPT of an unsplit path, else of a split one,
// so a next hop's report never pairs a split alias with one of its
// targets while a direct request is there.
func firstORCPT(visible []queue.Via, splits map[int]bool) string {
	var split string

	for _, v := range visible {
		switch {
		case v.ORCPT == "":
		case !splits[v.Origin]:
			return v.ORCPT
		case split == "":
			split = v.ORCPT
		}
	}

	return split
}

// addNotify adds what origin v requests to flags: its NOTIFY, without
// SUCCESS when the origin was split, or the default FAILURE and DELAY
// (RFC 3461 §4.1). It reports whether v carried NOTIFY.
func addNotify(flags map[string]bool, split bool, v queue.Via) bool {
	n := v.Notify
	if split {
		n = queuewire.WithoutSuccess(n)
	}

	given := n != ""
	if !given {
		n = "FAILURE,DELAY"
	}

	for f := range strings.SplitSeq(strings.ToUpper(n), ",") {
		flags[f] = true
	}

	return given
}

// joinNotify renders the requested flags in a fixed order; NEVER stands
// only when nothing else was requested.
func joinNotify(flags map[string]bool) string {
	var out []string

	for _, f := range []string{"SUCCESS", "FAILURE", "DELAY"} {
		if flags[f] {
			out = append(out, f)
		}
	}

	if len(out) == 0 {
		return "NEVER"
	}

	return strings.Join(out, ",")
}

// fitFrame keeps the candidate's recipients whose lease entries fit one
// control frame with room for the rest of the lease; the others stay due
// for a later lease. The first recipient always stays: ingest bounds a
// single entry.
func fitFrame(j queue.Job, c *queue.Candidate) {
	used := leaseOverhead + 2*len(j.Env.Provenance) + 2*len(j.Env.HookData) // their quotes are escaped
	if len(c.Rcpts) > 0 && c.Rcpts[0] < len(j.Rcpts) {
		used += 2 * len(j.Rcpts[c.Rcpts[0]].Override)
	}

	splits := splitOrigins(j.Env)

	for k, i := range c.Rcpts {
		lr := queuewire.LeaseRecipient{Index: i, Address: j.Env.Recipients[i].Effective, Original: j.Env.Recipients[i].Original,
			Attempts: math.MaxInt64, Code: 999, Enhanced: "5.999.999", Expires: time.Unix(math.MaxInt32, 0), Hidden: true,
			Binding: frameBinding(j, *c, i), Selected: true, Alias: true, Due: time.Unix(math.MaxInt32, 999), DelayAt: time.Unix(math.MaxInt32, 999)}
		lr.Notify, lr.ORCPT = forwardDSN(j.Env, splits, i)

		// Encoded as ipc encodes frames: without HTML escaping.
		var buf bytes.Buffer

		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)

		if enc.Encode(lr) != nil {
			continue
		}

		used += buf.Len()
		if k > 0 && used > ipc.MaxControl {
			c.Rcpts, c.Addrs = c.Rcpts[:k], c.Addrs[:k]
			if len(c.Selected) > k {
				c.Selected = c.Selected[:k]
			}

			if len(c.Bound) > k {
				c.Bound = c.Bound[:k]
			}

			return
		}
	}
}

// frameBinding is the identity recipient i's lease entry carries: the
// one stored at its first lease, else the route's current one (empty
// for a route without one); load bounds both (queuewire.MaxBinding).
func frameBinding(j queue.Job, c queue.Candidate, i int) string {
	if i < len(j.Rcpts) && j.Rcpts[i].Binding != "" {
		return j.Rcpts[i].Binding
	}

	return c.Binding
}

// leaseOverhead bounds the lease outside its recipients: token, queue
// ID, route, times, sender and received sender, RET, ENVID, digest, the
// redirect marker and route and the frame's own JSON.
const leaseOverhead = 4096 + 1024

// splitOrigins reports the visible origins that reach more than one
// recipient, computed once per lease.
func splitOrigins(env queue.Envelope) map[int]bool { return env.SplitOrigins() }
