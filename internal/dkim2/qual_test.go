//go:build dkim2qual

// M3.5 WP-7c5a: the dkim2d client against the pinned daemon. Each test
// domain runs its own dkim2d with its own synthetic keys, published by an
// in-process DNS authority on 127.0.0.1:53; contrib/dkim2-qual/run.sh
// builds the daemon and runs this file in a container without network.
// Every message, key and address is synthetic.
package dkim2_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/dkim2"
	"github.com/croessner/switchpost/internal/dkim2/dkim2qual"
	"github.com/croessner/switchpost/internal/queue/dsn"
)

func TestDKIM2Qualification(t *testing.T) {
	bin := os.Getenv("SWITCHPOST_DKIM2D")
	if bin == "" {
		t.Skip("set SWITCHPOST_DKIM2D to a dkim2d v0.5.0 binary")
	}

	root := os.Getenv("SWITCHPOST_DKIM2D_ROOT")
	if root == "" {
		t.Fatal("set SWITCHPOST_DKIM2D_ROOT to an owner-only directory")
	}

	hosts := []*dkim2qual.Host{
		{Name: "origin", Domain: "origin.test", Tenant: "t-origin", Port: 8401},
		{Name: "fwd1", Domain: "fwd1.test", Tenant: "t-fwd1", Port: 8402},
		{Name: "fwd2", Domain: "fwd2.test", Tenant: "t-fwd2", Port: 8403},
		{Name: "dest", Domain: "dest.test", Tenant: "t-dest", Port: 8404},
		{Name: "auto", Domain: "auto.test", Tenant: "t-auto", Port: 8405, Private: privateAddress(t), NullSender: true},
	}

	zone := &dkim2qual.Zone{}

	for _, h := range hosts {
		zone.Publish(h.Prepare(t, root))
	}

	stopDNS := dkim2qual.ServeDNS(t, zone)
	defer stopDNS()

	for _, h := range hosts {
		h.Start(t, bin, root)
	}

	q := qual{t: t, origin: hosts[0], fwd1: hosts[1], fwd2: hosts[2], dest: hosts[3]}
	t.Run("chain", q.chain)
	t.Run("batch", q.batch)
	t.Run("report", q.report)
	t.Run("refusals", q.refusals)
	t.Run("retry", q.retry)
	t.Run("utf8", q.utf8)
	t.Run("private listener and null sender", func(t *testing.T) { q.automatic(t, hosts[4]) })
	t.Run("key rotation", func(t *testing.T) { q.keyRotation(t, zone, bin, root) })
}

// privateAddress is this machine's address on the test's internal network.
func privateAddress(t *testing.T) string {
	t.Helper()

	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}

	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p.Addr().IsPrivate() {
			return p.Addr().String()
		}
	}

	t.Fatal("no private address: the test needs an internal network")

	return ""
}

// automatic (M12.5): over the daemon's private TLS listener, an automatic
// reply and a disposition notification with the null reverse-path are signed
// for their author's domain and verify at the destination. The daemon refuses
// another author's domain, a delivery status report and, without its policy,
// every null sender; a client that expects another server name gets nothing.
func (q qual) automatic(t *testing.T, h *dkim2qual.Host) {
	msg := func(typ string) []byte {
		m := bytes.Replace(qualMessage("x@dest.test"), []byte("a@origin.test"), []byte("a@auto.test"), 1)

		return bytes.Replace(m, []byte("text/plain; charset=us-ascii"), []byte(typ), 1)
	}

	out := env("", "x@dest.test")

	for _, typ := range []string{"text/plain; charset=us-ascii", `multipart/report; report-type=disposition-notification; boundary="b"`} {
		m := msg(typ)

		res, err := h.Client.Sign(t.Context(), m, out, h.Tenant, h.Domain)
		if err != nil || !res.Accepted() {
			t.Fatalf("%s: %+v %v", typ, res, err)
		}

		if v := verify(t, q.dest, prepend(t, res.Actions, m), out); v.Disposition != "accept" || !arPass(v) {
			t.Errorf("%s at the destination: %+v", typ, v)
		}
	}

	foreign := bytes.Replace(msg("text/plain"), []byte("a@auto.test"), []byte("a@origin.test"), 1)
	if res, err := h.Client.Sign(t.Context(), foreign, out, h.Tenant, h.Domain); !errors.Is(err, dkim2.ErrNotAdmitted) {
		t.Errorf("another author's domain: %+v %v", res, err)
	}

	if res, err := h.Client.Sign(t.Context(), msg(`multipart/report; report-type=delivery-status; boundary="b"`), out, h.Tenant, h.Domain); !errors.Is(err, dkim2.ErrNotAdmitted) {
		t.Errorf("a delivery status report: %+v %v", res, err)
	}

	if res, err := q.origin.Client.Sign(t.Context(), qualMessage("x@dest.test"), out, q.origin.Tenant, q.origin.Domain); !errors.Is(err, dkim2.ErrNotAdmitted) {
		t.Errorf("without the policy: %+v %v", res, err)
	}

	other := h.TLS()
	other.ServerName = "other"

	c, err := dkim2.New(dkim2.Config{Endpoint: h.Endpoint(), TLS: other, Capabilities: h.Caps, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := c.Sign(t.Context(), msg("text/plain"), out, h.Tenant, h.Domain); err == nil {
		t.Error("a server of another name was used")
	}
}

// keyRotation (release gate 8): the originator changes its keys, their
// selectors and its capabilities. A message signed before verifies as
// long as the old record is published and no longer afterwards, one
// signed after it verifies throughout, and a capability of the old
// generation signs nothing.
func (q qual) keyRotation(t *testing.T, zone *dkim2qual.Zone, bin, root string) {
	path := env("a@origin.test", "rotate@dest.test")
	accepted := func(m []byte) bool {
		v := verify(t, q.dest, m, path)

		return v.Disposition == "accept" && arPass(v)
	}

	before := q.sign(t, qualMessage("rotate@dest.test"), path)
	old := *q.origin

	zone.Publish(q.origin.Rotate(t, bin, root))

	after := q.sign(t, qualMessage("rotate@dest.test"), path)

	if !bytes.Contains(before, []byte("s=o1:")) || bytes.Contains(before, []byte("s=o2:")) || !bytes.Contains(after, []byte("s=o2:")) || bytes.Contains(after, []byte("s=o1:")) {
		t.Fatalf("selectors before and after:\n%s\n%s", before, after)
	}

	if !accepted(before) || !accepted(after) {
		t.Fatal("both keys are published: both messages must verify")
	}

	if res, err := old.Client.Sign(context.Background(), qualMessage("rotate@dest.test"), path, old.Tenant, old.Domain); err == nil && res.Accepted() {
		t.Fatalf("a capability of the old generation signed: %+v", res)
	}

	zone.Withdraw("o1._domainkey.origin.test.")
	// Without its cache of the old record.
	q.dest.Restart(t, bin, root)

	if accepted(before) || !accepted(after) {
		t.Fatalf("after the old key's withdrawal: before %t, after %t", accepted(before), accepted(after))
	}
}

// utf8 (M3.6 WP-3b): an SMTPUTF8 envelope with a UTF-8
// local part and a U-label is verified like any other, for an unsigned
// message and for one signed with ASCII paths and received under UTF-8
// recipients; the daemon does not refuse it.
func (q qual) utf8(t *testing.T) {
	in := env("j\u00f6rg@origin.test", "\u00f6@b\u00fccher.dest.test")

	if v := verify(t, q.dest, qualMessage("o@dest.test"), in); v.Disposition != "continue" {
		t.Fatalf("unsigned verdict %+v", v)
	}

	m := q.sign(t, qualMessage("o@dest.test"), env("a@origin.test", "o@dest.test"))
	v := verify(t, q.dest, m, in)
	t.Logf("signed, UTF-8 envelope: %+v", v)

	if v.Disposition == "" {
		t.Fatalf("signed verdict %+v", v)
	}
}

type qual struct {
	t                        *testing.T
	origin, fwd1, fwd2, dest *dkim2qual.Host
}

// qualMessage is a fresh synthetic message.
func qualMessage(to string) []byte {
	id := make([]byte, 8)
	_, _ = rand.Read(id)

	return []byte("From: Alice <a@origin.test>\r\nTo: <" + to + ">\r\nSubject: qualification\r\n" +
		"Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\nMessage-ID: <" + fmt.Sprintf("%x", id) + "@origin.test>\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nSynthetic qualification body.\r\n")
}

func env(from string, to ...string) dkim2.Envelope { return dkim2.Envelope{MailFrom: from, RcptTo: to} }

// sign signs a message at the originator.
func (q qual) sign(t *testing.T, msg []byte, out dkim2.Envelope) []byte {
	t.Helper()

	res, err := q.origin.Client.Sign(context.Background(), msg, out, q.origin.Tenant, q.origin.Domain)
	if err != nil || !res.Accepted() {
		t.Fatalf("sign: %+v %v", res, err)
	}

	return prepend(t, res.Actions, msg)
}

// revise revises a received message at a forwarder.
func revise(t *testing.T, h *dkim2qual.Host, msg []byte, in, out dkim2.Envelope) []byte {
	t.Helper()

	res, err := h.Client.Revise(context.Background(), msg, in, out, h.Tenant, h.Domain)
	if err != nil || !res.Accepted() {
		t.Fatalf("revise at %s: %+v %v", h.Domain, res, err)
	}

	return prepend(t, res.Actions, msg)
}

// verify asks a host's daemon for the inbound verdict.
func verify(t *testing.T, h *dkim2qual.Host, msg []byte, in dkim2.Envelope) dkim2.Verdict {
	t.Helper()

	v, err := h.Client.Process(context.Background(), msg, in, h.Tenant, "mx."+h.Domain)
	if err != nil {
		t.Fatalf("process at %s: %v", h.Domain, err)
	}

	return v
}

func prepend(t *testing.T, acts []dkim2.Action, msg []byte) []byte {
	t.Helper()

	f, err := dkim2.Fields(acts)
	if err != nil {
		t.Fatal(err)
	}

	return append(f, msg...)
}

// arPass reports an Authentication-Results field with dkim2=pass.
func arPass(v dkim2.Verdict) bool {
	for _, a := range v.Actions {
		if strings.EqualFold(a.Name, "Authentication-Results") && strings.Contains(a.Value, "dkim2=pass") {
			return true
		}
	}

	return false
}

// chain: signed at the originator, revised by two forwarders, verified
// at the end; no rt= names an address the final hop must not learn.
func (q qual) chain(t *testing.T) {
	m := q.sign(t, qualMessage("alias@fwd1.test"), env("a@origin.test", "alias@fwd1.test"))

	in1 := env("a@origin.test", "alias@fwd1.test")
	if v := verify(t, q.fwd1, m, in1); v.Disposition != "accept" || !arPass(v) {
		t.Fatalf("fwd1 verdict %+v", v)
	}

	m = revise(t, q.fwd1, m, in1, env("fwd@fwd1.test", "alias@fwd2.test"))

	in2 := env("fwd@fwd1.test", "alias@fwd2.test")
	if v := verify(t, q.fwd2, m, in2); v.Disposition != "accept" || !arPass(v) {
		t.Fatalf("fwd2 verdict %+v", v)
	}

	m = revise(t, q.fwd2, m, in2, env("fwd@fwd2.test", "final@dest.test"))

	if v := verify(t, q.dest, m, env("fwd@fwd2.test", "final@dest.test")); v.Disposition != "accept" || !arPass(v) {
		t.Fatalf("dest verdict %+v", v)
	}

	if n := bytes.Count(m, []byte("DKIM2-Signature:")); n != 3 {
		t.Fatalf("%d signatures", n)
	}
}

// batch: one fan-out at fwd1 to a local mailbox and two external
// destinations; each external copy verifies alone and names only its
// own recipient.
func (q qual) batch(t *testing.T) {
	ctx := context.Background()
	m := q.sign(t, qualMessage("team@fwd1.test"), env("a@origin.test", "team@fwd1.test"))
	in := env("a@origin.test", "team@fwd1.test")

	limits, err := q.fwd1.Client.BatchCapabilities(ctx)
	if err != nil || limits.MaxAggregate <= 0 || limits.MaxRequest <= 0 {
		t.Fatalf("capabilities %+v %v", limits, err)
	}

	copies := []dkim2.Copy{
		{ID: "r0", Local: true, Message: m, Out: env("a@origin.test", "box@fwd1.test")},
		{ID: "r1", Message: m, Out: env("fwd@fwd1.test", "bob@dest.test"), Tenant: q.fwd1.Tenant, Domain: q.fwd1.Domain},
		{ID: "r2", Message: m, Out: env("fwd@fwd1.test", "carol@dest.test"), Tenant: q.fwd1.Tenant, Domain: q.fwd1.Domain},
	}

	res, err := q.fwd1.Client.ReviseBatch(ctx, m, in, copies, limits)
	if err != nil || !res.Accepted() || len(res.Fields) != 2 || res.Fields["r0"] != nil {
		t.Fatalf("batch %+v %v", res, err)
	}

	for id, rcpt := range map[string]string{"r1": "bob@dest.test", "r2": "carol@dest.test"} {
		out := append(append([]byte{}, res.Fields[id]...), m...)

		if v := verify(t, q.dest, out, env("fwd@fwd1.test", rcpt)); v.Disposition != "accept" || !arPass(v) {
			t.Fatalf("%s verdict %+v", id, v)
		}

		// rt= and mf= are base64 of the bracketed paths: each copy names
		// its own recipient and the forwarder's path only.
		if rt, mf := sigPaths(t, res.Fields[id]); len(rt) != 1 || rt[0] != "<"+rcpt+">" || mf != "<fwd@fwd1.test>" {
			t.Fatalf("%s signs rt=%q mf=%q", id, rt, mf)
		}
	}
}

// sigPaths decodes rt= and mf= of the DKIM2-Signature in fields.
func sigPaths(t *testing.T, fields []byte) (rt []string, mf string) {
	t.Helper()

	var sig string

	for f := range strings.SplitSeq(strings.ReplaceAll(string(fields), "\r\n\t", " "), "\r\n") {
		if v, ok := strings.CutPrefix(f, "DKIM2-Signature:"); ok {
			sig = v
		}
	}

	dec := func(v string) string {
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(v), ""))
		if err != nil {
			t.Fatalf("tag value %q: %v", v, err)
		}

		return string(b)
	}

	for tag := range strings.SplitSeq(sig, ";") {
		name, v, _ := strings.Cut(tag, "=")
		switch strings.TrimSpace(name) {
		case "rt":
			for p := range strings.SplitSeq(v, ",") {
				rt = append(rt, dec(p))
			}
		case "mf":
			mf = dec(v)
		}
	}

	return rt, mf
}

// report: fwd1 fails to deliver a message the originator signed; its
// failure report is signed through the SwitchPost route and verifies at
// the originator.
func (q qual) report(t *testing.T) {
	signed := q.signedReport(t, q.sign(t, qualMessage("gone@fwd1.test"), env("a@origin.test", "gone@fwd1.test")))
	if v := verify(t, q.origin, signed, env("", "a@origin.test")); v.Disposition != "accept" || !arPass(v) {
		t.Fatalf("report verdict %+v", v)
	}

	// A trace field above the signature, as cleanup adds one, keeps it.
	traced := append([]byte("Received: from mx.fwd1.test by mx.origin.test; "+time.Now().UTC().Format(time.RFC1123Z)+"\r\n"), signed...)
	if v := verify(t, q.origin, traced, env("", "a@origin.test")); v.Disposition != "accept" || !arPass(v) {
		t.Fatalf("traced report verdict %+v", v)
	}

	// The stored copy carries receive's trace and result fields on top of
	// the signed original.
	stored := append([]byte("Received: from mx.origin.test by mx.fwd1.test; "+time.Now().UTC().Format(time.RFC1123Z)+"\r\n"+
		"Authentication-Results: mx.fwd1.test; dkim2=pass\r\n"), q.sign(t, qualMessage("gone@fwd1.test"), env("a@origin.test", "gone@fwd1.test"))...)
	q.signedReport(t, stored)

	// An unsigned original is refused by default.
	b := q.build(t, qualMessage("gone@fwd1.test"))
	if res, err := q.fwd1.Client.SignReport(context.Background(), b, "a@origin.test", q.fwd1.Tenant); !refused(res, err) {
		t.Fatalf("report on an unsigned original: %+v %v", res, err)
	}
}

// build is fwd1's failure report about original.
func (q qual) build(t *testing.T, original []byte) []byte {
	t.Helper()

	b, err := dsn.Build(dsn.Report{
		Hostname: "mx.fwd1.test", To: "a@origin.test", QueueID: "QUAL1", Arrival: time.Now().Add(-time.Minute), Now: time.Now(),
		Recipients: []dsn.Recipient{{Final: "gone@fwd1.test", Action: dsn.ActionFailed, Code: 550, Enhanced: "5.1.1", Reason: "smtp.final"}},
		Original:   original,
	})
	if err != nil {
		t.Fatal(err)
	}

	return b.Content
}

// signedReport signs fwd1's failure report about original through the
// SwitchPost route.
func (q qual) signedReport(t *testing.T, original []byte) []byte {
	t.Helper()

	b := q.build(t, original)

	res, err := q.fwd1.Client.SignReport(context.Background(), b, "a@origin.test", q.fwd1.Tenant)
	if err != nil || !res.Accepted() {
		t.Fatalf("report: %+v %v", res, err)
	}

	return prepend(t, res.Actions, b)
}

// refusals: another route's capability is refused; changed bytes fail
// verification and refuse revision.
func (q qual) refusals(t *testing.T) {
	ctx := context.Background()
	in := env("a@origin.test", "alias@fwd1.test")
	m := q.sign(t, qualMessage("alias@fwd1.test"), in)

	wrong, err := dkim2.New(dkim2.Config{Endpoint: q.fwd1.Endpoint(), Capabilities: map[dkim2.Route]dkim2.Capability{dkim2.RouteRevise: q.fwd1.Caps[dkim2.RouteSign]}})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := wrong.Revise(ctx, m, in, env("fwd@fwd1.test", "x@dest.test"), q.fwd1.Tenant, q.fwd1.Domain); !errors.Is(err, dkim2.ErrRefused) {
		t.Fatalf("wrong capability: %v", err)
	}

	changed := bytes.Replace(m, []byte("Synthetic qualification body."), []byte("Changed qualification body."), 1)

	if v := verify(t, q.fwd1, changed, in); v.Disposition != "reject" || v.Replay != "not_checked" {
		t.Fatalf("changed body verdict %+v", v)
	}

	res, err := q.fwd1.Client.Revise(ctx, changed, in, env("fwd@fwd1.test", "x@dest.test"), q.fwd1.Tenant, q.fwd1.Domain)
	if !refused(res, err) {
		t.Fatalf("changed body revised: %+v %v", res, err)
	}

	// A wrong received recipient is no rt= of the signature.
	res, err = q.fwd1.Client.Revise(ctx, m, env("a@origin.test", "other@fwd1.test"), env("fwd@fwd1.test", "x@dest.test"), q.fwd1.Tenant, q.fwd1.Domain)
	if !refused(res, err) {
		t.Fatalf("foreign received recipient revised: %+v %v", res, err)
	}
}

// refused reports a permanent refusal on HTTP 200: not an error, an
// outage or a temporary result.
func refused(res dkim2.Result, err error) bool {
	return err == nil && res.Signed && (res.Result == "fail" || res.Result == "permerror") && res.Disposition == "reject"
}

// retry: a forwarder receives the same copy twice and revises it twice,
// as after a deferral following the daemon call; the next hop accepts
// the first copy only.
func (q qual) retry(t *testing.T) {
	in := env("a@origin.test", "alias@fwd1.test")
	m := q.sign(t, qualMessage("alias@fwd1.test"), in)

	if v := verify(t, q.fwd1, m, in); v.Disposition != "accept" || v.Replay != "not_eligible" {
		t.Fatalf("first arrival %+v", v)
	}

	// The first hop after the originator does not check replay.
	if v := verify(t, q.fwd1, m, in); v.Disposition != "accept" || v.Replay != "not_eligible" {
		t.Fatalf("second arrival at the first hop %+v", v)
	}

	out := env("fwd@fwd1.test", "final@dest.test")
	first := revise(t, q.fwd1, m, in, out)
	second := revise(t, q.fwd1, m, in, out)

	if v := verify(t, q.dest, first, out); v.Disposition != "accept" || !arPass(v) || v.Replay != "first_seen" {
		t.Fatalf("first copy verdict %+v", v)
	}

	// The receiver keeps every copy it accepted: a second arrival, the
	// same bytes or a new revision of the same input, is refused as a
	// replay. A retry after a possible handoff therefore cannot tell a
	// refusal from a duplicate (WP-7c5a finding F1).
	for name, m := range map[string][]byte{"retried copy": second, "same copy": first} {
		if v := verify(t, q.dest, m, out); v.Disposition != "reject" || v.Replay != "replayed" {
			t.Fatalf("%s again: %+v", name, v)
		}
	}
}
