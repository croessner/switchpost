//go:build unix

package role

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

func instance(t *testing.T) config.Instance {
	t.Helper()

	base, err := os.MkdirTemp("/tmp", "qr")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(base) })

	var ic config.Instance

	ic.RuntimeDirectory = filepath.Join(base, "run")
	ic.Store.Type, ic.Store.Directory = "file", filepath.Join(base, "spool")
	ic.Store.MaxBytes, ic.Store.MaxMessages = 1<<20, 100
	ic.Retry = config.Retry{
		InitialInterval: config.Duration(5 * time.Minute), MaxInterval: config.Duration(4 * time.Hour),
		JitterPercent: 10, MaxAttempts: 64, MaxAge: config.Duration(120 * time.Hour),
	}
	ic.Concurrency = config.Concurrency{MaxActive: 10, PerRecipientDom: 5, PerNextHop: 5}

	return ic
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestRunServesAndStops(t *testing.T) {
	ic := instance(t)
	ready := make(chan struct{})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- Run(ctx, Options{Instance: "mx1", Config: ic, Log: quiet(), Ready: func() { close(ready) }})
	}()

	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("not ready: %v", err)
	}

	for _, sock := range []struct{ name, role string }{{IngestSocket, queuewire.RoleCleanup}, {DeliverSocket, queuewire.RoleDeliver}} {
		c, err := ipc.Dial(context.Background(), filepath.Join(ic.RuntimeDirectory, sock.name), time.Second, ipc.ServerUID(-1))
		if err != nil {
			t.Fatal(err)
		}

		if _, err := ipc.ClientHandshake(c, time.Now(), time.Second, ipc.Hello{Role: sock.role, Instance: "mx1"}); err != nil {
			t.Fatalf("%s: %v", sock.name, err)
		}

		_ = c.Close()
	}

	cancel()

	if err := <-done; err != nil {
		t.Fatalf("stop: %v", err)
	}

	// Sockets are gone and the store lock is free again.
	if _, err := os.Lstat(filepath.Join(ic.RuntimeDirectory, IngestSocket)); !os.IsNotExist(err) {
		t.Fatalf("socket left: %v", err)
	}
}

func TestRunRefusals(t *testing.T) {
	ic := instance(t)
	ic.RuntimeDirectory = ""

	if err := Run(context.Background(), Options{Config: ic, Log: quiet()}); err == nil {
		t.Fatal("started without a runtime directory")
	}

	ic = instance(t)
	ic.IPC.QueueIngest = []int64{-1}

	if err := Run(context.Background(), Options{Config: ic, Log: quiet()}); err == nil {
		t.Fatal("negative peer UID accepted")
	}

	ic = instance(t)
	ic.Store.Type = "redis"

	if err := Run(context.Background(), Options{Config: ic, Log: quiet()}); err == nil {
		t.Fatal("unimplemented store type accepted")
	}

	ic = instance(t)
	ic.Store.Type, ic.Store.ProfileRef = "postgresql", "absent"

	if err := Run(context.Background(), Options{Config: ic, Log: quiet()}); err == nil {
		t.Fatal("missing postgresql profile accepted")
	}

	// A second queue on the same store refuses before it serves.
	ic = instance(t)
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	done := make(chan error, 1)

	go func() {
		done <- Run(ctx, Options{Instance: "a", Config: ic, Log: quiet(), Ready: func() { close(ready) }})
	}()

	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("queue did not start: %v", err)
	}

	ic2 := ic
	ic2.RuntimeDirectory = ic.RuntimeDirectory + "2"

	if err := Run(context.Background(), Options{Instance: "b", Config: ic2, Log: quiet()}); err == nil {
		t.Fatal("second writer started")
	}

	cancel()

	if err := <-done; err != nil {
		t.Fatalf("first writer: %v", err)
	}
}

// TestReportRoute (M3.5 WP-2): a report goes to the route of a served
// domain, else to the relay host; without one there is no route.
func TestReportRoute(t *testing.T) {
	ic := config.Instance{InboundDomains: []config.InboundDomain{{Domain: "Served.Test", Route: "mailbox"}, {Domain: "xn--bcher-kva.test", Route: "idn"}}}
	ic.RoutingDefaults.RelayHost = "relay"

	route := reportRoute(ic)

	// A U-label sender meets its served A-label.
	for addr, want := range map[string]string{"a@served.test": "mailbox", "a@SERVED.test": "mailbox", "a@B\u00fccher.test": "idn", "a@other.test": "relay", "bare": ""} {
		if got, ok := route(addr); got != want || ok != (want != "") {
			t.Errorf("%s: %q %v", addr, got, ok)
		}
	}

	ic.RoutingDefaults.RelayHost = ""

	if r, ok := reportRoute(ic)("a@other.test"); ok {
		t.Errorf("no relay host routed to %q", r)
	}
}

// TestDelayAfter (M3.5 WP-3b): dsn.delay_notice.after applies while
// enabled; disabled sends no delay notices.
func TestDelayAfter(t *testing.T) {
	on := config.DelayNotice{Enabled: true, After: config.Duration(4 * time.Hour)}
	off := on
	off.Enabled = false

	if delayAfter(on) != 4*time.Hour || delayAfter(off) != 0 {
		t.Fatalf("delay after %v, %v", delayAfter(on), delayAfter(off))
	}
}

// TestMaxFull: a complete return is bounded by half
// the report headroom of queue.max_bytes.
func TestMaxFull(t *testing.T) {
	fr := config.FailureReport{MaxFullMessageBytes: 1 << 20}

	if got := maxFull(fr, config.QueueStore{MaxBytes: 100 << 30}); got != 1<<20 {
		t.Fatalf("large queue %d", got)
	}

	if got := maxFull(fr, config.QueueStore{MaxBytes: 1 << 20}); got != (1<<20)/40 {
		t.Fatalf("small queue %d", got)
	}
}

// TestTemplate (M3.5 WP-5b): the instance's dsn.template_ref selects
// its texts; no reference keeps the defaults.
func TestTemplate(t *testing.T) {
	all := map[string]config.DSNTemplate{"kunde": {Failure: config.DSNText{Subject: "S {queue_id}", Body: "B"}, Delay: config.DSNText{Body: "D"}}}

	if template("", all) != nil || template("fehlt", all) != nil {
		t.Fatal("a template without a valid reference")
	}

	got := template("kunde", all)
	if got == nil || got.Failure.Subject != "S {queue_id}" || got.Failure.Body != "B" || got.Delay.Body != "D" || got.Delay.Subject != "" {
		t.Fatalf("template %+v", got)
	}
}

// TestOpenReportSigning: the queue manager reads the DSN capability only
// when it signs reports, and a missing file stops the start (M3.5
// WP-7c4a).
func TestOpenReportSigning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dsn")

	if err := os.WriteFile(path, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	d := config.DKIM2Daemon{
		Enabled: true, Endpoint: "http://127.0.0.1:9", Timeout: config.Duration(time.Second), WorkingSetBytes: 1 << 20, MessageBytes: 100,
		Tenant: "main", SignReports: true, DSNCapability: config.SecretFile(path),
	}

	g, err := openReportSigning(d, nil, log)
	if err != nil || g == nil || g.Signer == nil || g.Tenant != "main" || g.MessageBytes != 100 || g.Budget.Free() != 1<<20 || g.OnUnsigned == nil {
		t.Fatalf("signing %+v, %v", g, err)
	}

	for name, mutate := range map[string]func(*config.DKIM2Daemon){
		"disabled":  func(d *config.DKIM2Daemon) { d.Enabled = false },
		"sign only": func(d *config.DKIM2Daemon) { d.SignReports, d.Sign = false, true },
	} {
		o := d
		mutate(&o)

		if g, err := openReportSigning(o, nil, log); g != nil || err != nil {
			t.Errorf("%s: %+v, %v", name, g, err)
		}
	}

	d.DSNCapability = config.SecretFile(filepath.Join(dir, "missing"))
	if _, err := openReportSigning(d, nil, log); err == nil {
		t.Fatal("a missing DSN capability started")
	}
}

// TestForwardReturn: the local part reaches the queue only when the
// instance revises forwarded copies.
func TestForwardReturn(t *testing.T) {
	d := config.DKIM2Daemon{Enabled: true, Forward: true, ForwardReturn: "fwd"}
	if got := forwardReturn(d); got != "fwd" {
		t.Fatalf("enabled: %q", got)
	}

	for _, off := range []config.DKIM2Daemon{{Forward: true, ForwardReturn: "fwd"}, {Enabled: true, ForwardReturn: "fwd"}} {
		if got := forwardReturn(off); got != "" {
			t.Errorf("%+v: %q", off, got)
		}
	}
}

// TestFinalRoutes: final delivery, LMTP and discard routes are final.
func TestFinalRoutes(t *testing.T) {
	got := finalRoutes(map[string]config.Route{
		"relay": {Transport: "smtp"}, "store": {Transport: "smtp", FinalDelivery: true}, "lmtp": {Transport: "lmtp"}, "void": {Transport: "discard"},
	})

	if got["relay"] || !got["store"] || !got["lmtp"] || !got["void"] {
		t.Fatalf("final %v", got)
	}
}

// TestSRSModes: the srsmail routes carry their forwarding mode, others
// none (M6.1).
func TestSRSModes(t *testing.T) {
	got := srsModes(map[string]config.Route{
		"relay": {Transport: "smtp"}, "forward": {Transport: "srsmail", SRSMail: config.SRSMailRoute{Mode: "redirect"}},
		"returns": {Transport: "srsmail", SRSMail: config.SRSMailRoute{Mode: "return"}},
	})

	if len(got) != 2 || got["returns"] != "return" || got["forward"] != "redirect" {
		t.Fatalf("modes %v", got)
	}
}

// TestSRSMarkers: the srsmail routes carry their marker field (M6.1).
func TestSRSMarkers(t *testing.T) {
	got := srsMarkers(map[string]config.Route{
		"relay": {Transport: "smtp"}, "forward": {Transport: "srsmail", SRSMail: config.SRSMailRoute{MarkerField: "X-Sieve-Redirected-From"}},
	})

	if len(got) != 1 || got["forward"] != "X-Sieve-Redirected-From" {
		t.Fatalf("markers %v", got)
	}
}

// TestPerRecipient: Delivered-To and X-Original-To give every recipient
// a lease of its own; Return-Path alone does not (M4.1 WP-1).
func TestPerRecipient(t *testing.T) {
	got := perRecipient(map[string]config.Route{
		"relay": {}, "d": {DeliveryHeaders: config.DeliveryHeaders{DeliveredTo: true}},
		"o": {DeliveryHeaders: config.DeliveryHeaders{XOriginalTo: true}}, "r": {DeliveryHeaders: config.DeliveryHeaders{ReturnPath: true}},
	})

	if got["relay"] || !got["d"] || !got["o"] || got["r"] {
		t.Fatalf("per recipient %v", got)
	}
}

// TestRouteConcurrency: smtp.max_concurrency limits a route's leases; 0
// keeps queue.max_per_next_hop (M5).
func TestRouteConcurrency(t *testing.T) {
	got := routeConcurrency(map[string]config.Route{"free": {}, "single": {MaxConcurrency: 1}})

	if len(got) != 1 || got["single"] != 1 {
		t.Fatalf("concurrency %v", got)
	}
}

// TestRecipientCaps: smtp.max_recipients caps a route's leases; 0 sets
// no cap (M5).
func TestRecipientCaps(t *testing.T) {
	got := recipientCaps(map[string]config.Route{"free": {}, "single": {MaxRecipients: 1}, "ten": {MaxRecipients: 10}})

	if len(got) != 2 || got["single"] != 1 || got["ten"] != 10 {
		t.Fatalf("caps %v", got)
	}
}

// TestForwardBatch: fan-outs are planned only with forwarding and the
// batch capability.
func TestForwardBatch(t *testing.T) {
	d := config.DKIM2Daemon{Enabled: true, Forward: true, ForwardReturn: "fwd", BatchReviseCapability: config.SecretFile("/run/secrets/batch")}
	if !forwardBatch(d) {
		t.Fatal("batch not planned")
	}

	for _, off := range []config.DKIM2Daemon{
		{Enabled: true, Forward: true, ForwardReturn: "fwd"},
		{Enabled: true, ForwardReturn: "fwd", BatchReviseCapability: config.SecretFile("/run/secrets/batch")},
	} {
		if forwardBatch(off) {
			t.Errorf("%+v planned", off)
		}
	}
}

// TestPreviewReport (M16.1): each kind renders with the instance's own texts.
func TestPreviewReport(t *testing.T) {
	ic := config.Instance{Hostname: "mx.example.test", TemplateRef: "de"}
	ic.Retry.MaxAge = config.Duration(time.Hour)
	tpl := map[string]config.DSNTemplate{"de": {Failure: config.DSNText{Subject: "Nicht zugestellt {queue_id}", Body: "An {recipient}: {reason} ({status_code})"}}}

	for kind, want := range map[string][]string{
		"failure": {"Subject: Nicht zugestellt 0123456789abcdef", "An unknown@example.org: ", "Action: failed", "Status: 5.1.1"},
		"delay":   {"Action: delayed", "Will-Retry-Until: "}, "success": {"Action: delivered", "Action: relayed"},
	} {
		b, err := PreviewReport(ic, tpl, kind)
		if err != nil {
			t.Fatal(kind, err)
		}

		for _, w := range want {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s lacks %q:\n%s", kind, w, b)
			}
		}
	}

	if _, err := PreviewReport(ic, tpl, "other"); err == nil {
		t.Error("an unknown kind")
	}
}
