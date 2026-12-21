package receive

import (
	"fmt"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
	"github.com/croessner/switchpost/internal/queue/filestore"
)

func bccPipeline(t *testing.T, mutate func(*config.Instance)) (string, *filestore.Store) {
	t.Helper()

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Maps = map[string]config.LookupMap{
			"sender-copies": {Type: "static", Entries: map[string][]string{"kim@example.org": {"audit@company.test"}}},
			"rcpt-copies": {Type: "static", Entries: map[string][]string{
				"user@example.test": {"audit@company.test"}, "@example.test": {"desk@company.test"}, "bad@example.test": {"x@elsewhere.test"},
			}},
		}
		ic.InboundDomains = []config.InboundDomain{{Domain: "example.test", Route: "mailbox"}}
		ic.BccRules = []config.BccRule{
			{ID: "records", Source: "always", Target: "records@company.test", AllowedDomains: []string{"company.test"}, Route: "hub"},
			{ID: "out", Source: "sender", Key: "canonical", MapRef: "sender-copies", AllowedDomains: []string{"company.test"}, Route: "hub"},
			{ID: "in", Source: "recipient", Key: "original", MapRef: "rcpt-copies", AllowedDomains: []string{"company.test"}, Route: "hub"},
		}

		if mutate != nil {
			mutate(ic)
		}
	}, nil)

	return addrs["mx"], st
}

func sendMail(t *testing.T, addr, from string, rcpts ...string) (string, string) {
	t.Helper()

	c := dial(t, addr)
	expect(t, c.cmd("EHLO client.example.test"), "250 ")
	expect(t, c.cmd("MAIL FROM:<"+from+">"), "250 ")

	for _, r := range rcpts {
		expect(t, c.cmd("RCPT TO:<"+r+">"), "250 ")
	}

	rp := c.cmd("DATA")
	if !strings.HasPrefix(rp, "354") {
		return "", rp
	}

	got := c.cmd(content + ".")

	return strings.TrimPrefix(got, "250 2.0.0 Queued as "), got
}

// TestAutomaticCopies: always, sender and recipient rules on a
// two-recipient message; two rule hits on one audit address give one
// hidden copy that keeps both sources; copies never merge with visible
// recipients and an alias fanout does not multiply them (ARCHITECTURE
// "Canonical rewriting and automatic blind copies", tests).
func TestAutomaticCopies(t *testing.T) {
	addr, st := bccPipeline(t, nil)

	qid, rp := sendMail(t, addr, "kim@example.org", "user@example.test", "anna@example.test")
	if qid == "" {
		t.Fatal(rp)
	}

	j, _ := st.Job(queue.QueueID(qid))

	byAddr := map[string]queue.Recipient{}
	for _, r := range j.Env.Recipients {
		byAddr[r.Effective] = r
	}

	if len(j.Env.Recipients) != 5 || byAddr["user@example.test"].Hidden() || byAddr["anna@example.test"].Hidden() {
		t.Fatalf("recipients: %+v", j.Env.Recipients)
	}

	checkCopies(t, byAddr)
}

func checkCopies(t *testing.T, byAddr map[string]queue.Recipient) {
	t.Helper()

	audit := byAddr["audit@company.test"]
	if !audit.Hidden() || audit.Route != "hub" || len(audit.Via) != 2 || audit.Via[0].RuleID != "out" || audit.Via[0].Origin != queuewire.NoOrigin ||
		audit.Via[1].RuleID != "in" || audit.Via[1].Origin != 0 || audit.Via[1].Address != "user@example.test" {
		t.Fatalf("audit copy: %+v", audit)
	}

	if r := byAddr["records@company.test"]; !r.Hidden() || r.Via[0].RuleID != "records" {
		t.Fatalf("fixed copy: %+v", r)
	}

	if r := byAddr["desk@company.test"]; !r.Hidden() || len(r.Via) != 1 || r.Via[0].Origin != 1 {
		t.Fatalf("domain copy: %+v", r)
	}
}

// TestArchiveCopies (M4.3 WP-2): the archive profile plans copies as
// ordinary rules do: duplicate hits on one archive address give one
// hidden copy with every source, different addresses give one copy each.
func TestArchiveCopies(t *testing.T) {
	addr, st := bccPipeline(t, func(ic *config.Instance) {
		ic.BccRules[1].Archive, ic.BccRules[2].Archive = true, true
	})

	qid, rp := sendMail(t, addr, "kim@example.org", "user@example.test", "anna@example.test")
	if qid == "" {
		t.Fatal(rp)
	}

	j, _ := st.Job(queue.QueueID(qid))

	byAddr := map[string]queue.Recipient{}
	for _, r := range j.Env.Recipients {
		byAddr[r.Effective] = r
	}

	if len(j.Env.Recipients) != 5 {
		t.Fatalf("recipients: %+v", j.Env.Recipients)
	}

	checkCopies(t, byAddr)
}

// TestArchiveNotArchived: a message whose every
// recipient lies in an archive rule's destination set is an archive copy
// arriving again and gets no archive copy; an ordinary rule still
// applies, and a message with another recipient is archived.
func TestArchiveNotArchived(t *testing.T) {
	addr, st := bccPipeline(t, func(ic *config.Instance) {
		ic.InboundDomains = append(ic.InboundDomains, config.InboundDomain{Domain: "company.test", Route: "hub"})
		ic.BccRules[0].Archive = true
	})

	count := func(rcpts ...string) (int, bool) {
		t.Helper()

		qid, rp := sendMail(t, addr, "", rcpts...)
		if qid == "" {
			t.Fatal(rp)
		}

		j, _ := st.Job(queue.QueueID(qid))
		n, records := 0, false

		for _, r := range j.Env.Recipients {
			if r.Hidden() {
				n++
				records = records || r.Effective == "records@company.test"
			}
		}

		return n, records
	}

	if n, records := count("records@company.test"); records || n != 0 {
		t.Fatalf("archive copy archived again: %d hidden, records %v", n, records)
	}

	if _, records := count("records@company.test", "anna@example.test"); !records {
		t.Fatal("a message with another recipient was not archived")
	}

	// A user in the archive's own domain is archived.
	if _, records := count("user@company.test"); !records {
		t.Fatal("mail to a user in the archive domain was not archived")
	}
}

// TestArchiveSourcesKept: an ordinary copy keeps
// MaxVias sources and drops the rest; an archive copy that would lose a
// source defers the message instead.
func TestArchiveSourcesKept(t *testing.T) {
	rcpts := make([]string, queuewire.MaxVias+1)
	for i := range rcpts {
		rcpts[i] = fmt.Sprintf("r%d@example.test", i)
	}

	only := func(archive bool) func(*config.Instance) {
		return func(ic *config.Instance) {
			ic.BccRules = ic.BccRules[2:]
			ic.BccRules[0].Archive = archive
		}
	}

	addr, st := bccPipeline(t, only(false))

	qid, rp := sendMail(t, addr, "kim@example.org", rcpts...)
	if qid == "" {
		t.Fatal(rp)
	}

	if j, _ := st.Job(queue.QueueID(qid)); len(j.Env.Recipients) != len(rcpts)+1 || len(j.Env.Recipients[len(rcpts)].Via) != queuewire.MaxVias {
		t.Fatalf("ordinary copy: %d recipients", len(j.Env.Recipients))
	}

	archived, _ := bccPipeline(t, only(true))
	if _, rp := sendMail(t, archived, "kim@example.org", rcpts...); !strings.HasPrefix(rp, "451 4.3.0") {
		t.Fatalf("archive copy past MaxVias sources: %s", rp)
	}
}

// TestAutomaticCopyFailures: the null sender skips only the sender rule;
// a target outside the allowlist defers the message at DATA; copies count
// against cleanup.max_final_recipients.
func TestAutomaticCopyFailures(t *testing.T) {
	addr, st := bccPipeline(t, nil)

	qid, rp := sendMail(t, addr, "", "anna@example.test")
	if qid == "" {
		t.Fatal(rp)
	}

	j, _ := st.Job(queue.QueueID(qid))
	if len(j.Env.Recipients) != 3 { // anna, records, desk
		t.Fatalf("null sender: %+v", j.Env.Recipients)
	}

	if _, rp := sendMail(t, addr, "kim@example.org", "bad@example.test"); !strings.HasPrefix(rp, "451 4.3.0") {
		t.Fatalf("target outside the allowlist: %s", rp)
	}

	small, _ := bccPipeline(t, func(ic *config.Instance) { ic.MaxFinalRecipient = 3 })
	if _, rp := sendMail(t, small, "kim@example.org", "user@example.test", "anna@example.test"); !strings.HasPrefix(rp, "452 4.5.3") {
		t.Fatalf("copies past the final limit: %s", rp)
	}
}

// TestCopyNeverMerges: a copy target that is also an accepted RCPT stays
// a separate hidden recipient.
func TestCopyNeverMerges(t *testing.T) {
	addr, st := bccPipeline(t, func(ic *config.Instance) {
		ic.InboundDomains = append(ic.InboundDomains, config.InboundDomain{Domain: "company.test", Route: "hub"})
		ic.BccRules = ic.BccRules[:1]
	})

	qid, rp := sendMail(t, addr, "kim@example.org", "records@company.test")
	if qid == "" {
		t.Fatal(rp)
	}

	j, _ := st.Job(queue.QueueID(qid))
	if len(j.Env.Recipients) != 2 || j.Env.Recipients[0].Hidden() || !j.Env.Recipients[1].Hidden() ||
		j.Env.Recipients[0].Effective != j.Env.Recipients[1].Effective {
		t.Fatalf("recipients: %+v", j.Env.Recipients)
	}
}

// TestArchiveDelivery: a message is an archive copy
// arriving again when every recipient is a destination of any archive
// rule; domains compare by their A-label and local parts without case.
func TestArchiveDelivery(t *testing.T) {
	r := &rules{bcc: []bccRule{
		{id: "a", source: "always", target: "a@company.test", archive: true},
		{id: "b", source: "always", target: "b@company.test", archive: true},
		{id: "idn", source: "always", target: "records@xn--bcher-kva.test", archive: true},
		{id: "vault", source: "recipient", mapName: "m", allowed: []string{"vault.test"}, archive: true},
		{id: "desk", source: "always", target: "desk@company.test"},
	}}

	for name, tc := range map[string]struct {
		rcpts []string
		again bool
	}{
		"one static target":         {[]string{"a@company.test"}, true},
		"two static targets":        {[]string{"a@company.test", "B@company.test"}, true},
		"U-label of a target":       {[]string{"records@b\u00fccher.test"}, true},
		"map destination domain":    {[]string{"x@vault.test"}, true},
		"user in a target's domain": {[]string{"user@company.test"}, false},
		"ordinary target":           {[]string{"desk@company.test"}, false},
		"archive and a user":        {[]string{"a@company.test", "user@example.test"}, false},
		"no recipient":              {nil, false},
	} {
		origins := make([]origin, len(tc.rcpts))
		for i, a := range tc.rcpts {
			origins[i] = origin{received: a}
		}

		if got := r.archiveDelivery(origins); got != tc.again {
			t.Errorf("%s: %v, want %v", name, got, tc.again)
		}
	}
}
