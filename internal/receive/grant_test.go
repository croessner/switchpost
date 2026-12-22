package receive

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/copygrant"
	"github.com/croessner/switchpost/internal/queue"
)

var grantKey = []byte(strings.Repeat("k", copygrant.MinKey))

const grantBody = "Subject: copy\r\n\r\n.dot and body\r\n"

// grantPipeline is a pipeline with a prepared listener that wants grants.
func grantPipeline(t *testing.T) (string, interface {
	Candidates(limit int) []queue.Candidate
}) {
	t.Helper()

	key := filepath.Join(t.TempDir(), "grant-key")
	if err := os.WriteFile(key, append(bytes.Clone(grantKey), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	addrs, st := pipelineWith(t, func(ic *config.Instance) {
		ic.Listeners["prepared"] = config.Listener{Protocol: "smtp", Addresses: []string{"127.0.0.1"}, Port: 26, MaxConnections: 100, Prepared: true,
			PreparedClients: []string{"127.0.0.1/32"}, PreparedGrantKey: config.SecretFile(key)}
	}, nil)

	return addrs["prepared"], st
}

// grantFor issues a grant for one copy of grantBody.
func grantFor(branch, sender, rcpt string) copygrant.Copy {
	return copygrant.Copy{ID: copygrant.BranchID("p", "ctx", 1, branch), Digest: sha256.Sum256([]byte(grantBody)),
		Expires: time.Now().Add(time.Hour), Sender: sender, Recipient: rcpt}
}

// submitCopy runs one transaction and returns the first reply that is no
// success, or the final one.
func submitCopy(t *testing.T, addr, sender, param, body string, rcpts ...string) string {
	t.Helper()

	c := dial(t, addr)
	defer c.cmd("QUIT")

	expect(t, c.cmd("EHLO srsmail.invalid"), "250 ")

	if rp := c.cmd("MAIL FROM:<" + sender + ">" + param); !strings.HasPrefix(rp, "250 ") {
		return rp
	}

	for _, r := range rcpts {
		if rp := c.cmd("RCPT TO:<" + r + ">"); !strings.HasPrefix(rp, "250 ") {
			return rp
		}
	}

	expect(t, c.cmd("DATA"), "354")

	return c.cmd(strings.ReplaceAll(strings.TrimSuffix(body, "\r\n"), "\n.", "\n..") + "\r\n.")
}

// TestPreparedGrant (M6.1): a copy enters only with a grant for its
// envelope and its bytes; the same copy again gets the first queue ID and
// adds no job, other bytes under the same branch are refused for good.
func TestPreparedGrant(t *testing.T) {
	const from, to = "srs@forward.test", "user@example.test"

	addr, st := grantPipeline(t)
	param := func(c copygrant.Copy) string { return " " + copygrant.Keyword + "=" + c.Sign(grantKey) }
	jobs := func() int { return len(st.Candidates(100)) }

	valid := grantFor("b1", from, to)
	expired, foreign := valid, valid
	expired.Expires = time.Now().Add(-time.Second)

	for name, tc := range map[string]struct {
		param, sender, body string
		rcpts               []string
		want                string
	}{
		"no grant":        {"", from, grantBody, []string{to}, "451 4.7.1"},
		"empty":           {" " + copygrant.Keyword, from, grantBody, []string{to}, "501 "},
		"malformed":       {" " + copygrant.Keyword + "=1.x", from, grantBody, []string{to}, "451 4.7.1"},
		"expired":         {param(expired), from, grantBody, []string{to}, "451 4.7.1"},
		"foreign key":     {" " + copygrant.Keyword + "=" + foreign.Sign(bytes.Repeat([]byte("x"), copygrant.MinKey)), from, grantBody, []string{to}, "451 4.7.1"},
		"other sender":    {param(valid), "other@forward.test", grantBody, []string{to}, "451 4.7.1"},
		"other recipient": {param(valid), from, grantBody, []string{"anna@example.test"}, "451 4.7.1"},
		"two recipients":  {param(valid), from, grantBody, []string{to, to}, "451 4.7.1"},
		"other bytes":     {param(valid), from, grantBody + "more\r\n", []string{to}, "451 4.7.1"},
	} {
		if rp := submitCopy(t, addr, tc.sender, tc.param, tc.body, tc.rcpts...); !strings.HasPrefix(rp, tc.want) {
			t.Errorf("%s: %q, want %s", name, rp, tc.want)
		}
	}

	if n := jobs(); n != 0 {
		t.Fatalf("%d jobs after refusals", n)
	}

	first := submitCopy(t, addr, from, param(valid), grantBody, to)
	if !strings.HasPrefix(first, "250 2.0.0 Queued as ") || jobs() != 1 {
		t.Fatalf("valid copy: %q, %d jobs", first, jobs())
	}

	// The service signs again for the repetition, with a later expiry.
	again := valid
	again.Expires = again.Expires.Add(time.Minute)

	if rp := submitCopy(t, addr, from, param(again), grantBody, to); rp != first || jobs() != 1 {
		t.Fatalf("repeated copy: %q, want %q; %d jobs", rp, first, jobs())
	}

	changed := valid
	changed.Digest = sha256.Sum256([]byte(grantBody + "more\r\n"))

	if rp := submitCopy(t, addr, from, param(changed), grantBody+"more\r\n", to); !strings.HasPrefix(rp, "554 5.7.1") || jobs() != 1 {
		t.Fatalf("other bytes under a new grant for the branch: %q, %d jobs", rp, jobs())
	}

	if rp := submitCopy(t, addr, from, param(grantFor("b2", from, to)), grantBody, to); !strings.HasPrefix(rp, "250 ") || rp == first || jobs() != 2 {
		t.Fatalf("another branch: %q, %d jobs", rp, jobs())
	}
}

// TestPreparedGrantReports: the delivery report parameters belong to the
// grant and to the receipt.
func TestPreparedGrantReports(t *testing.T) {
	const from, to = "srs@forward.test", "user@example.test"

	addr, st := grantPipeline(t)
	param := func(c copygrant.Copy) string { return " " + copygrant.Keyword + "=" + c.Sign(grantKey) }
	jobs := func() int { return len(st.Candidates(100)) }
	valid := grantFor("b1", from, to)

	if rp := submitCopy(t, addr, from, param(valid), grantBody, to); !strings.HasPrefix(rp, "250 ") {
		t.Fatalf("valid copy: %q", rp)
	}

	if rp := submitCopy(t, addr, from, " RET=HDRS"+param(valid), grantBody, to); !strings.HasPrefix(rp, "451 4.7.1") || jobs() != 1 {
		t.Fatalf("other report parameters under the grant: %q, %d jobs", rp, jobs())
	}

	reports := valid
	reports.DSN = " RET=HDRS"

	if rp := submitCopy(t, addr, from, " RET=HDRS"+param(reports), grantBody, to); !strings.HasPrefix(rp, "554 5.7.1") || jobs() != 1 {
		t.Fatalf("a repetition with other report parameters: %q, %d jobs", rp, jobs())
	}
}
