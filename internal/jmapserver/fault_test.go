//go:build pgtest

package jmapserver

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/relay/submissionv1"
)

// lossy relays connections to the database. After arm(n) it passes the nth
// message of a client on, but ends the connection instead of the answer.
type lossy struct{ left atomic.Int64 }

func (l *lossy) arm(n int) { l.left.Store(int64(n)) }

func (l *lossy) listen(t *testing.T) (dir string) {
	t.Helper()

	server := os.Getenv("SWITCHPOST_PG_SOCKET")

	dir, err := os.MkdirTemp("", "pg") // a short path, for the socket
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", filepath.Join(dir, filepath.Base(server)))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}

			s, err := (&net.Dialer{}).Dial("unix", server)
			if err != nil {
				_ = c.Close()

				continue
			}

			go func() { _, _ = io.Copy(c, s); _ = c.Close() }()
			go l.relay(c, s)
		}
	}()

	return dir
}

func (l *lossy) relay(c, s net.Conn) {
	defer s.Close()
	defer c.Close()

	for buf := make([]byte, 64<<10); ; {
		n, err := c.Read(buf)
		if err != nil {
			return
		}

		if l.left.Add(-1) == 0 {
			_ = c.Close()
			_, _ = s.Write(buf[:n])

			time.Sleep(20 * time.Millisecond) // the server works on it

			return
		}

		if _, err := s.Write(buf[:n]); err != nil {
			return
		}
	}
}

// TestLostAnswers cuts the connection to the database at every step of a
// creation. Whatever the client is told is true: what it created is there, and
// of what it did not create nothing is there or sent.
func TestLostAnswers(t *testing.T) {
	for name, answer := range map[string]func(int, *submissionv1.Begin) (*submissionv1.SubmitResponse, error){"taken": taken, "refused": refusing(550)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var l lossy

			h := startAt(t, l.listen(t), nil)
			h.instance.set(answer)
			h.set(`"create":{}`)

			told := map[string]int{}

			for step := 1; step <= 40; step++ {
				told[h.attempt(t, &l, step, name)]++

				h.sql("DELETE FROM sp_jmap_submission WHERE account = $1", h.name)
			}

			// Steps that cut nothing prove nothing.
			if told["created"]+told[setInvalidRecipients]+told[setForbiddenToSend] == 0 || len(told) < 2 {
				t.Errorf("no answer was lost: %v", told)
			}
		})
	}
}

// attempt creates a submission, loses an answer on the way, and checks the answer against what is stored and
// sent.
func (h *harness) attempt(t *testing.T, l *lossy, step int, name string) string {
	t.Helper()

	before := len(h.instance.seen())

	l.arm(step)

	code, raw := h.do(h.request(http.MethodPost, pathAPI, fmt.Sprintf(`{"using":[%q],"methodCalls":[["EmailSubmission/set",{"accountId":%q,"create":{"c":%s}},"s"]]}`, capSubmission, h.id, h.creation(""))))

	l.arm(0)

	if code == http.StatusServiceUnavailable {
		if n := h.rows("sp_jmap_submission"); n != 0 {
			t.Errorf("no answer, but %d submissions", n)
		}

		return "503"
	}

	r := into[response](t, jsontext.Value(raw)).MethodResponses[0]
	if r.Name == "error" {
		h.checkError(t, string(r.Args), name == "taken" && len(h.instance.seen()) != before)

		return string(r.Args)
	}

	set := into[setResult](t, r.Args)

	if err := set.NotCreated["c"]; err != nil {
		if n := h.rows("sp_jmap_submission"); n != 0 || err.Type == setServerFail && len(h.instance.seen()) != before {
			t.Errorf("not created (%s), but %d submissions and %d calls", err.Type, n, len(h.instance.seen())-before)
		}

		return err.Type
	}

	if v, ok := h.get(set.Created["c"].ID); !ok || v.UndoStatus != undoFinal || len(h.instance.seen()) != before+1 {
		t.Errorf("created, but found %v, calls %d", ok, len(h.instance.seen())-before)
	}

	return "created"
}

// checkError: only serverPartialFail leaves a submission, and nobody has the message without one.
func (h *harness) checkError(t *testing.T, args string, sent bool) {
	t.Helper()

	n := h.rows("sp_jmap_submission")
	if n != 0 && !strings.Contains(args, errServerPartialFail) {
		t.Errorf("%s, but there is a submission", args)
	}

	if n == 0 && sent {
		t.Errorf("%s, and the message is sent without a submission", args)
	}
}

// TestNotAdmitted: when the instance does not admit the service any more, that
// says nothing about a job it did not answer before.
func TestNotAdmitted(t *testing.T) {
	h := start(t, nil)
	h.instance.set(silent)
	sub := h.send("")

	h.instance.set(func(int, *submissionv1.Begin) (*submissionv1.SubmitResponse, error) {
		return nil, status.Error(codes.PermissionDenied, "no")
	})
	h.sql("UPDATE sp_jmap_submission SET next_at = now(), open_until = now(), first_dispatch = now() - interval '25 hours' WHERE account = $1", h.name)
	eventually(t, "the end", func() bool {
		v, _ := h.get(sub.ID)

		return v.DeliveryStatus["ben@example.net"].Delivered == deliveredUnknown
	})
}

// TestOtherInstance: what one instance may have is never given to another one.
func TestOtherInstance(t *testing.T) {
	h := start(t, nil)
	h.instance.set(silent)

	sent, waiting := h.send(""), h.send(held(`{"HOLDFOR":"600"}`))

	other := testStore(t, storeSettings{instance: "other"})

	h.sql("UPDATE sp_jmap_submission SET next_at = now() + CASE id WHEN $2 THEN interval '0' ELSE interval '1 hour' END, instance = CASE id WHEN $2 THEN 'third' ELSE instance END WHERE account = $1", h.name, sent.ID)

	if claimed, err := other.claimOne(t.Context(), h.name, sent.ID, phaseSending, "x", time.Minute); err != nil || claimed != nil {
		t.Errorf("claimed %+v, %v", claimed, err)
	}

	h.sql("UPDATE sp_jmap_submission SET instance = 'other', next_at = now() WHERE account = $1 AND id = $2", h.name, sent.ID)

	claimed, err := other.claimOne(t.Context(), h.name, sent.ID, phaseSending, "x", time.Minute)
	if err != nil || claimed == nil || waiting.UndoStatus != undoPending {
		t.Errorf("the instance does not get its own: %v, %v", claimed, err)
	}
}

// TestHeldInFull: a release time never comes before the time the client asked
// for has passed, whatever fraction of a second the request arrives in.
func TestHeldInFull(t *testing.T) {
	h := start(t, nil)

	for range 5 {
		asked := time.Now()

		at, err := time.Parse(time.RFC3339, h.send(held(`{"HOLDFOR":"600"}`)).SendAt)
		if err != nil || at.Before(asked.Add(600*time.Second-50*time.Millisecond)) || at.After(asked.Add(605*time.Second)) {
			t.Errorf("asked at %v for 600 s, sent at %v: %v", asked, at, err)
		}

		time.Sleep(230 * time.Millisecond)
	}
}

// TestClaimIsAChange: the end of the time to cancel moves the state.
func TestClaimIsAChange(t *testing.T) {
	h := start(t, nil)
	h.instance.set(func(int, *submissionv1.Begin) (*submissionv1.SubmitResponse, error) {
		time.Sleep(time.Second)

		return taken(0, nil)
	})

	sub := h.send(held(`{"HOLDFOR":"600"}`))
	before := h.set(`"create":{}`).State
	h.sql("UPDATE sp_jmap_submission SET next_at = now() WHERE account = $1", h.name)

	eventually(t, "the claim", func() bool {
		v, _ := h.get(sub.ID)

		return v.UndoStatus == undoFinal
	})

	if h.set(`"create":{}`).State == before {
		t.Error("undoStatus changed and the state did not")
	}
}

// TestWholeObject: a client may send back the object it has read, with
// undoStatus changed.
func TestWholeObject(t *testing.T) {
	h := start(t, nil)
	sub := h.send(held(`{"HOLDFOR":"600"}`))

	whole := func(id string) string {
		list := into[struct {
			List []jsontext.Value `json:"list"`
		}](t, h.call(`["EmailSubmission/get",{"accountId":"$A","ids":["`+id+`"]},"g"]`, "").MethodResponses[0].Args).List

		return string(list[0])
	}(sub.ID)

	if err := h.set(`"update":{"` + sub.ID + `":` + strings.Replace(whole, `"emailId":"M1"`, `"emailId":"M2"`, 1) + `}`).NotUpdated[sub.ID]; err == nil || err.Type != setInvalidProperties {
		t.Errorf("another Email: %+v", err)
	}

	if r := h.set(`"update":{"` + sub.ID + `":` + whole + `}`); r.NotUpdated[sub.ID] != nil {
		t.Errorf("nothing changed: %+v", r.NotUpdated[sub.ID])
	}

	if v, _ := h.get(sub.ID); v.UndoStatus != undoPending {
		t.Errorf("canceled by nothing: %+v", v)
	}

	if r := h.set(`"update":{"` + sub.ID + `":` + strings.Replace(whole, `"pending"`, `"canceled"`, 1) + `}`); r.NotUpdated[sub.ID] != nil {
		t.Errorf("cancel: %+v", r.NotUpdated[sub.ID])
	}

	if v, _ := h.get(sub.ID); v.UndoStatus != undoCanceled {
		t.Errorf("not canceled: %+v", v)
	}
}

// TestIfInStateLater: a change that failed does not use up the condition.
func TestIfInStateLater(t *testing.T) {
	h := start(t, nil)
	r := &submissionRun{turn: &turn{user: &user{account: h.name, id: h.id}, srv: h.Server}, out: newSetResponse(h.id, ""), emails: map[string]string{}}

	state, err := h.store.state(t.Context(), h.name)
	if err != nil {
		h.set(`"create":{}`)

		if state, err = h.store.state(t.Context(), h.name); err != nil {
			t.Fatal(err)
		}
	}

	r.expect = &state

	if err := r.destroy(t.Context(), "S-none"); !errors.Is(err, errNoSubmission) {
		t.Fatal(err)
	}

	sub := h.send(held(`{"HOLDFOR":"600"}`))

	if err := r.update(t.Context(), sub.ID, object{"undoStatus": jsontext.Value(`"canceled"`)}); !errors.Is(err, errState) {
		t.Errorf("a change after another request's: %v", err)
	}
}

// TestSamePatch: several submissions of one Email change it once, by all of
// their patches.
func TestSamePatch(t *testing.T) {
	h := start(t, nil)
	h.set(`"create":{"a":` + h.creation("") + `,"b":` + h.creation("") + `},"onSuccessUpdateEmail":{"#a":{"keywords/$draft":null},"#b":{"mailboxIds/x":true}}`)

	if len(h.mailbox.sets) != 1 || !strings.Contains(h.mailbox.sets[0], "$draft") || !strings.Contains(h.mailbox.sets[0], "mailboxIds/x") {
		t.Errorf("%v", h.mailbox.sets)
	}
}

// TestGrowth: results that refer to results do not grow without bound.
func TestGrowth(t *testing.T) {
	h := start(t, nil)
	calls := []string{`["Core/echo",{"x":"` + strings.Repeat("a", 1<<20) + `"},"0"]`}

	for i := 1; i < 12; i++ {
		ref := fmt.Sprintf(`{"resultOf":"%d","name":"Core/echo","path":""}`, i-1)
		calls = append(calls, fmt.Sprintf(`["Core/echo",{"#a":%s,"#b":%s},"%d"]`, ref, ref, i))
	}

	r := h.call(strings.Join(calls, ","), "").MethodResponses
	if last := r[len(r)-1]; last.Name != "error" || !strings.Contains(string(r[2].Args)+string(r[3].Args), errRequestTooLarge) {
		t.Errorf("%s %d octets", last.Name, len(last.Args))
	}
}

// TestRequests: what the server refuses at the HTTP level or because of size.
func TestRequests(t *testing.T) {
	h := start(t, func(c *config.JMAPService) { c.Limits.MaxMessageBytes = 100 })

	if code, _ := h.do(h.request(http.MethodGet, pathEvents+"?types=*&closeafter=no&ping=0", "body")); code != http.StatusBadRequest {
		t.Errorf("an event source with a body: %d", code)
	}

	for _, p := range []string{pathEvents + "x?types=*&closeafter=no&ping=0", pathAPI + "x"} {
		if code, _ := h.do(h.request(http.MethodGet, p, "")); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d", p, code)
		}
	}

	for _, p := range []string{pathHealth, pathJMAPHealth} {
		if code, _ := h.do(h.request(http.MethodGet, p, "")); code != http.StatusNoContent {
			t.Errorf("%s: %d", p, code)
		}
	}

	// 98 octets as stored, 102 with the line ends that are sent.
	head := "From: anna@example.test\nTo: a@x.test\n\n"
	h.mailbox.emails["Mlf"] = head + strings.Repeat("x", 98-len(head)-1) + "\n"

	if err := h.set(`"create":{"c":{"identityId":"` + baseIdentity("anna@example.test") + `","emailId":"Mlf"}}`).NotCreated["c"]; err == nil || err.Type != setTooLarge {
		t.Errorf("larger on the wire: %+v", err)
	}
}
