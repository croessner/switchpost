package receive

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/manage"
	"github.com/croessner/switchpost/internal/nauthilus"
	"github.com/croessner/switchpost/smtp"
)

// maxJournal bounds the entries of one session, journalRoom the entries kept for each
// session on average: a few long sessions may use the room of many short ones.
const (
	maxJournal  = 512
	journalRoom = 32
)

// journal is what one session decided, as it did (M16.1; ARCHITECTURE "CLI, HTTP
// contracts and documentation", "What happened then?"). It names rules, maps, keys,
// actions and replies. It holds no value of a map, no login secret and no content.
// A nil journal keeps nothing.
type journal struct {
	mu  sync.Mutex
	rec manage.SessionRecord
	// generation and revision are the ones the entries to come are decided in.
	generation uint64
	revision   string
}

type journalKey struct{}

// with lets what ctx reaches note its decisions in j.
func (j *journal) with(ctx context.Context) context.Context {
	if j == nil {
		return ctx
	}

	return context.WithValue(ctx, journalKey{}, j)
}

func journalOf(ctx context.Context) *journal {
	j, _ := ctx.Value(journalKey{}).(*journal)

	return j
}

func (j *journal) add(d manage.Decision) {
	if j == nil {
		return
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	if len(j.rec.Decisions) >= maxJournal {
		j.rec.Truncated = true

		return
	}

	d.At = time.Now().UTC()
	d.Generation, d.Revision = j.generation, j.revision
	j.rec.Decisions = append(j.rec.Decisions, d)
}

// serve notes the generation of the entries to come.
func (j *journal) serve(g *generation) {
	if j == nil || g == nil {
		return
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	j.generation, j.revision = g.id, g.revision
}

// message notes a message of the session.
func (j *journal) message(queueID string) {
	if j == nil || queueID == "" {
		return
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	if !slices.Contains(j.rec.QueueIDs, queueID) {
		j.rec.QueueIDs = append(j.rec.QueueIDs, queueID)
	}
}

// end closes the record.
func (j *journal) end() {
	if j == nil {
		return
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	t := time.Now().UTC()
	j.rec.Ended = &t
}

func (j *journal) copy() manage.SessionRecord {
	j.mu.Lock()
	defer j.mu.Unlock()

	r := j.rec
	r.QueueIDs, r.Decisions = slices.Clone(r.QueueIDs), slices.Clone(r.Decisions)

	return r
}

// noteRule notes what a rule said; observe marks one whose word does not count.
func noteRule(ctx context.Context, stage, id, kind, about, result string, observe bool) {
	journalOf(ctx).add(manage.Decision{Stage: stage, Rule: id, Kind: kind, About: about, Result: actionName(result), Observed: observe})
}

// heard is what a rule said: for an observed one the action it would have taken, and
// for an observed external entry only that it was asked, since its answer comes later
// and to the log.
func heard(e *extEntry, mode, intended, action string) string {
	switch {
	case mode != "observe":
		return action
	case e != nil:
		return "asked"
	}

	return intended
}

// actionName is an action without the text it carries.
func actionName(action string) string {
	switch _, hold := isHold(action); {
	case hold:
		return "hold"
	case strings.HasPrefix(action, prependAction):
		return "prepend"
	}

	return action
}

// kindOf names the adapter of an entry, or what a rule of its own checks.
func kindOf(e *extEntry, use string) string {
	switch {
	case e != nil:
		return e.ext.kind()
	case use != "":
		return use
	}

	return "static"
}

// reply notes the reply to a command; a zero one means that it was accepted.
func (j *journal) reply(command, about string, rp smtp.Reply) {
	if j == nil {
		return
	}

	d := manage.Decision{Stage: command, Kind: "reply", About: about, Result: "accepted"}
	if rp.Code != 0 {
		d.Code, d.Enhanced, d.Text, d.Result = rp.Code, rp.Enhanced.String(), strings.Join(rp.Lines, "\n"), "replied"
	}

	j.add(d)
}

// login notes the answer to a login: the account of one that succeeded, and never
// what a client that failed sent as its name.
func (j *journal) login(mechanism string, v nauthilus.Verdict) {
	d := manage.Decision{Stage: "auth", Kind: strings.ToLower(mechanism), Result: "unavailable", Text: v.Cause}

	switch v.Result {
	case nauthilus.OK:
		d.Result, d.About, d.Text = "permit", v.Account, ""
	case nauthilus.Invalid:
		d.Result = "reject"
	}

	j.add(d)
}

// notedMap notes every question to a map of the configuration, with its key and
// whether it answered.
type notedMap struct {
	name string
	m    lookup.Map
}

func (n notedMap) Lookup(ctx context.Context, key string) lookup.Result {
	res := n.m.Lookup(ctx, key)

	d := manage.Decision{Kind: "lookup", Map: n.name, About: key, Result: res.Kind.String()}
	if res.Failed() {
		d.Text = res.Detail
	}

	journalOf(ctx).add(d)

	return res
}

// journals keeps the records of the last sessions of the process.
type journals struct {
	mu   sync.Mutex
	max  int // sessions; 0 keeps none
	open []*journal
}

// start opens the record of a session, which stays readable while it runs.
func (k *journals) start(rec manage.SessionRecord) *journal {
	if k == nil || k.max <= 0 {
		return nil
	}

	j := &journal{rec: rec}
	j.rec.Started = time.Now().UTC()

	k.mu.Lock()
	defer k.mu.Unlock()

	k.open = append(k.open, j)
	k.trim()

	return j
}

// trim drops the oldest records past the bounds. A running session that is dropped
// goes on noting into a record nobody finds.
func (k *journals) trim() {
	entries, keep := 0, len(k.open)

	for i := len(k.open) - 1; i >= 0; i-- {
		k.open[i].mu.Lock()
		entries += len(k.open[i].rec.Decisions)
		k.open[i].mu.Unlock()

		if len(k.open)-i > k.max || entries > max(k.max*journalRoom, maxJournal) {
			break
		}

		keep = i
	}

	k.open = slices.Delete(k.open, 0, keep)
}

// find is the record of a session or of the one that received a message.
func (k *journals) find(session, queueID string) (manage.SessionRecord, bool) {
	k.mu.Lock()
	open := slices.Clone(k.open)
	k.mu.Unlock()

	for _, j := range slices.Backward(open) {
		r := j.copy()
		if session != "" && r.Session == session || queueID != "" && slices.Contains(r.QueueIDs, queueID) {
			return r, true
		}
	}

	return manage.SessionRecord{}, false
}
