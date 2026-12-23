//go:build unix

package manage

import (
	"net/http"
	"time"
)

// Decision is one step of what a role decided: a rule that matched, a question to a
// map, or the reply to a command (M16.1). It holds no value of a map, no login secret
// and no message content.
type Decision struct {
	At time.Time `json:"at"`
	// Generation and Revision are the configuration it was decided in.
	Generation uint64 `json:"generation"`
	Revision   string `json:"revision,omitempty"`
	// Stage is the list or command.
	Stage string `json:"stage,omitempty"`
	// Kind is reply, lookup, or what the rule asks: static, a check of
	// SwitchPost's own, or the adapter of an external entry.
	Kind string `json:"kind"`
	Rule string `json:"rule,omitempty"`
	Map  string `json:"map,omitempty"`
	// About is the address, key or client the step is about.
	About string `json:"about,omitempty"`
	// Result is the action of a rule, the result of a lookup, or accepted or
	// replied.
	Result string `json:"result"`
	// Observed: the rule only watched, and its result had no effect.
	Observed bool   `json:"observed,omitempty"`
	Code     int    `json:"code,omitempty"`
	Enhanced string `json:"enhanced,omitempty"`
	Text     string `json:"text,omitempty"`
}

// SessionRecord is GET /v1/decisions: what a session decided, as it did. It is
// read back, never judged again with the maps and rules of today.
type SessionRecord struct {
	Session  string     `json:"session"`
	Listener string     `json:"listener"`
	Client   string     `json:"client,omitempty"`
	Started  time.Time  `json:"started"`
	Ended    *time.Time `json:"ended,omitempty"` // absent while it runs
	QueueIDs []string   `json:"queue_ids,omitempty"`
	// Truncated: the session decided more than a record holds.
	Truncated bool       `json:"truncated,omitempty"`
	Decisions []Decision `json:"decisions"`
}

// maxRecordID bounds a session or queue ID in a query.
const maxRecordID = 64

// AddDecisions serves the records of past and running sessions.
func (s *Server) AddDecisions(find func(session, queueID string) (SessionRecord, bool)) {
	s.Add("GET /v1/decisions", "decisions", PermInspect, func(w http.ResponseWriter, r *http.Request, p Peer) {
		session, queueID := r.URL.Query().Get("session"), r.URL.Query().Get("queue_id")
		if (session == "") == (queueID == "") || len(session) > maxRecordID || len(queueID) > maxRecordID {
			Refuse(w, http.StatusBadRequest, CodeInvalid, "name a session or a queue_id")

			return
		}

		rec, ok := find(session, queueID)
		s.Log.Debug("admin query", p.Attr(), "operation", "decisions", "session", session, "queue_id", queueID, "found", ok)

		if !ok {
			Refuse(w, http.StatusNotFound, CodeNotFound, "this process keeps no record of it: it is unknown, older than the records kept, or from before the start")

			return
		}

		if rec.Decisions == nil {
			rec.Decisions = []Decision{}
		}

		Answer(w, http.StatusOK, rec)
	})
}
