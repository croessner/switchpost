package jmapserver

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"slices"
	"strconv"
	"time"
)

// envelope is the Envelope of an EmailSubmission (RFC 8621 §7).
type envelope struct {
	MailFrom envelopeAddress   `json:"mailFrom"`
	RcptTo   []envelopeAddress `json:"rcptTo"`
}

type envelopeAddress struct {
	Email      string             `json:"email"`
	Parameters map[string]*string `json:"parameters"`
}

// deliveryStatus is the DeliveryStatus of one recipient.
type deliveryStatus struct {
	SMTPReply string `json:"smtpReply"`
	Delivered string `json:"delivered"`
	Displayed string `json:"displayed"`
}

const (
	deliveredQueued  = "queued"
	deliveredYes     = "yes"
	deliveredNo      = "no"
	deliveredUnknown = "unknown"
)

// outcome is what is known of a submission after its handoff. A refusal as a
// whole and an end without knowledge have no deliveries.
type outcome struct {
	// Reply is the refusal of the submission, by recipient where the instance
	// names one.
	Reply   string         `json:"reply,omitzero"`
	Refused map[int]string `json:"refused,omitempty"`
	// Unknown: the instance no longer answers for the submission.
	Unknown bool `json:"unknown,omitzero"`
	// Total is the number of deliveries, Deliveries the last outcome of each
	// that has one, by its number.
	Total      int              `json:"total,omitzero"`
	Deliveries map[int]delivery `json:"deliveries,omitempty"`
}

type delivery struct {
	Recipients []int  `json:"recipients"`
	State      string `json:"state"` // the delivered value it stands for
	Reply      string `json:"reply"`
}

// ended reports that no delivery is pending.
func (o *outcome) ended() bool {
	if o.Reply != "" || o.Unknown {
		return true
	}

	if o.Total == 0 || len(o.Deliveries) < o.Total {
		return false
	}

	for _, d := range o.Deliveries {
		if d.State == deliveredQueued {
			return false
		}
	}

	return true
}

// recipient is the status of the recipient with the number i. As long as one of
// its deliveries is pending it is queued; ended ones that differ are unknown.
func (o *outcome) recipient(i int, queueID string) deliveryStatus {
	st := deliveryStatus{SMTPReply: "250 2.0.0 queued " + queueID, Delivered: deliveredQueued, Displayed: "unknown"}
	if queueID == "" {
		st.SMTPReply = "250 2.0.0 waiting for the submission instance"
	}

	if o.Reply != "" {
		st.Delivered, st.SMTPReply = deliveredNo, cmp.Or(o.Refused[i], o.Reply)

		return st
	}

	var states []string

	for _, n := range sortedInts(o.Deliveries) {
		d := o.Deliveries[n]
		if !slices.Contains(d.Recipients, i) {
			continue
		}

		state := d.State
		if o.Unknown && state == deliveredQueued {
			state = deliveredUnknown // nobody will tell
		}

		if !slices.Contains(states, state) {
			states = append(states, state)
		}

		st.SMTPReply = d.Reply
	}

	switch {
	case slices.Contains(states, deliveredQueued):
	case o.ended() && len(states) == 0:
		st.Delivered = deliveredUnknown
	case len(states) == 0 || !o.Unknown && len(o.Deliveries) < o.Total:
		// A delivery without an outcome may be this recipient's.
	case len(states) == 1:
		st.Delivered = states[0]
	default:
		st.Delivered = deliveredUnknown
	}

	return st
}

func sortedInts[V any](m map[int]V) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}

	slices.Sort(out)

	return out
}

var submissionProperties = []string{"id", "identityId", "emailId", "threadId", "envelope", "sendAt", "undoStatus", "deliveryStatus", "dsnBlobIds", "mdnBlobIds"}

// view is an EmailSubmission object (RFC 8621 §7).
type view struct {
	ID             string                    `json:"id"`
	IdentityID     string                    `json:"identityId"`
	EmailID        string                    `json:"emailId"`
	ThreadID       string                    `json:"threadId"`
	Envelope       envelope                  `json:"envelope"`
	SendAt         string                    `json:"sendAt"`
	UndoStatus     string                    `json:"undoStatus"`
	DeliveryStatus map[string]deliveryStatus `json:"deliveryStatus"`
	DSNBlobIDs     []string                  `json:"dsnBlobIds"`
	MDNBlobIDs     []string                  `json:"mdnBlobIds"`
}

func (s *submission) view() view {
	v := view{
		ID: s.ID, IdentityID: s.Object.IdentityID, EmailID: s.Object.EmailID, ThreadID: s.Object.ThreadID, Envelope: s.Object.Envelope,
		SendAt: s.SendAt.UTC().Format(time.RFC3339), UndoStatus: s.Undo, DSNBlobIDs: []string{}, MDNBlobIDs: []string{},
	}

	if s.Undo == undoFinal {
		v.DeliveryStatus = map[string]deliveryStatus{}
		for i, r := range s.Object.Envelope.RcptTo {
			v.DeliveryStatus[r.Email] = s.Outcome.recipient(i, s.QueueID)
		}
	}

	return v
}

func submissionGet(ctx context.Context, t *turn, args object) ([]result, *methodError) {
	q, merr := readGet(args, submissionProperties)
	if merr != nil {
		return nil, merr
	}

	state, subs, err := t.srv.store.list(ctx, t.account, q.ids, maxObjectsInGet+1)
	if err != nil {
		return nil, t.srv.storeError(err)
	}

	out := getResponse{AccountID: t.id, State: stateString(state), List: []object{}, NotFound: []string{}}

	if q.ids == nil {
		if len(subs) > maxObjectsInGet {
			return nil, &methodError{Type: errRequestTooLarge, Description: "more submissions than one answer holds; name their ids"}
		}

		for _, s := range subs {
			out.List = append(out.List, selected(s.view(), q.properties))
		}
	}

	for _, id := range q.ids {
		if i := slices.IndexFunc(subs, func(s *submission) bool { return s.ID == id }); i >= 0 {
			out.List = append(out.List, selected(subs[i].view(), q.properties))
		} else {
			out.NotFound = append(out.NotFound, id)
		}
	}

	return one("EmailSubmission/get", out), nil
}

func stateString(n int64) string { return strconv.FormatInt(n, 10) }

func parseState(s string) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 64)

	return n, err == nil && n >= 0 && stateString(n) == s
}

// submissionChanges joins the changes of each object since the given state (RFC
// 8620 §5.2).
func submissionChanges(ctx context.Context, t *turn, args object) ([]result, *methodError) {
	since, limit, merr := readChanges(args)
	if merr != nil {
		return nil, merr
	}

	from, ok := parseState(since)
	if !ok {
		return nil, &methodError{Type: errCannotCalculate}
	}

	state, list, err := t.srv.store.changes(ctx, t.account, from)
	if err != nil {
		return nil, t.srv.storeError(err)
	}

	out := changesResponse{AccountID: t.id, OldState: since, NewState: stateString(state), Created: []string{}, Updated: []string{}, Destroyed: []string{}}

	if limit == 0 {
		limit = maxObjectsInGet
	}

	first, last := map[string]string{}, map[string]string{}

	for _, c := range list {
		if _, seen := first[c.ID]; !seen {
			if len(first) == limit {
				out.HasMore = true

				break
			}

			first[c.ID] = c.Kind
		}

		last[c.ID], out.NewState = c.Kind, stateString(c.State)
	}

	if !out.HasMore {
		out.NewState = stateString(state)
	}

	for id, was := range first {
		switch {
		case was == "created" && last[id] == "destroyed":
		case was == "created":
			out.Created = append(out.Created, id)
		case last[id] == "destroyed":
			out.Destroyed = append(out.Destroyed, id)
		default:
			out.Updated = append(out.Updated, id)
		}
	}

	return one("EmailSubmission/changes", out), nil
}

// comparator orders a query (RFC 8620 §5.5).
type comparator struct {
	Property  string `json:"property"`
	Ascending *bool  `json:"isAscending"`
	Collation string `json:"collation"`
}

type queryResponse struct {
	AccountID    string   `json:"accountId"`
	QueryState   string   `json:"queryState"`
	CanCalculate bool     `json:"canCalculateChanges"`
	Position     int      `json:"position"`
	IDs          []string `json:"ids"`
	Total        *int     `json:"total,omitzero"`
	Limit        int      `json:"limit,omitzero"`
}

func submissionQuery(ctx context.Context, t *turn, args object) ([]result, *methodError) {
	var (
		filter           jsontext.Value
		order            []comparator
		position, offset int
		anchor           *string
		limit            *int
		total            bool
	)

	if err := args.take(map[string]any{"filter": &filter, "sort": &order, "position": &position, "anchor": &anchor, "anchorOffset": &offset, "limit": &limit, "calculateTotal": &total}); err != nil {
		return nil, err
	}

	if limit != nil && *limit < 0 {
		return nil, invalidArguments("limit is a number of 0 or more")
	}

	match, merr := readFilter(filter, 0)
	if merr != nil {
		return nil, merr
	}

	less, merr := readOrder(order)
	if merr != nil {
		return nil, merr
	}

	state, subs, err := t.srv.store.outline(ctx, t.account)
	if err != nil {
		return nil, t.srv.storeError(err)
	}

	subs = slices.DeleteFunc(subs, func(s *submission) bool { return !match(s) })
	slices.SortStableFunc(subs, less)

	if position < 0 {
		position = max(0, len(subs)+position)
	}

	if anchor != nil {
		i := slices.IndexFunc(subs, func(s *submission) bool { return s.ID == *anchor })
		if i < 0 {
			return nil, &methodError{Type: errAnchorNotFound}
		}

		position = max(0, i+offset)
	}

	out := queryResponse{AccountID: t.id, QueryState: stateString(state), Position: position, IDs: []string{}}

	if total {
		n := len(subs)
		out.Total = &n
	}

	most := maxObjectsInGet
	if limit != nil && *limit <= most {
		most = *limit
	} else {
		out.Limit = most
	}

	if position < len(subs) {
		for _, s := range subs[position:min(len(subs), position+most)] {
			out.IDs = append(out.IDs, s.ID)
		}
	}

	return one("EmailSubmission/query", out), nil
}

// submissionQueryChanges always sends the client back to the query, as
// canCalculateChanges says.
func submissionQueryChanges(context.Context, *turn, object) ([]result, *methodError) {
	return nil, &methodError{Type: errCannotCalculate}
}

// readFilter reads a FilterOperator or FilterCondition (RFC 8621 §7.3).
func readFilter(raw jsontext.Value, deep int) (func(*submission) bool, *methodError) {
	if raw == nil || raw.Kind() == 'n' {
		return func(*submission) bool { return true }, nil
	}

	var o object
	if err := json.Unmarshal(raw, &o); err != nil || deep > 8 {
		return nil, invalidArguments("the filter is not an object")
	}

	if _, ok := o["operator"]; ok {
		return readOperator(o, deep)
	}

	var c conditions

	want := map[string]any{"identityIds": &c.identity, "emailIds": &c.email, "threadIds": &c.thread, "undoStatus": &c.undo, "before": &c.before, "after": &c.after}

	for k := range o {
		if _, ok := want[k]; !ok {
			return nil, &methodError{Type: errUnsupportedFilter, Description: "no condition " + clip(k)}
		}
	}

	if err := o.take(want); err != nil {
		return nil, err
	}

	return c.match, nil
}

// conditions are those of a FilterCondition; one that is not given holds.
type conditions struct {
	identity, email, thread *[]string
	undo                    *string
	before, after           *time.Time
}

func (c *conditions) match(s *submission) bool {
	in := func(list *[]string, v string) bool { return list == nil || slices.Contains(*list, v) }

	return in(c.identity, s.Object.IdentityID) && in(c.email, s.Object.EmailID) && in(c.thread, s.Object.ThreadID) &&
		(c.undo == nil || *c.undo == s.Undo) && (c.before == nil || s.SendAt.Before(*c.before)) && (c.after == nil || !s.SendAt.Before(*c.after))
}

func readOperator(o object, deep int) (func(*submission) bool, *methodError) {
	var (
		op    string
		conds []jsontext.Value
	)

	if err := o.take(map[string]any{"operator": &op, "conditions": &conds}); err != nil {
		return nil, err
	}

	if !slices.Contains([]string{"AND", "OR", "NOT"}, op) {
		return nil, invalidArguments("the operator is AND, OR or NOT")
	}

	list := make([]func(*submission) bool, len(conds))

	for i, c := range conds {
		var err *methodError
		if list[i], err = readFilter(c, deep+1); err != nil {
			return nil, err
		}
	}

	return func(s *submission) bool {
		hits := 0

		for _, m := range list {
			if m(s) {
				hits++
			}
		}

		switch op {
		case "AND":
			return hits == len(list)
		case "OR":
			return hits > 0
		default:
			return hits == 0
		}
	}, nil
}

func readOrder(order []comparator) (func(a, b *submission) int, *methodError) {
	for _, c := range order {
		if !slices.Contains([]string{"emailId", "threadId", "sentAt", "sendAt"}, c.Property) || c.Collation != "" {
			return nil, &methodError{Type: errUnsupportedSort, Description: "no order by " + clip(c.Property)}
		}
	}

	return func(a, b *submission) int {
		for _, c := range order {
			var n int

			switch c.Property {
			case "emailId":
				n = cmp.Compare(a.Object.EmailID, b.Object.EmailID)
			case "threadId":
				n = cmp.Compare(a.Object.ThreadID, b.Object.ThreadID)
			default:
				n = a.SendAt.Compare(b.SendAt)
			}

			if c.Ascending != nil && !*c.Ascending {
				n = -n
			}

			if n != 0 {
				return n
			}
		}

		return cmp.Or(a.SendAt.Compare(b.SendAt), cmp.Compare(a.ID, b.ID))
	}, nil
}
