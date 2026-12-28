package jmapserver

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"slices"
	"strconv"
)

// The standard methods' arguments and results (RFC 8620 §5).

type getRequest struct {
	ids        []string // nil: all
	properties []string
}

// readGet reads the arguments of a /get. The ID is always returned.
func readGet(args object, known []string) (*getRequest, *methodError) {
	var ids, props *[]string
	if err := args.take(map[string]any{"ids": &ids, "properties": &props}); err != nil {
		return nil, err
	}

	q := &getRequest{properties: known}

	if ids != nil {
		if len(*ids) > maxObjectsInGet {
			return nil, &methodError{Type: errRequestTooLarge, Description: "at most " + strconv.Itoa(maxObjectsInGet) + " ids"}
		}

		// An ID given twice is answered once.
		q.ids = []string{}

		for _, id := range *ids {
			if !slices.Contains(q.ids, id) {
				q.ids = append(q.ids, id)
			}
		}
	}

	if props != nil {
		for _, p := range *props {
			if !slices.Contains(known, p) {
				return nil, invalidArguments("no property %s", clip(p))
			}
		}

		q.properties = append([]string{"id"}, *props...)
	}

	return q, nil
}

// selected is v as an object with the named properties only.
func selected(v any, properties []string) object {
	// A list or map that is not there is null in every object.
	raw, _ := json.Marshal(v, json.FormatNilSliceAsNull(true), json.FormatNilMapAsNull(true))
	all, out := object{}, object{}
	_ = json.Unmarshal(raw, &all)

	for _, p := range properties {
		if x, ok := all[p]; ok {
			out[p] = x
		}
	}

	return out
}

type getResponse struct {
	AccountID string   `json:"accountId"`
	State     string   `json:"state"`
	List      []object `json:"list"`
	NotFound  []string `json:"notFound"`
}

type changesResponse struct {
	AccountID string   `json:"accountId"`
	OldState  string   `json:"oldState"`
	NewState  string   `json:"newState"`
	HasMore   bool     `json:"hasMoreChanges"`
	Created   []string `json:"created"`
	Updated   []string `json:"updated"`
	Destroyed []string `json:"destroyed"`
}

// readChanges reads the arguments of a /changes; a limit of 0 is none.
func readChanges(args object) (since string, limit int, _ *methodError) {
	var state *string

	var most *int

	switch err := args.take(map[string]any{"sinceState": &state, "maxChanges": &most}); {
	case err != nil:
		return "", 0, err
	case state == nil:
		return "", 0, invalidArguments("sinceState is missing")
	case most != nil && *most <= 0:
		return "", 0, invalidArguments("maxChanges is a number above 0")
	case most != nil:
		limit = *most
	}

	return *state, limit, nil
}

type setRequest struct {
	ifInState *string
	create    map[string]object
	update    map[string]object
	destroy   []string
}

// readSet reads the arguments of a /set and those of more.
func readSet(args object, more map[string]any) (*setRequest, *methodError) {
	r := &setRequest{}

	want := map[string]any{"ifInState": &r.ifInState, "create": &r.create, "update": &r.update, "destroy": &r.destroy}
	for k, v := range more {
		want[k] = v
	}

	if err := args.take(want); err != nil {
		return nil, err
	}

	if len(r.create)+len(r.update)+len(r.destroy) > maxObjectsInSet {
		return nil, &methodError{Type: errRequestTooLarge, Description: "at most " + strconv.Itoa(maxObjectsInSet) + " objects"}
	}

	return r, nil
}

type setResponse struct {
	AccountID    string                    `json:"accountId"`
	OldState     string                    `json:"oldState"`
	NewState     string                    `json:"newState"`
	Created      map[string]object         `json:"created"`
	Updated      map[string]jsontext.Value `json:"updated"`
	Destroyed    []string                  `json:"destroyed"`
	NotCreated   map[string]*setError      `json:"notCreated"`
	NotUpdated   map[string]*setError      `json:"notUpdated"`
	NotDestroyed map[string]*setError      `json:"notDestroyed"`
}

func newSetResponse(account, state string) *setResponse {
	return &setResponse{
		AccountID: account, OldState: state, NewState: state, Created: map[string]object{}, Updated: map[string]jsontext.Value{}, Destroyed: []string{},
		NotCreated: map[string]*setError{}, NotUpdated: map[string]*setError{}, NotDestroyed: map[string]*setError{},
	}
}
