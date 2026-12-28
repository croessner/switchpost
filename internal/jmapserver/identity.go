package jmapserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"maps"
	"slices"
	"strings"
)

// identity is an Identity object (RFC 8621 §6).
type identity struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	Email         string         `json:"email"`
	ReplyTo       []emailAddress `json:"replyTo"`
	Bcc           []emailAddress `json:"bcc"`
	TextSignature string         `json:"textSignature"`
	HTMLSignature string         `json:"htmlSignature"`
	MayDelete     bool           `json:"mayDelete"`
}

type emailAddress struct {
	Name  *string `json:"name"`
	Email string  `json:"email"`
}

// The bounds of an account's identities.
const (
	maxIdentities     = 32
	maxSignature      = 16 << 10
	maxIdentityText   = 255
	maxIdentityRecord = 256 << 10
)

var identityProperties = []string{"id", "name", "email", "replyTo", "bcc", "textSignature", "htmlSignature", "mayDelete"}

// identities are those of one account: one for each address Nauthilus knows,
// with what the user changed, and the ones the user added.
type identities struct {
	list    []*identity
	allowed map[string]bool // by addressKey
	stored  map[string]*identity
}

// baseIdentity is the ID of an address's own identity. It stays the same as
// long as the address does, also at another server that derives it this way.
func baseIdentity(addr string) string {
	sum := sha256.Sum256([]byte(addressKey(addr)))

	return "I" + hex.EncodeToString(sum[:8])
}

func randomID(prefix string) string {
	var b [12]byte

	_, _ = rand.Read(b[:])

	return prefix + hex.EncodeToString(b[:])
}

// merge joins the account's addresses with the stored identities. One whose
// address the account no longer has is left out and comes back with it.
func merge(addrs []string, stored []*identity) *identities {
	ids := &identities{allowed: map[string]bool{}, stored: map[string]*identity{}}
	base := map[string]*identity{}

	for _, a := range addrs {
		i := &identity{ID: baseIdentity(a), Email: a}
		ids.allowed[addressKey(a)], base[i.ID] = true, i
		ids.list = append(ids.list, i)
	}

	for _, s := range stored {
		ids.stored[s.ID] = s

		if b := base[s.ID]; b != nil {
			email := b.Email
			*b = *s
			b.Email, b.MayDelete = email, false
		} else if ids.allowed[addressKey(s.Email)] {
			i := *s
			i.MayDelete = true
			ids.list = append(ids.list, &i)
		}
	}

	return ids
}

// addressesOf are the addresses in the configured attributes, each once: the
// attributes in their order, the values of one sorted, since a directory
// keeps none. A catch-all such as @example.org is no address to send from.
func addressesOf(attrs map[string][]string, names []string) []string {
	var out []string

	seen := map[string]bool{}

	for _, n := range names {
		for _, v := range slices.Sorted(slices.Values(attrs[n])) {
			if v = strings.TrimSpace(v); mailbox(v) && !seen[addressKey(v)] {
				seen[addressKey(v)] = true

				out = append(out, v)
			}
		}
	}

	return out
}

func (ids *identities) find(id string) *identity {
	if i := slices.IndexFunc(ids.list, func(i *identity) bool { return i.ID == id }); i >= 0 {
		return ids.list[i]
	}

	return nil
}

// state is a digest of what Identity/get returns, since a part of it changes at
// Nauthilus. It does not depend on the order.
func (ids *identities) state() string {
	raw, _ := json.Marshal(slices.SortedFunc(slices.Values(ids.list), func(a, b *identity) int { return strings.Compare(a.ID, b.ID) }))
	sum := sha256.Sum256(raw)

	return hex.EncodeToString(sum[:12])
}

// record is the stored form, in a fixed order.
func (ids *identities) record() []*identity {
	out := make([]*identity, 0, len(ids.stored))
	for _, id := range slices.Sorted(maps.Keys(ids.stored)) {
		out = append(out, ids.stored[id])
	}

	return out
}

// put stores i if the record still fits.
func (ids *identities) put(i *identity) *setError {
	prev, had := ids.stored[i.ID]
	ids.stored[i.ID] = i

	if raw, err := json.Marshal(ids.record()); err == nil && len(raw) <= maxIdentityRecord && len(ids.stored) <= maxIdentities {
		return nil
	}

	if had {
		ids.stored[i.ID] = prev
	} else {
		delete(ids.stored, i.ID)
	}

	return &setError{Type: setOverQuota, Description: "the account keeps as many identities as it may"}
}

func (ids *identities) create(given object) (*identity, *setError) {
	i := &identity{ID: randomID("I"), MayDelete: true}
	if err := i.apply(given, true); err != nil {
		return nil, err
	}

	if !ids.allowed[addressKey(i.Email)] {
		return nil, &setError{Type: setForbiddenFrom, Description: "the account may not send from this address"}
	}

	if err := ids.put(i); err != nil {
		return nil, err
	}

	ids.list = append(ids.list, i)

	return i, nil
}

func (ids *identities) update(id string, patch object) *setError {
	i := ids.find(id)
	if i == nil {
		return &setError{Type: setNotFound}
	}

	next := *i
	if err := next.apply(patch, false); err != nil {
		return err
	}

	if err := ids.put(&next); err != nil {
		return err
	}

	*i = next

	return nil
}

func (ids *identities) destroy(id string) *setError {
	i := ids.find(id)

	switch {
	case i == nil:
		return &setError{Type: setNotFound}
	case !i.MayDelete:
		return &setError{Type: setForbidden, Description: "the identity of an address of the account stays"}
	}

	delete(ids.stored, id)
	ids.list = slices.DeleteFunc(ids.list, func(x *identity) bool { return x.ID == id })

	return nil
}

// apply sets the given properties. A property the server sets may be repeated
// with its value (RFC 8620 §5.3), and an address only be given at the creation.
func (i *identity) apply(given object, creating bool) *setError {
	for k, v := range given {
		var err error

		switch k {
		case "email":
			email := i.Email
			if err = json.Unmarshal(v, &email); err == nil && !creating && email != i.Email {
				return invalidProperty(k, "the address of an identity cannot change")
			}

			i.Email = email
		case "name":
			err = json.Unmarshal(v, &i.Name)
		case "replyTo":
			i.ReplyTo = nil
			err = json.Unmarshal(v, &i.ReplyTo)
		case "bcc":
			i.Bcc = nil
			err = json.Unmarshal(v, &i.Bcc)
		case "textSignature":
			err = json.Unmarshal(v, &i.TextSignature)
		case "htmlSignature":
			err = json.Unmarshal(v, &i.HTMLSignature)
		case "id", "mayDelete":
			if creating || !i.same(k, v) {
				return invalidProperty(k, "the server sets this property")
			}
		default:
			return invalidProperty(clip(k), "an identity has no such property")
		}

		if err != nil {
			return invalidProperty(k, "the value has the wrong type")
		}
	}

	return i.check()
}

func (i *identity) same(property string, v jsontext.Value) bool {
	if property == "id" {
		var id string

		return json.Unmarshal(v, &id) == nil && id == i.ID
	}

	var may bool

	return json.Unmarshal(v, &may) == nil && may == i.MayDelete
}

func (i *identity) check() *setError {
	switch {
	case i.Email == "":
		return invalidProperty("email", "an identity needs an address")
	case len(i.Name) > maxIdentityText:
		return invalidProperty("name", "the name is too long")
	case len(i.TextSignature) > maxSignature:
		return invalidProperty("textSignature", "the signature is too long")
	case len(i.HTMLSignature) > maxSignature:
		return invalidProperty("htmlSignature", "the signature is too long")
	}

	for name, list := range map[string][]emailAddress{"replyTo": i.ReplyTo, "bcc": i.Bcc} {
		if len(list) > maxIdentities || slices.ContainsFunc(list, func(a emailAddress) bool {
			return !mailbox(a.Email) || a.Name != nil && len(*a.Name) > maxIdentityText
		}) {
			return invalidProperty(name, "a short list of addresses")
		}
	}

	return nil
}

// identities loads the user's identities: the addresses from Nauthilus, the
// changes from the store.
func (t *turn) identities(ctx context.Context) (*identities, *methodError) {
	addrs, err := t.srv.addresses(ctx, t.account)
	if err != nil {
		return nil, &methodError{Type: errServerUnavailable, Description: "the addresses of the account are not available"}
	}

	stored, err := t.srv.store.identities(ctx, t.account)
	if err != nil {
		return nil, t.srv.storeError(err)
	}

	return merge(addrs, stored), nil
}

func identityGet(ctx context.Context, t *turn, args object) ([]result, *methodError) {
	q, merr := readGet(args, identityProperties)
	if merr != nil {
		return nil, merr
	}

	ids, merr := t.identities(ctx)
	if merr != nil {
		return nil, merr
	}

	out := getResponse{AccountID: t.id, State: ids.state(), List: []object{}, NotFound: []string{}}

	if q.ids == nil {
		for _, i := range ids.list {
			out.List = append(out.List, selected(i, q.properties))
		}
	}

	for _, id := range q.ids {
		if i := ids.find(id); i != nil {
			out.List = append(out.List, selected(i, q.properties))
		} else {
			out.NotFound = append(out.NotFound, id)
		}
	}

	return one("Identity/get", out), nil
}

// identityChanges knows the current state only: the list is short, and a client
// with another state reads it again.
func identityChanges(ctx context.Context, t *turn, args object) ([]result, *methodError) {
	since, _, merr := readChanges(args)
	if merr != nil {
		return nil, merr
	}

	ids, merr := t.identities(ctx)
	if merr != nil {
		return nil, merr
	}

	if state := ids.state(); since != state {
		return nil, &methodError{Type: errCannotCalculate}
	}

	return one("Identity/changes", changesResponse{AccountID: t.id, OldState: since, NewState: since, Created: []string{}, Updated: []string{}, Destroyed: []string{}}), nil
}

func identitySet(ctx context.Context, t *turn, args object) ([]result, *methodError) {
	req, merr := readSet(args, nil)
	if merr != nil {
		return nil, merr
	}

	addrs, err := t.srv.addresses(ctx, t.account)
	if err != nil {
		return nil, &methodError{Type: errServerUnavailable, Description: "the addresses of the account are not available"}
	}

	var out *setResponse

	created := map[string]string{}

	err = t.srv.store.changeIdentities(ctx, t.account, func(stored []*identity) ([]*identity, error) {
		clear(created)

		ids := merge(addrs, stored)

		state := ids.state()
		if req.ifInState != nil && *req.ifInState != state {
			return nil, &methodError{Type: errStateMismatch}
		}

		out = newSetResponse(t.id, state)
		ids.apply(t, req, out, created)
		out.NewState = ids.state()

		return ids.record(), nil
	})
	if err != nil {
		return nil, t.srv.storeError(err)
	}

	maps.Copy(t.created, created)
	t.srv.events.wake(t.account)

	return one("Identity/set", out), nil
}

func (ids *identities) apply(t *turn, req *setRequest, out *setResponse, created map[string]string) {
	for _, cid := range slices.Sorted(maps.Keys(req.create)) {
		i, err := ids.create(req.create[cid])
		if err != nil {
			out.NotCreated[cid] = err

			continue
		}

		out.Created[cid], created[cid] = selected(i, []string{"id", "mayDelete", "name", "replyTo", "bcc", "textSignature", "htmlSignature"}), i.ID
	}

	known := func(ref string) string {
		if id, ok := created[strings.TrimPrefix(ref, "#")]; ok && strings.HasPrefix(ref, "#") {
			return id
		}

		id, _ := t.creationID(ref)

		return id
	}

	for ref, patch := range req.update {
		id := known(ref)
		if err := ids.update(id, patch); err != nil {
			out.NotUpdated[ref] = err

			continue
		}

		out.Updated[id] = nil
	}

	for _, ref := range req.destroy {
		id := known(ref)
		if err := ids.destroy(id); err != nil {
			out.NotDestroyed[ref] = err

			continue
		}

		out.Destroyed = append(out.Destroyed, id)
	}
}
