package jmapserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// submissionRun is one EmailSubmission/set (RFC 8621 §7.5).
type submissionRun struct {
	*turn
	ids *identities
	out *setResponse
	// expect is the state the first change checks once more under its lock.
	expect *int64
	// emails are the Emails of the submissions that were changed, by ID.
	emails map[string]string
}

func submissionSet(ctx context.Context, t *turn, args object) ([]result, *methodError) {
	var (
		update  map[string]object
		destroy []string
	)

	req, merr := readSet(args, map[string]any{"onSuccessUpdateEmail": &update, "onSuccessDestroyEmail": &destroy})
	if merr != nil {
		return nil, merr
	}

	state, err := t.srv.store.state(ctx, t.account)
	if err != nil {
		return nil, t.srv.storeError(err)
	}

	r := &submissionRun{turn: t, out: newSetResponse(t.id, stateString(state)), emails: map[string]string{}}

	// Only the first change checks the state, so that nothing has happened when
	// it differs.
	mismatch := &methodError{Type: errStateMismatch}

	if req.ifInState != nil {
		if *req.ifInState != stateString(state) {
			return nil, mismatch
		}

		r.expect = &state
	}

	if len(req.create) > 0 {
		if r.ids, merr = t.identities(ctx); merr != nil {
			return nil, merr
		}
	}

	switch err := r.changes(ctx, req); {
	case errors.Is(err, errUncertain):
		// A definite answer would make the client send a message twice, or miss
		// that it was not sent (RFC 8620 §3.6.2).
		t.srv.events.wake(t.account)

		// The Emails of what was sent must not stay drafts.
		r.onSuccess(ctx, update, destroy)

		return nil, &methodError{Type: errServerPartialFail, Description: "it is not known whether a submission was created; read the submissions again after some minutes before you repeat it"}
	case err != nil:
		return nil, mismatch
	}

	if now, err := t.srv.store.state(ctx, t.account); err == nil {
		r.out.NewState = stateString(now)
	}

	t.srv.events.wake(t.account)

	return append(one("EmailSubmission/set", r.out), r.onSuccess(ctx, update, destroy)...), nil
}

// changes creates, updates and destroys. It stops with errState when nothing has
// happened yet, and with errUncertain.
func (r *submissionRun) changes(ctx context.Context, req *setRequest) error {
	each := func(refs []string, failed map[string]*setError, do func(ref string) error) error {
		for _, ref := range refs {
			err := do(ref)
			if errors.Is(err, errState) || errors.Is(err, errUncertain) {
				return err
			}

			if err != nil {
				failed[ref] = r.setError(err)
			}
		}

		return nil
	}

	if err := each(slices.Sorted(maps.Keys(req.create)), r.out.NotCreated, func(cid string) error { return r.create(ctx, cid, req.create[cid]) }); err != nil {
		return err
	}

	if err := each(slices.Sorted(maps.Keys(req.update)), r.out.NotUpdated, func(ref string) error { return r.update(ctx, ref, req.update[ref]) }); err != nil {
		return err
	}

	return each(req.destroy, r.out.NotDestroyed, func(ref string) error { return r.destroy(ctx, ref) })
}

// setError turns the failure of one object into its SetError.
func (r *submissionRun) setError(err error) *setError {
	var se *setError

	switch {
	case errors.As(err, &se):
		return se
	case errors.Is(err, errQuota):
		return &setError{Type: setOverQuota, Description: "too many messages are waiting to be sent"}
	case errors.Is(err, errNoSubmission):
		return &setError{Type: setNotFound}
	case errors.Is(err, errStarted):
		return &setError{Type: setCannotUnsend, Description: "the message is being sent or has been sent"}
	case errors.Is(err, errNotEnded):
		return &setError{Type: setForbidden, Description: "the submission has not ended; cancel it, or destroy it later"}
	}

	r.srv.log.Warn("submission change failed", "account", r.account, "error", err)

	return &setError{Type: setServerFail, Description: "the submission service cannot do this now; try again later"}
}

// create checks a creation, stores it, and hands an immediate one over.
func (r *submissionRun) create(ctx context.Context, cid string, given object) error {
	if time.Now().After(r.until) {
		return &setError{Type: setServerFail, Description: "the request took too long; nothing was done for this submission"}
	}

	sub, content, err := r.prepare(ctx, given)
	if err != nil {
		return err
	}

	// The client may go away from here on; the submission goes on.
	lease := r.srv.dispatcher.lease()

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lease-leaseMargin)
	defer cancel()

	if err := r.store(ctx, sub, content, lease); err != nil {
		return err
	}

	r.expect = nil

	if sub.Phase == phaseSending {
		if err := r.srv.dispatcher.first(ctx, sub, content); err != nil {
			return err
		}
	} else {
		r.srv.log.Info("submission scheduled", "account", r.account, "id", sub.ID, "send_at", sub.SendAt)
	}

	r.out.Created[cid] = selected(sub.view(), []string{"id", "threadId", "envelope", "sendAt", "undoStatus", "deliveryStatus", "dsnBlobIds", "mdnBlobIds"})
	r.created[cid] = sub.ID
	r.emails[sub.ID] = sub.Object.EmailID

	return nil
}

// store adds the submission. When the answer of the database is lost, it asks
// whether the submission is there.
func (r *submissionRun) store(ctx context.Context, sub *submission, content []byte, lease time.Duration) error {
	err := r.srv.store.add(ctx, sub, content, lease, r.expect)
	if !errors.Is(err, errStoreUnavailable) {
		return err
	}

	stored, _, lerr := r.srv.store.row(ctx, sub.Account, sub.ID)

	switch {
	case lerr != nil:
		r.srv.log.Error("not known whether a submission was stored", "account", r.account, "id", sub.ID, "error", lerr)

		return errUncertain
	case stored:
		return nil
	}

	return err
}

// creation is what a client gives for a new submission.
type creation struct {
	identity *identity
	emailID  string
	envelope *envelope
}

func (r *submissionRun) read(given object) (creation, *setError) {
	var (
		c          creation
		identityID string
	)

	for k, v := range given {
		dst, ok := map[string]any{"identityId": &identityID, "emailId": &c.emailID, "envelope": &c.envelope}[k]
		if !ok {
			return c, invalidProperty(clip(k), "the server sets this property, or there is none")
		}

		if json.Unmarshal(v, dst) != nil {
			return c, invalidProperty(k, "the value has the wrong type")
		}
	}

	identityID, known := r.creationID(identityID)
	if c.identity = r.ids.find(identityID); !known || c.identity == nil {
		return c, invalidProperty("identityId", "no such identity")
	}

	c.emailID, known = r.creationID(c.emailID)
	if !known || c.emailID == "" {
		return c, invalidProperty("emailId", "no such Email")
	}

	return c, nil
}

// prepare reads a creation and its message and applies every check that can
// refuse it.
func (r *submissionRun) prepare(ctx context.Context, given object) (*submission, []byte, error) {
	c, serr := r.read(given)
	if serr != nil {
		return nil, nil, serr
	}

	mail, content, err := r.message(ctx, c.emailID)
	if err != nil {
		return nil, nil, err
	}

	head, serr := readHeaders(content)
	if serr != nil {
		return nil, nil, serr
	}

	from, serr := originatorsOf(head)
	if serr != nil {
		return nil, nil, serr
	}

	env := c.envelope
	if env == nil {
		if env, serr = r.derive(head, from, c.identity); serr != nil {
			return nil, nil, serr
		}
	}

	now := time.Now()

	later, serr := r.checkEnvelope(env, now)
	if serr != nil {
		return nil, nil, serr
	}

	originators := append(slices.Clone(from.from), env.MailFrom.Email)
	if from.sender != "" {
		originators = append(originators, from.sender)
	}

	if serr := r.checkOriginators(from, env); serr != nil {
		return nil, nil, serr
	}

	sum := sha256.Sum256(content)
	sub := &submission{
		Account: r.account, ID: randomID("S"), Phase: phaseSending, Undo: undoFinal, Size: int64(len(content)), Claim: randomID(""),
		Object: fixed{
			IdentityID: c.identity.ID, EmailID: c.emailID, ThreadID: mail.ThreadID, Envelope: *env, Originators: originators, SHA256: sum[:], Hold: later.hold,
			EightBit: eightBit(content), SMTPUTF8: needsUTF8(env, content),
		},
	}

	if later.after > 0 || later.until.After(now) {
		sub.Phase, sub.Visible, sub.Undo, sub.SendAt, sub.Delay, sub.Claim = phaseWaiting, true, undoPending, later.until, later.after, ""
	}

	return sub, content, nil
}

// message reads the Email from the mail store.
func (r *submissionRun) message(ctx context.Context, id string) (email, []byte, error) {
	limit := r.srv.settings.Limits.MaxMessageBytes

	mail, content, err := r.srv.mail().message(ctx, r.user, r.id, id, limit)

	switch {
	case errors.Is(err, errNoEmail):
		return mail, nil, invalidProperty("emailId", "no such Email")
	case errors.Is(err, errMessageSize):
		return mail, nil, &setError{Type: setTooLarge, MaxSize: limit, Description: "the message is larger than may be sent"}
	case err != nil:
		r.srv.log.Warn("message not read", "account", r.account, "error", err)

		return mail, nil, &setError{Type: setServerFail, Description: "the mail store does not give the message now; try again later"}
	case len(content) == 0:
		return mail, nil, &setError{Type: setInvalidEmail, Description: "the message is empty"}
	}

	return mail, content, nil
}

// derive builds the envelope RFC 8621 §7 describes: the sender is Sender or
// From if the identity allows it, else the identity's address, which it is; the
// recipients are those of To, Cc and Bcc.
func (r *submissionRun) derive(h headers, from originators, ident *identity) (*envelope, *setError) {
	env := &envelope{MailFrom: envelopeAddress{Email: ident.Email}}

	who := from.sender
	if who == "" {
		who = from.from[0]
	}

	if addressKey(who) == addressKey(ident.Email) {
		env.MailFrom.Email = who
	}

	var err *setError

	env.RcptTo, err = recipientsOf(h)

	return env, err
}

// checkEnvelope checks addresses and parameters and returns the release time.
func (r *submissionRun) checkEnvelope(env *envelope, now time.Time) (release, *setError) {
	limit := int(r.srv.settings.Limits.MaxRecipients)

	switch {
	case !mailbox(env.MailFrom.Email):
		return release{}, &setError{Type: setForbiddenMailFrom, Description: "the envelope sender is no address"}
	case len(env.RcptTo) == 0:
		return release{}, &setError{Type: setNoRecipients}
	case len(env.RcptTo) > limit:
		return release{}, &setError{Type: setTooManyRecipients, MaxRecipients: limit}
	}

	var bad []string

	for _, rc := range env.RcptTo {
		if len(rc.Parameters) > 0 {
			return release{}, invalidProperty("envelope", "no parameters of recipients are supported")
		}

		if !mailbox(rc.Email) {
			bad = append(bad, rc.Email)
		}
	}

	if len(bad) > 0 {
		return release{}, &setError{Type: setInvalidRecipients, InvalidRecipients: bad}
	}

	return releaseOf(env.MailFrom.Parameters, r.srv.settings.MaxDelay.Std(), now)
}

// release is when a message may be sent: after a time from the creation, or at a
// time. hold is the request for it in the form of the native path.
type release struct {
	after time.Duration
	until time.Time
	hold  string
}

// releaseOf reads HOLDFOR or HOLDUNTIL (RFC 4865 §4.2), the only parameters.
func releaseOf(params map[string]*string, most time.Duration, now time.Time) (release, *setError) {
	if len(params) > 1 {
		return release{}, invalidProperty("envelope", "at most one parameter of the sender, HOLDFOR or HOLDUNTIL")
	}

	for k, v := range params {
		name := strings.ToUpper(k)
		if most <= 0 || name != "HOLDFOR" && name != "HOLDUNTIL" || v == nil {
			return release{}, invalidProperty("envelope", "the parameter "+clip(k)+" is not supported or has no value")
		}

		if name == "HOLDFOR" {
			n, err := strconv.ParseUint(*v, 10, 32)
			if err != nil || len(*v) > 9 || n == 0 || time.Duration(n)*time.Second > most {
				return release{}, invalidProperty("envelope", "HOLDFOR is a number of seconds, at most maxDelayedSend")
			}

			return release{after: time.Duration(n) * time.Second, hold: "for;" + strconv.FormatUint(n, 10)}, nil
		}

		at, err := time.Parse(time.RFC3339, *v)
		if err != nil || at.After(now.Add(most)) {
			return release{}, invalidProperty("envelope", "HOLDUNTIL is a time, at most maxDelayedSend ahead")
		}

		at = wholeSecond(at)

		return release{until: at, hold: "until;" + at.Format(time.RFC3339)}, nil
	}

	return release{}, nil
}

// checkOriginators requires that the account owns every address the message
// comes from.
func (r *submissionRun) checkOriginators(from originators, env *envelope) *setError {
	if !r.ids.allowed[addressKey(env.MailFrom.Email)] {
		return &setError{Type: setForbiddenMailFrom, Description: "the account may not send from the envelope sender"}
	}

	all := from.from
	if from.sender != "" {
		all = append(slices.Clone(all), from.sender)
	}

	for _, a := range all {
		if !r.ids.allowed[addressKey(a)] {
			return &setError{Type: setForbiddenFrom, Description: "the account may not send from an address in From or Sender"}
		}
	}

	return nil
}

// needsUTF8 reports an envelope or a header section that needs SMTPUTF8.
func needsUTF8(env *envelope, content []byte) bool {
	return !ascii(env.MailFrom.Email) || slices.ContainsFunc(env.RcptTo, func(a envelopeAddress) bool { return !ascii(a.Email) }) || eightBit(headerOf(content))
}

// update knows one change: undoStatus from pending to canceled.
func (r *submissionRun) update(ctx context.Context, ref string, patch object) error {
	id, ok := r.creationID(ref)
	if !ok {
		return errNoSubmission
	}

	sub, changed, err := r.srv.store.cancel(ctx, r.account, id, r.expect, func(s *submission) (bool, error) { return cancels(s, patch) })
	if err != nil {
		return err
	}

	if changed {
		r.expect = nil
		r.srv.log.Info("submission canceled", "account", r.account, "id", id)
	}

	r.out.Updated[id] = nil
	r.emails[id] = sub.Object.EmailID

	return nil
}

// cancels reports a patch that cancels the submission. A client may send the
// whole object back, so every other property may stand there with the value it
// has (RFC 8620 §5.3).
func cancels(s *submission, patch object) (bool, error) {
	now, cancel := selected(s.view(), submissionProperties), false

	for _, k := range slices.Sorted(maps.Keys(patch)) {
		var undo string

		switch {
		case now[k] != nil && sameJSON(now[k], patch[k]):
		case k == "undoStatus" && json.Unmarshal(patch[k], &undo) == nil && undo == undoCanceled:
			cancel = true
		default:
			return false, invalidProperty(clip(k), "only undoStatus can change, and only to canceled")
		}
	}

	return cancel, nil
}

func sameJSON(a, b jsontext.Value) bool {
	a, b = a.Clone(), b.Clone()

	return a.Canonicalize() == nil && b.Canonicalize() == nil && bytes.Equal(a, b)
}

func (r *submissionRun) destroy(ctx context.Context, ref string) error {
	id, ok := r.creationID(ref)
	if !ok {
		return errNoSubmission
	}

	sub, err := r.srv.store.remove(ctx, r.account, id, r.expect)
	if err != nil {
		return err
	}

	r.expect = nil
	r.out.Destroyed = append(r.out.Destroyed, id)
	r.emails[id] = sub.Object.EmailID

	return nil
}

// onSuccess changes the Emails of the submissions that succeeded, with one
// Email/set at the mail store.
func (r *submissionRun) onSuccess(ctx context.Context, update map[string]object, destroy []string) []result {
	patches, gone := map[string]object{}, []string{}

	// Several submissions of one Email give one patch.
	for _, ref := range slices.Sorted(maps.Keys(update)) {
		if id, ok := r.creationID(ref); ok && r.emails[id] != "" {
			if patches[r.emails[id]] == nil {
				patches[r.emails[id]] = object{}
			}

			maps.Copy(patches[r.emails[id]], update[ref])
		}
	}

	for _, ref := range destroy {
		if id, ok := r.creationID(ref); ok && r.emails[id] != "" && !slices.Contains(gone, r.emails[id]) {
			gone = append(gone, r.emails[id])
		}
	}

	if len(patches)+len(gone) == 0 {
		return nil
	}

	res, err := r.srv.mail().change(ctx, r.user, r.id, patches, gone, r.created)

	switch {
	case err == nil:
		return one(res.Name, res.Args)
	case errors.Is(err, errOpenChange):
		return one("error", &methodError{Type: errServerPartialFail, Description: "the mail store did not confirm the change of the Email"})
	default:
		return one("error", &methodError{Type: errServerUnavailable, Description: "the mail store did not change the Email"})
	}
}
