package deliver

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/croessner/switchpost/internal/hookhost"
	"github.com/croessner/switchpost/internal/hooks"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/mailobj"
	"github.com/croessner/switchpost/smtp"
)

// The message at transmit and dsn (draft-03 §§5.5, 6.7, M14). A stage that a
// registration reads or changes the message at runs once the copy of this
// transaction is there: after outbound.transmit, before signing and before the
// route's delivery header fields. A change belongs to this copy alone, the
// queue keeps what was accepted, and the next attempt asks again.

// readsMessage reports a subscription for stage that describes the message.
func readsMessage(reg *hookhost.Reg, stage string) bool {
	return slices.ContainsFunc(reg.Subs, func(s hooks.Subscription) bool {
		return slices.Contains(s.Stages, stage) && (s.NeedsContent() || s.Reads("message"))
	})
}

// copyStage is the stage that covers the copy, and whether it waits for it.
func (a *run) copyStage() (string, bool) {
	stage := hooks.StageTransmit
	if a.l.Report != "" {
		stage = hooks.StageDSN
	}

	return stage, a.hk != nil && slices.ContainsFunc(a.g.hooks, func(r *hookhost.Reg) bool { return readsMessage(r, stage) })
}

// hookCopy runs the stage on the copy of a fetched message and returns the
// recipients still sent.
func (a *run) hookCopy(ctx context.Context, data *queueConn, env *smtp.Envelope, sendIdx []int, results []queuewire.Result) []int {
	if _, waits := a.copyStage(); !waits {
		return sendIdx
	}

	size := a.l.Length + a.edited

	release, err := a.reserveCopy(ctx, size)
	if err != nil {
		// The scanners fail, not the queue: the copy stays unread.
		_, sendIdx = a.hookMessage(ctx, nil, err, sendIdx)
		a.envTo(env, sendIdx)

		return sendIdx
	}
	defer release()

	raw, err := a.readCopy(ctx, data)
	if err != nil {
		a.fill(results, sendIdx, queuewire.OutcomeDeferred, "queue.unavailable")

		return nil
	}

	changed, sendIdx := a.hookMessage(ctx, raw, nil, sendIdx)
	a.envTo(env, sendIdx)

	grown := int64(len(changed)) - size
	a.edited += grown
	env.Size += grown
	a.stream = bytes.NewReader(changed)

	return sendIdx
}

// reserveCopy takes the memory every registration allows for a message of size
// octets.
func (a *run) reserveCopy(ctx context.Context, size int64) (func(), error) {
	var held []func()

	release := func() {
		for _, f := range held {
			f()
		}
	}

	stage, _ := a.copyStage()

	for _, reg := range a.g.hooks {
		if !readsMessage(reg, stage) {
			continue
		}

		f, err := reg.Reserve(ctx, size)
		if err != nil {
			release()

			return nil, err
		}

		held = append(held, f)
	}

	return release, nil
}

// hookMessage runs the stage with the message raw, or with why there is none,
// and returns what the scanners made of it with the recipients still sent.
func (a *run) hookMessage(ctx context.Context, raw []byte, unread error, sendIdx []int) ([]byte, []int) {
	stage, waits := a.copyStage()
	if !waits {
		return raw, sendIdx
	}

	if a.unread = unread; unread == nil {
		a.msg = mailobj.Parse(raw)
	}

	a.stageHooks(ctx, stage, sendIdx)

	if a.msg != nil {
		raw = a.msg.Raw()
	}

	a.msg, a.unread = nil, nil

	return raw, a.stillSent(sendIdx)
}

// changeCopy takes a valid result's change of the message.
func (a *run) changeCopy(reg *hookhost.Reg, orig, res any) error {
	root, _ := res.(map[string]any)
	if a.msg == nil || root["message"] == nil {
		return nil
	}

	raw, err := hooks.Changed(a.msg, orig, root)

	switch {
	case err != nil:
		return err
	case bytes.Equal(raw, a.msg.Raw()):
		return nil
	case a.l.Prepared:
		return errors.New("a copy srsmail prepared leaves as it is")
	case int64(len(raw)) > reg.MaxMessage:
		return errors.New("changed message above the size limit")
	}

	a.msg = mailobj.Parse(raw)

	return nil
}
