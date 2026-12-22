package smtp

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Origin is what the client tells its peer about where a message came
// from, with XCLIENT or XFORWARD; the zero value tells nothing.
type Origin struct {
	// Attrs go in this order, as far as the peer offers them. An empty
	// value is sent as [UNAVAILABLE].
	Attrs []Attr
	// Required defers the message when the peer does not take every
	// attribute; without it the message goes and Result.OriginUnsent is
	// set.
	Required bool
}

// Attr is one attribute with its value before xtext encoding.
type Attr struct{ Name, Value string }

// ErrOriginRefused reports that the peer did not take the origin the
// message needs.
var ErrOriginRefused = errors.New("smtp: the peer does not take the origin attributes")

var replyLocalOrigin = Reply{Code: 451, Enhanced: EnhancedCode{4, 7, 0}, Lines: []string{"The peer does not take the origin of the message"}}

func attrNames(args []string) []string {
	args = args[:min(len(args), 16)]
	out := make([]string, len(args))

	for i, a := range args {
		out[i] = strings.ToUpper(a)
	}

	return out
}

// lines packs the attributes the peer offers into arguments of commands
// within the line limit; all is false when one is not offered or cannot be
// written.
func (o Origin) lines(verb string, offered []string) (args []string, all bool) {
	all = true

	for _, a := range o.Attrs {
		v := a.Value
		if v == "" {
			v = Unavailable
		}

		enc, ok := EncodeXtext(v)
		if !ok || !slices.Contains(offered, a.Name) || len(enc) > 255 {
			all = false

			continue
		}

		item := a.Name + "=" + enc
		if n := len(args); n > 0 && len(verb)+1+len(args[n-1])+1+len(item)+2 <= MaxCommandLine {
			args[n-1] += " " + item
		} else {
			args = append(args, item)
		}
	}

	return args, all
}

// unsent handles an origin the peer did not take in full; true goes on.
func (c *client) unsent(o Origin, phase Phase) bool {
	if !o.Required {
		c.res.OriginUnsent = true

		return true
	}

	c.setErr(ErrOriginRefused)

	for _, i := range c.open() {
		c.res.Recipients[i] = RecipientResult{Outcome: OutcomeTemporary, Phase: phase, Reply: replyLocalOrigin, Local: true}
	}

	return false
}

// refusesCommand reports a reply to the command itself, as opposed to a
// refusal of the client it names.
func refusesCommand(rp Reply) bool {
	return slices.Contains([]int{500, 501, 502, 503, 550}, rp.Code)
}

// xclient hands over the client view. Each command starts the dialogue
// again, so a hello follows, whose extensions count from then on.
func (c *client) xclient() bool {
	o := c.cfg.XClient
	if len(o.Attrs) == 0 {
		return true
	}

	args, all := o.lines("XCLIENT", c.ext.xclient)
	if !all && !c.unsent(o, PhaseHello) {
		return false
	}

	c.viewUnsent = !all

	for i, arg := range args {
		rp, err := c.command("XCLIENT", arg, c.cfg.HelloTimeout, false)
		if err != nil {
			return c.failAll(PhaseHello, err)
		}

		switch {
		case rp.Code == 220:
		case i == 0 && refusesCommand(rp):
			c.viewUnsent = true

			return c.unsent(o, PhaseHello)
		default:
			// The peer refuses the named client, or holds half a view.
			c.setErr(ErrOriginRefused)

			return c.decideAll(PhaseHello, rp)
		}

		if i := slices.IndexFunc(o.Attrs, func(a Attr) bool { return a.Name == "HELO" && validHelloName(a.Value) }); i >= 0 {
			c.named = o.Attrs[i].Value
		}

		if !c.hello() {
			return false
		}
	}

	return true
}

// xforward hands over the origin of the next transaction. After a refusal
// RSET clears what the peer took, so no partial record stays.
func (c *client) xforward(env Envelope) bool {
	o := env.XForward
	if len(o.Attrs) == 0 {
		return true
	}

	args, all := o.lines("XFORWARD", c.ext.xforward)
	if !all && !c.unsent(o, PhaseMail) {
		return false
	}

	for i, arg := range args {
		rp, err := c.command("XFORWARD", arg, c.cfg.MailTimeout, c.ext.enhanced)
		if err != nil {
			return c.failAll(PhaseMail, err)
		}

		if rp.Code == 250 {
			continue
		}

		if c.closing {
			return c.decideAll(PhaseMail, rp)
		}

		if !c.unsent(o, PhaseMail) {
			return false
		}

		return i == 0 || c.clearForward()
	}

	return true
}

func (c *client) clearForward() bool {
	rp, err := c.command("RSET", "", c.cfg.ResetTimeout, c.ext.enhanced)
	if err != nil {
		return c.failAll(PhaseMail, err)
	}

	if rp.Code != 250 {
		// The peer keeps half a record: the session ends here, and the reply
		// to RSET says nothing about the message.
		c.synced = false

		return c.failAll(PhaseMail, fmt.Errorf("%w: RSET answered with %d", ErrOriginRefused, rp.Code))
	}

	return true
}
