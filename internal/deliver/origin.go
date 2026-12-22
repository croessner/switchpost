package deliver

import (
	"slices"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/smtp"
)

// xclient is the client view the route's next hop gets for its access rules
// (smtp.provenance): what this server saw or an XCLIENT intermediary named,
// never a value XFORWARD brought. A message the system made has no client,
// so the next hop sees this server.
func (a *run) xclient(route Route) smtp.Origin {
	p := route.Provenance
	if !p.XClient || a.l.Report != "" || a.hiddenLease() {
		return smtp.Origin{}
	}

	rec, _ := queuewire.DecodeProvenance(a.l.Provenance)

	var o queuewire.Origin
	if rec.Client != nil {
		o = *rec.Client
	}

	if o.Proto != "SMTP" && o.Proto != "ESMTP" {
		o.Proto = "" // XCLIENT knows no other
	}

	// The address goes last (XCLIENT_README, note 1).
	return pick(p.Attributes, p.Required, o, "PROTO", "HELO", "PORT", "NAME", "ADDR")
}

// xforward is the origin for the next hop's logs: the record an earlier hop
// forwarded, else the own client, and this server's queue ID.
func (a *run) xforward(route Route) smtp.Origin {
	p := route.Provenance
	if !p.XForward {
		return smtp.Origin{}
	}

	rec, _ := queuewire.DecodeProvenance(a.l.Provenance)

	var o queuewire.Origin

	switch {
	case rec.Forwarded != nil:
		o = *rec.Forwarded
	case rec.Client != nil:
		o = *rec.Client
		o.Source = "REMOTE"
	case a.l.Report != "":
		o.Source = "LOCAL"
	}

	o.Ident = a.l.QueueID

	return pick(p.Attributes, p.Required, o, smtp.XForwardAttributes...)
}

// pick lists the allowed attributes in order.
func pick(allowed []string, required bool, o queuewire.Origin, order ...string) smtp.Origin {
	values := map[string]string{"NAME": o.Name, "ADDR": o.Addr, "PORT": o.Port, "PROTO": o.Proto, "HELO": o.Helo, "IDENT": o.Ident, "SOURCE": o.Source}
	out := smtp.Origin{Required: required}

	for _, name := range order {
		if slices.Contains(allowed, name) {
			out.Attrs = append(out.Attrs, smtp.Attr{Name: name, Value: values[name]})
		}
	}

	return out
}
