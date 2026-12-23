package deliver

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/hooks"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
)

// What outbound scanners see of a message beyond its recipients, and what they
// keep with it (draft-03 §§5.2, 5.4, 5.8, M14).

func orNull(s string) any {
	if s == "" {
		return nil
	}

	return s
}

func utcDate(t time.Time) any {
	if t.IsZero() {
		return nil
	}

	return t.UTC().Format(time.RFC3339)
}

// hookData reads what the lease carries; data this build cannot read is
// left as it is in the queue and not shown.
func (a *run) hookData() {
	a.ext = map[string]any{}

	d, err := queuewire.DecodeHookData(a.l.HookData)
	if err != nil {
		a.s.cfg.Log.Warn("hook data unreadable", "queue_id", a.l.QueueID)

		return
	}

	a.traceID = d.TraceID

	for k, raw := range d.Ext {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()

		var v any
		if dec.Decode(&v) == nil {
			a.ext[k] = v
		}
	}
}

// keepable reports whether the queue can keep what a result leaves.
func keepable(res any) error {
	_, err := encodeData(hooks.Get2(res, "traceId"), hooks.Get2(res, "ext"))

	return err
}

func encodeData(trace, ext any) (string, error) {
	d := queuewire.HookData{Ext: map[string]json.RawMessage{}}

	if trace != nil {
		id, ok := trace.(string)
		if !ok {
			return "", errors.New("traceId is no string")
		}

		d.TraceID = id
	}

	m, _ := ext.(map[string]any)
	for k, v := range m {
		b, err := json.Marshal(v)
		if err != nil {
			return "", err
		}

		if v != nil {
			d.Ext[k] = b
		}
	}

	return d.Encode()
}

// keep takes the extension data and the identifier of a valid result: later
// scanners see them, and the report hands the changes to the queue.
func (a *run) keep(orig, res any) {
	if id, ok := hooks.Get2(res, "traceId").(string); ok && a.traceID == "" {
		a.traceID, a.kept.TraceID = id, id
	}

	was, _ := hooks.Get2(orig, "ext").(map[string]any)
	now, _ := hooks.Get2(res, "ext").(map[string]any)

	change := func(k string, v any) {
		if a.kept.Ext == nil {
			a.kept.Ext = map[string]json.RawMessage{}
		}

		a.kept.Ext[k], _ = json.Marshal(v)
		if a.ext[k] = v; v == nil {
			delete(a.ext, k)
		}
	}

	for k, v := range now {
		if old, ok := was[k]; !ok || !hooks.Equal(old, v) {
			change(k, v)
		}
	}

	for k := range was {
		if _, ok := now[k]; !ok {
			change(k, nil)
		}
	}
}

// changedData is what the scanners of this attempt changed, for the report.
func (a *run) changedData() string {
	if a.kept.TraceID == "" && len(a.kept.Ext) == 0 {
		return ""
	}

	b, _ := json.Marshal(a.kept)

	return string(b)
}

// mailParameters are the ESMTP parameters the message carries onward.
func (a *run) mailParameters() map[string]any {
	out := map[string]any{"SIZE": strconv.FormatInt(a.l.Length, 10)}

	if a.l.EightBit {
		out["BODY"] = "8BITMIME"
	}

	if a.l.SMTPUTF8 {
		out["SMTPUTF8"] = nil
	}

	if a.l.RequireTLS {
		out["REQUIRETLS"] = nil
	}

	if a.l.Ret != "" {
		out["RET"] = a.l.Ret
	}

	if a.l.EnvID != "" {
		out["ENVID"] = a.l.EnvID
	}

	return out
}

// tlsPolicies are the policy types of RFC 8460 §4.2 by what identified the
// peer or the policy that applied.
func policyType(e map[string]string) any {
	switch {
	case e["auth"] == "dane":
		return "tlsa"
	case e["sts"] != "":
		return "sts"
	case e["tls"] != "":
		return "no-policy-found"
	}

	return nil
}

// lastAttempt describes the most recent attempt of recipient k (§5.4): at
// delivery the present one if there was one, else the one the queue recorded. The queue
// keeps no certificate, so none is shown.
func (a *run) lastAttempt(stage string, k int) any {
	at, evidence := a.l.Recipients[k].LastAt, a.l.Recipients[k].Last
	if h := a.hk[k]; stage == hooks.StageDelivery && h.tried {
		at, evidence = a.sentAt, h.evidence
	}

	if at.IsZero() {
		return nil
	}

	e := map[string]string{}

	for f := range strings.FieldsSeq(evidence) {
		if key, v, ok := strings.Cut(f, "="); ok {
			e[key] = v
		}
	}

	out := map[string]any{"at": utcDate(at), "remote": nil, "sourceIp": orNull(e["source"]), "tls": nil}

	if e["addr"] != "" {
		out["remote"] = map[string]any{"host": e["host"], "ip": e["addr"], "port": json.Number(portOf(e["port"]))}
	}

	if v := e["tls"]; v != "" && v != "none" {
		out["tls"] = map[string]any{"version": "TLSv" + v, "cipher": orNull(e["cipher"]), "peerCertificate": nil, "policy": policyType(e), "failure": nil}
	}

	return out
}

// portOf is a recorded port; records from before M14 have none.
func portOf(s string) string {
	if n, err := strconv.ParseUint(s, 10, 16); err == nil {
		return strconv.FormatUint(n, 10)
	}

	return "25"
}
