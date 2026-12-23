package hooks

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Inbound and outbound stages (§2.3).
const (
	StageConnect  = "connect"
	StageEHLO     = "ehlo"
	StageMail     = "mail"
	StageRcpt     = "rcpt"
	StageData     = "data"
	StageRoute    = "route"
	StageTransmit = "transmit"
	StageDelivery = "delivery"
	StageDSN      = "dsn"
)

// Actions (§6.4).
const (
	ActionAccept     = "accept"
	ActionQuarantine = "quarantine"
	ActionReject     = "reject"
	ActionDiscard    = "discard"
	ActionDisconnect = "disconnect"
)

// Inbound reports whether a stage is an inbound stage.
func Inbound(stage string) bool {
	switch stage {
	case StageConnect, StageEHLO, StageMail, StageRcpt, StageData:
		return true
	}

	return false
}

// Outbound reports whether a stage is an outbound stage.
func Outbound(stage string) bool {
	switch stage {
	case StageRoute, StageTransmit, StageDelivery, StageDSN:
		return true
	}

	return false
}

// Terminal reports whether an action ends the chain of its stage.
func Terminal(action string) bool {
	return action == ActionReject || action == ActionDiscard || action == ActionDisconnect
}

// actionRank orders actions from permissive to strict (§6.3).
func actionRank(a string) int {
	switch a {
	case ActionAccept:
		return 0
	case ActionQuarantine:
		return 1
	default:
		return 2
	}
}

// stageActions are the actions the draft permits per inbound stage.
func stageActions(stage string) []string {
	if stage == StageConnect || stage == StageEHLO {
		return []string{ActionAccept, ActionReject, ActionDisconnect}
	}

	return []string{ActionAccept, ActionQuarantine, ActionReject, ActionDiscard, ActionDisconnect}
}

// alwaysSent are the members every request of an inbound stage carries,
// whatever the properties (§5.2); a test may read them.
var alwaysSent = []Pointer{{"stage"}, {"timestamp"}, {"timeoutMs"}, {"action"}, {"decidedBy"}, {"response"}}

// Subscription is one confirmed subscription of a registration (§4.1).
type Subscription struct {
	Stages     []string
	Filter     Filter
	Properties []Pointer
	Grants     []Grant
	// OnFailure is "continue" or "tempfail" (§7.3).
	OnFailure string
	// cbor is the registration's serialization, in which max counts (§4.1.2)
	// and a Bytes value is a byte string.
	cbor bool
}

// Limits are what this MTA implements, independent of grants: a change
// the MTA cannot carry out is invalid even when granted.
type Limits struct {
	// Actions the MTA carries out; others make a patch invalid.
	Actions map[string]bool
}

// ErrInvalid marks a patch that fails validation (§6.2); it counts as a
// failure of the scanner (§7.3).
var ErrInvalid = errors.New("hooks: invalid patch")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Check applies a scanner's patch to the state held by the MTA and
// validates the result against the subscription (§6.2). It returns the
// new state, or an error and leaves orig unchanged. The caller sets the
// decidedBy members with MarkDecided.
func (s *Subscription) Check(stage string, orig any, p Patch, lim Limits) (any, error) {
	res, err := p.Apply(orig)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}

	// Rule 2: what a patch reads must be visible to the scanner.
	for _, o := range p {
		if o.Op == "test" && !covered(s.Properties, o.Path) && !covered(alwaysSent, o.Path) {
			return nil, invalid("test of %s outside the properties", o.Path)
		}

		if (o.Op == "copy" || o.Op == "move") && !covered(s.Properties, o.From) {
			return nil, invalid("%s from %s outside the properties", o.Op, o.From)
		}
	}

	if err := bytesIn(res, s.cbor); err != nil {
		return nil, err
	}

	var locs []Pointer

	changes(orig, res, Pointer{}, &locs)

	if err := s.checkGrants(orig, res, locs); err != nil {
		return nil, err
	}

	if err := s.checkOrder(orig, res); err != nil {
		return nil, err
	}

	if err := checkState(stage, orig, res, locs, lim); err != nil {
		return nil, err
	}

	return res, nil
}

// checkGrants enforces rules 3 and 4 of §6.2.
func (s *Subscription) checkGrants(orig, res any, locs []Pointer) error {
	for _, loc := range locs {
		if err := s.checkLoc(orig, res, loc); err != nil {
			return err
		}
	}

	return nil
}

// CheckWrite checks a location a patch wrote explicitly, also when its
// value stayed the same: a write the MTA takes as a decision needs the
// grant as a change does.
func (s *Subscription) CheckWrite(res any, loc Pointer) error {
	return s.checkLoc(res, res, loc)
}

func (s *Subscription) checkLoc(orig, res any, loc Pointer) error {
	if len(loc) == 0 {
		return invalid("the whole state replaced")
	}

	switch loc[0] {
	case "stage", "timestamp", "timeoutMs":
		return invalid("%s is not changeable", loc)
	case "traceId":
		if v, ok := Get(orig, Pointer{"traceId"}); ok && v != nil {
			return invalid("traceId is set")
		}
	}

	if decidedBy(loc) {
		return invalid("%s is not changeable", loc)
	}

	g := applying(s.Grants, loc)
	if g == nil {
		return invalid("no grant covers %s", loc)
	}

	v, present := Get(res, loc)
	if g.Values != nil && present {
		for _, str := range stringsIn(v) {
			if !slices.ContainsFunc(g.Values, func(pat string) bool { return wildcard(pat, str) }) {
				return invalid("value at %s outside the grant", loc)
			}
		}
	}

	if g.Max != nil {
		if at, ok := Get(res, loc[:len(g.Path)]); ok && !withinMax(at, *g.Max, s.cbor) {
			return invalid("value at %s exceeds the grant's max", loc[:len(g.Path)])
		}
	}

	return nil
}

// decidedBy reports whether loc is a decidedBy member the MTA keeps:
// the action's or a recipient's (§5.2).
func decidedBy(loc Pointer) bool {
	if loc[0] == "decidedBy" {
		return true
	}

	return len(loc) >= 4 && loc[0] == "envelope" && loc[1] == "to" && loc[3] == "decidedBy"
}

// checkOrder enforces §6.3 for the action. The route's tls belongs to
// the outbound stages.
func (s *Subscription) checkOrder(orig, res any) error {
	a, _ := Get(orig, Pointer{"action"})
	b, _ := Get(res, Pointer{"action"})

	as, aok := a.(string)
	bs, bok := b.(string)

	if !aok || !bok || actionRank(bs) >= actionRank(as) {
		return nil
	}

	if g := applying(s.Grants, Pointer{"action"}); g == nil || !g.Relax {
		return invalid("action %s relaxed to %s without relax", as, bs)
	}

	return nil
}

// checkState enforces rule 6 of §6.2 for what SwitchPost reads.
func checkState(stage string, orig, res any, locs []Pointer, lim Limits) error {
	root, ok := res.(map[string]any)
	if !ok {
		return invalid("the state is not an object")
	}

	if Inbound(stage) {
		if err := checkInbound(stage, root, lim); err != nil {
			return err
		}
	}

	return checkChanged(stage, orig, root, locs)
}

// checkInbound checks the action and response of an inbound stage.
func checkInbound(stage string, root map[string]any, lim Limits) error {
	a, ok := root["action"].(string)
	if !ok || !slices.Contains(stageActions(stage), a) {
		return invalid("action %v not permitted at %s", root["action"], stage)
	}

	if !lim.Actions[a] {
		return invalid("action %s is not implemented", a)
	}

	return checkResponse(root["response"])
}

// checkChanged checks the changed members of the result.
func checkChanged(stage string, orig any, root map[string]any, locs []Pointer) error {
	changed := func(top string) bool {
		return slices.ContainsFunc(locs, func(l Pointer) bool { return len(l) > 0 && l[0] == top })
	}

	if changed("message") && changed("rawMessage") {
		return invalid("message and rawMessage changed")
	}

	if _, ok := root["rawMessage"].([]byte); changed("rawMessage") && !ok {
		return invalid("rawMessage removed")
	}

	if changed("capabilities") {
		if err := checkCapabilities(Get2(orig, "capabilities"), root["capabilities"]); err != nil {
			return err
		}
	}

	if changed("message") {
		if err := checkMessage(locs); err != nil {
			return err
		}

		if err := checkHeaders(Get2(orig, "message"), root["message"]); err != nil {
			return err
		}
	}

	if changed("envelope") {
		if err := checkRecipients(stage, Get2(orig, "envelope"), root["envelope"]); err != nil {
			return err
		}
	}

	if changed("ext") {
		return checkExt(root["ext"])
	}

	return nil
}

// checkExt requires an object of objects, keyed by reverse domain (§5.8).
func checkExt(v any) error {
	ext, ok := v.(map[string]any)
	if !ok {
		if v != nil {
			return invalid("ext is not an object")
		}

		return nil
	}

	for k, x := range ext {
		if _, ok := x.(map[string]any); !ok && x != nil {
			return invalid("ext %q is not an object", k)
		}
	}

	return nil
}

// Get2 returns a top-level member or nil.
func Get2(doc any, name string) any {
	v, _ := Get(doc, Pointer{name})

	return v
}

// checkResponse checks the SmtpResponse types (§5.9).
func checkResponse(v any) error {
	r, ok := v.(map[string]any)
	if !ok {
		return invalid("response is not an object")
	}

	if c, ok := uintValue(r["code"]); !ok || c < 200 || c > 599 {
		return invalid("response code invalid")
	}

	if e, ok := r["enhancedCode"]; ok && e != nil {
		if s, ok := e.(string); !ok || !enhancedCode(s) {
			return invalid("enhanced code invalid")
		}
	}

	if m, ok := r["message"].(string); !ok || strings.ContainsAny(m, "\r\n\x00") {
		return invalid("response message invalid")
	}

	if d, ok := r["delayMs"]; ok && d != nil {
		if _, ok := uintValue(d); !ok {
			return invalid("delayMs invalid")
		}
	}

	return nil
}

func uintValue(v any) (uint64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}

	u, err := strconv.ParseUint(n.String(), 10, 64)

	return u, err == nil
}

// enhancedCode checks class.subject.detail (RFC 3463 §2).
func enhancedCode(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 || (parts[0] != "2" && parts[0] != "4" && parts[0] != "5") {
		return false
	}

	for _, p := range parts[1:] {
		if p == "" || len(p) > 3 || (len(p) > 1 && p[0] == '0') {
			return false
		}

		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}

	return true
}

// checkCapabilities allows only withholding (§5.10): removing keywords,
// removing space-separated parameters, or lowering a numeric value.
func checkCapabilities(a, b any) error {
	x, _ := a.(map[string]any)

	y, ok := b.(map[string]any)
	if !ok {
		return invalid("capabilities is not an object")
	}

	for k, v := range y {
		old, ok := x[k]
		if !ok {
			return invalid("capability %s added", k)
		}

		if Equal(old, v) {
			continue
		}

		os, _ := old.(string)

		ns, ok := v.(string)
		if !ok {
			if v == nil {
				continue // all parameters withheld
			}

			return invalid("capability %s changed", k)
		}

		if on, err := strconv.ParseUint(os, 10, 64); err == nil {
			if nn, err := strconv.ParseUint(ns, 10, 64); err == nil && nn <= on {
				continue
			}

			return invalid("capability %s raised", k)
		}

		have := strings.Fields(os)
		for _, p := range strings.Fields(ns) {
			if !slices.Contains(have, p) {
				return invalid("capability %s parameter %s added", k, p)
			}
		}
	}

	return nil
}

// checkHeaders checks /message/headers: name and value per RFC 5322 §2.2,
// a value folded only with CRLF followed by white space (§9.7).
// checkHeaders validates the header fields a patch introduced or
// changed; fields the MTA received unchanged are not judged again. New fields are ASCII with lines of at most 998 octets
// (RFC 5322 §2.1.1).
func checkHeaders(origMsg, msg any) error {
	m, ok := msg.(map[string]any)
	if !ok {
		return invalid("message is not an object")
	}

	hs, ok := m["headers"].([]any)
	if !ok {
		return invalid("headers is not an array")
	}

	known := map[[2]string]bool{}

	if om, ok := origMsg.(map[string]any); ok {
		ohs, _ := om["headers"].([]any)
		for _, h := range ohs {
			f, _ := h.(map[string]any)
			name, _ := f["name"].(string)
			value, _ := f["value"].(string)
			known[[2]string{name, value}] = true
		}
	}

	for i, h := range hs {
		f, ok := h.(map[string]any)
		if !ok {
			return invalid("header %d is not an object", i)
		}

		name, nok := f["name"].(string)
		value, vok := f["value"].(string)

		if !nok || !vok {
			return invalid("header %d malformed", i)
		}

		if known[[2]string{name, value}] {
			continue
		}

		if !fieldName(name) || !fieldValue(value) || !shortLines(name+":"+value) {
			return invalid("header %d malformed", i)
		}
	}

	return nil
}

// shortLines reports whether every line of a field is at most 998
// octets.
func shortLines(field string) bool {
	for line := range strings.SplitSeq(field, "\r\n") {
		if len(line) > 998 {
			return false
		}
	}

	return true
}

func fieldName(s string) bool {
	if s == "" || len(s) > 998 {
		return false
	}

	for i := range len(s) {
		if c := s[i]; c < 33 || c > 126 || c == ':' {
			return false
		}
	}

	return true
}

func fieldValue(s string) bool {
	for i := range len(s) {
		switch c := s[i]; c {
		case '\r':
			if i+2 >= len(s) || s[i+1] != '\n' || (s[i+2] != ' ' && s[i+2] != '\t') {
				return false
			}
		case '\n':
			if i == 0 || s[i-1] != '\r' {
				return false
			}
		case 0:
			return false
		default:
			if c > 126 {
				return false // 8-bit text needs an SMTPUTF8 transaction
			}
		}
	}

	return true
}

// checkRecipients enforces §6.5 for the inbound stages: recipients are
// never removed, added only at data with status accepted, and at data a
// status changes only from accepted to discarded.
func checkRecipients(stage string, a, b any) error {
	if Outbound(stage) {
		return checkOutbound(stage, a, b)
	}

	return checkInboundRecipients(stage, a, b)
}

func checkInboundRecipients(stage string, a, b any) error {
	x, _ := a.(map[string]any)

	y, ok := b.(map[string]any)
	if !ok {
		return invalid("envelope is not an object")
	}

	xt, _ := x["to"].([]any)

	yt, ok := y["to"].([]any)
	if !ok && y["to"] != nil {
		return invalid("envelope/to is not an array")
	}

	if len(yt) < len(xt) {
		return invalid("recipient removed")
	}

	if len(yt) > len(xt) && stage != StageData {
		return invalid("recipient added at %s", stage)
	}

	for i, r := range yt {
		ns := status(r)
		if i >= len(xt) {
			if ns != "accepted" {
				return invalid("added recipient %d not accepted", i)
			}

			continue
		}

		os := status(xt[i])
		if os == ns {
			continue
		}

		if !Inbound(stage) || stage != StageData || os != "accepted" || ns != "discarded" {
			return invalid("recipient %d status %s to %s at %s", i, os, ns, stage)
		}
	}

	return nil
}

func status(r any) string {
	m, _ := r.(map[string]any)
	s, _ := m["status"].(string)

	return s
}

// MarkDecided sets the decidedBy members after a valid patch: of the
// action when it changed, and of each recipient whose content changed.
func MarkDecided(orig, res any, label string) {
	root, ok := res.(map[string]any)
	if !ok {
		return
	}

	if a, _ := Get(orig, Pointer{"action"}); !Equal(a, root["action"]) {
		root["decidedBy"] = label
	}

	env, _ := root["envelope"].(map[string]any)
	to, _ := env["to"].([]any)
	ot, _ := Get(orig, Pointer{"envelope", "to"})
	old, _ := ot.([]any)

	for i, r := range to {
		m, ok := r.(map[string]any)
		if !ok {
			continue
		}

		if i >= len(old) || !Equal(old[i], r) {
			m["decidedBy"] = label
		}
	}
}

// outboundMutable are the recipient members a scanner may change at an
// outbound stage, given a grant; "route" only at the route stage (§§6.5,
// 6.6). Addresses, parameters and the attempt history are fixed.
var outboundMutable = map[string][]string{
	StageRoute:    {"status", "response", "nextAttemptAt", "nextDsnAt", "route"},
	StageTransmit: {"status", "response"},
	StageDelivery: {"status", "response", "nextAttemptAt", "nextDsnAt"},
	StageDSN:      {"status"},
}

// checkOutbound enforces Table 5 of §6.5 and the rules on response and
// schedule changes at an outbound stage. The reverse-path is fixed.
func checkOutbound(stage string, a, b any) error {
	x, _ := a.(map[string]any)

	y, ok := b.(map[string]any)
	if !ok {
		return invalid("envelope is not an object")
	}

	if !Equal(x["from"], y["from"]) {
		return invalid("reverse-path changed at %s", stage)
	}

	xt, _ := x["to"].([]any)

	yt, ok := y["to"].([]any)
	if !ok || len(yt) != len(xt) {
		return invalid("recipients added or removed at %s", stage)
	}

	for i := range yt {
		if err := checkOutboundRecipient(stage, i, xt[i], yt[i]); err != nil {
			return err
		}
	}

	return nil
}

func checkOutboundRecipient(stage string, i int, a, b any) error {
	x, _ := a.(map[string]any)

	y, ok := b.(map[string]any)
	if !ok {
		return invalid("recipient %d is not an object", i)
	}

	for _, k := range unionKeys(x, y) {
		if k != "decidedBy" && !Equal(x[k], y[k]) && !slices.Contains(outboundMutable[stage], k) {
			return invalid("recipient %d %s changed at %s", i, k, stage)
		}
	}

	os, ns := status(x), status(y)
	if os != ns && !outboundTransition(stage, os, ns) {
		return invalid("recipient %d status %s to %s at %s", i, os, ns, stage)
	}

	if !Equal(x["response"], y["response"]) {
		if err := checkStatusResponse(ns, y["response"]); err != nil {
			return fmt.Errorf("recipient %d: %w", i, err)
		}
	}

	for _, k := range []string{"nextAttemptAt", "nextDsnAt"} {
		if Equal(x[k], y[k]) {
			continue
		}

		if ns != "deferred" {
			return invalid("recipient %d %s changed while %s", i, k, ns)
		}

		if t, ok := y[k].(string); !ok || !utcDate(t) {
			return invalid("recipient %d %s is not a UTCDate", i, k)
		}
	}

	return nil
}

// outboundTransition is Table 5 of §6.5.
func outboundTransition(stage, from, to string) bool {
	switch stage {
	case StageRoute, StageTransmit, StageDelivery:
		if (from == "accepted" || from == "deferred") && (to == "deferred" || to == "failed" || to == "discarded") {
			return true
		}

		return stage == StageDelivery && from == "failed" && to == "discarded"
	case StageDSN:
		return from == "accepted" && to == "discarded"
	}

	return false
}

// checkStatusResponse accepts a changed response only with a status it
// can explain: a 4xx reply for deferred, a 5xx reply for failed (§6.5).
func checkStatusResponse(st string, v any) error {
	if err := checkResponse(v); err != nil {
		return err
	}

	c, _ := uintValue(v.(map[string]any)["code"])

	switch {
	case st == "deferred" && c >= 400 && c < 500, st == "failed" && c >= 500:
		return nil
	}

	return invalid("response %d with status %s", c, st)
}

// utcDate is an RFC 3339 date-time in UTC with a Z suffix (§1.3).
func utcDate(s string) bool {
	t, err := time.Parse(time.RFC3339Nano, s)

	return err == nil && strings.HasSuffix(s, "Z") && t.Location() == time.UTC
}

func unionKeys(x, y map[string]any) []string {
	keys := make([]string, 0, len(x)+len(y))

	for k := range x {
		keys = append(keys, k)
	}

	for k := range y {
		if _, ok := x[k]; !ok {
			keys = append(keys, k)
		}
	}

	slices.Sort(keys)

	return keys
}
