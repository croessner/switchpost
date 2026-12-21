package tlsrpt

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Report is the report document of RFC 8460 §4.4.
type Report struct {
	OrganizationName string         `json:"organization-name"`
	DateRange        DateRange      `json:"date-range"`
	ContactInfo      string         `json:"contact-info"`
	ReportID         string         `json:"report-id"`
	Policies         []ReportPolicy `json:"policies"`
}

// DateRange is the UTC day a report covers (RFC 8460 §4.1).
type DateRange struct {
	Start string `json:"start-datetime"`
	End   string `json:"end-datetime"`
}

// ReportPolicy is one policy with its counts.
type ReportPolicy struct {
	Policy         ReportPolicyBody `json:"policy"`
	Summary        Summary          `json:"summary"`
	FailureDetails []FailureDetail  `json:"failure-details"`
}

// ReportPolicyBody is the policy object of RFC 8460 §4.4. MXHost is the
// pattern array for sts (the normative text; erratum 6241 asks for the
// same in the example), the exchanger name for tlsa, and absent for
// no-policy-found.
type ReportPolicyBody struct {
	Type    string   `json:"policy-type"`
	Strings []string `json:"policy-string,omitempty"`
	Domain  string   `json:"policy-domain"`
	MXHost  any      `json:"mx-host,omitempty"`
}

// Summary counts the sessions of one policy.
type Summary struct {
	Success int64 `json:"total-successful-session-count"`
	Failure int64 `json:"total-failure-session-count"`
}

// Merge adds one policy increment to the day's policies of a domain,
// keyed like the aggregator, so the same policy from several sources and
// batches becomes one entry.
func Merge(into map[string]*PolicyCount, p PolicyCount) {
	p.Policy = normalize(p.Policy)
	k := p.Policy.key()

	cur := into[k]
	if cur == nil {
		cur = &PolicyCount{Policy: p.Policy}
		into[k] = cur
	}

	cur.Success += p.Success
	cur.Failure += p.Failure

	for _, d := range p.Details {
		d.ReceivingMX = strings.ToLower(d.ReceivingMX)

		i := slices.IndexFunc(cur.Details, func(x FailureDetail) bool { return x.key() == d.key() })
		if i < 0 {
			cur.Details = append(cur.Details, d)

			continue
		}

		cur.Details[i].Count += d.Count
	}
}

// BuildReport makes the report of one policy domain and UTC day from its
// merged policies, in a stable order.
func BuildReport(org, contact, reportID string, day time.Time, policies map[string]*PolicyCount) Report {
	start := day.UTC().Truncate(24 * time.Hour)
	r := Report{
		OrganizationName: org, ContactInfo: contact, ReportID: reportID,
		DateRange: DateRange{Start: start.Format(time.RFC3339), End: dayEnd(start).Format(time.RFC3339)},
		Policies:  []ReportPolicy{},
	}

	keys := make([]string, 0, len(policies))
	for k := range policies {
		keys = append(keys, k)
	}

	slices.Sort(keys)

	for _, k := range keys {
		p := policies[k]
		body := ReportPolicyBody{Type: p.Policy.Type, Strings: p.Policy.Strings, Domain: p.Policy.Domain}

		switch {
		case p.Policy.Type == PolicySTS && len(p.Policy.MXHost) > 0:
			body.MXHost = p.Policy.MXHost
		case p.Policy.Type == PolicyTLSA && len(p.Policy.MXHost) > 0:
			body.MXHost = p.Policy.MXHost[0]
		}

		details := slices.Clone(p.Details)
		if details == nil {
			details = []FailureDetail{}
		}

		slices.SortFunc(details, func(a, b FailureDetail) int { return strings.Compare(a.key(), b.key()) })

		r.Policies = append(r.Policies, ReportPolicy{Policy: body, Summary: Summary{Success: p.Success, Failure: p.Failure}, FailureDetails: details})
	}

	return r
}

// Gzip encodes the report as JSON and compresses it (RFC 8460 §5.2).
func (r Report) Gzip() ([]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}

	var b bytes.Buffer

	w := gzip.NewWriter(&b)
	if _, err := w.Write(raw); err != nil {
		return nil, err
	}

	if err := w.Close(); err != nil {
		return nil, err
	}

	return b.Bytes(), nil
}

// dayEnd is the last second of the UTC day, as in the RFC 8460 §4.4
// example.
func dayEnd(start time.Time) time.Time { return start.Add(24*time.Hour - time.Second) }

// FileName is the recommended name of RFC 8460 §5.1:
// sender!policy-domain!begin!end[!unique].json.gz.
func FileName(submitter, domain string, day time.Time, unique string) string {
	start := day.UTC().Truncate(24 * time.Hour)
	name := submitter + "!" + domain + "!" + strconv.FormatInt(start.Unix(), 10) + "!" + strconv.FormatInt(dayEnd(start).Unix(), 10)

	if unique != "" {
		name += "!" + unique
	}

	return name + ".json.gz"
}

// Errors of ParseRecord.
var (
	ErrNoRecord     = errors.New("tlsrpt: no TLSRPTv1 record")
	ErrBadRecord    = errors.New("tlsrpt: invalid TLSRPTv1 record")
	ErrNotOneRecord = errors.New("tlsrpt: not exactly one TLSRPTv1 record")
)

// ParseRecord reads the reporting URIs from the TXT records at
// _smtp._tls.<domain> (RFC 8460 §3): records not starting with
// "v=TLSRPTv1" are ignored, exactly one must remain, it needs rua, and
// only mailto and https URIs count. Unknown fields are ignored.
func ParseRecord(records []string) ([]*url.URL, error) {
	var found []string

	for _, r := range records {
		if isRecord(r) {
			found = append(found, r)
		}
	}

	switch len(found) {
	case 0:
		return nil, ErrNoRecord
	case 1:
	default:
		return nil, ErrNotOneRecord
	}

	fields := strings.Split(found[0], ";")

	var out []*url.URL

	for _, f := range fields[1:] {
		if v, ok := strings.CutPrefix(strings.TrimSpace(f), "rua="); ok {
			out = append(out, reportURIs(v)...)
		}
	}

	if len(out) == 0 {
		return nil, ErrBadRecord
	}

	return out, nil
}

// reportURIs keeps the usable mailto and https URIs of a rua value.
func reportURIs(v string) []*url.URL {
	var out []*url.URL

	for _, u := range strings.Split(v, ",") {
		p, err := url.Parse(strings.TrimSpace(u))
		if err != nil {
			continue
		}

		if (p.Scheme == "https" && p.Host != "") || (p.Scheme == "mailto" && p.Opaque != "") {
			out = append(out, p)
		}
	}

	return out
}

// isRecord reports whether a TXT string is a TLSRPTv1 record: the
// version field ends at a semicolon or the end, so "v=TLSRPTv10" is
// another record.
func isRecord(r string) bool {
	rest, ok := strings.CutPrefix(r, "v=TLSRPTv1")
	rest = strings.TrimLeft(rest, " \t")

	return ok && (rest == "" || rest[0] == ';')
}
