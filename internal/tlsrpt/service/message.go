package service

import (
	"encoding/base64"
	"errors"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/croessner/switchpost/internal/dkimsign"
)

// reportMail is one report on its way to a mailto target (RFC 8460 §5.3).
type reportMail struct {
	// From is the organization's contact address and To the target.
	From, To string
	// Domain is the policy domain, Submitter the domain of From.
	Domain, Submitter string
	ReportID          string
	FileName          string
	// Report is the compressed report.
	Report []byte
	Date   time.Time
}

// signedFields are the fields a report's signature covers; §5.3 names the two
// TLS-Report fields.
var signedFields = []string{
	"From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type",
	"TLS-Report-Domain", "TLS-Report-Submitter", "TLS-Required",
}

// message builds the signed message. It is tagged "TLS-Required: No" (RFC
// 8689 §3): a report about broken TLS must arrive despite it (RFC 8460 §3).
func (m reportMail) message(s *dkimsign.Signer) ([]byte, error) {
	for _, v := range []string{m.From, m.To, m.Domain, m.Submitter, m.ReportID, m.FileName} {
		if v == "" || strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' || r == '\\' }) {
			return nil, errors.New("tlsrpt: a value does not fit into the report's header")
		}
	}

	// base64 has no "=_" inside, so this cannot occur in a part.
	const boundary = "=_tlsrpt_report"

	var b strings.Builder

	for _, line := range []string{
		"From: <" + m.From + ">",
		"To: <" + m.To + ">",
		"Date: " + m.Date.UTC().Format(time.RFC1123Z),
		"Subject: Report Domain: " + m.Domain,
		"\tSubmitter: " + m.Submitter,
		"\tReport-ID: <" + m.ReportID + ">",
		"Message-ID: <" + m.ReportID + ">",
		"TLS-Report-Domain: " + m.Domain,
		"TLS-Report-Submitter: " + m.Submitter,
		"TLS-Required: No",
		"Auto-Submitted: auto-generated",
		"MIME-Version: 1.0",
		`Content-Type: multipart/report; report-type="tlsrpt";`,
		"\tboundary=\"" + boundary + `"`,
		"",
		"--" + boundary,
		"Content-Type: text/plain; charset=us-ascii",
		"",
		"This is an aggregate TLS report from " + m.Submitter,
		"about mail sent to " + m.Domain + ".",
		"",
		"--" + boundary,
		"Content-Type: application/tlsrpt+gzip",
		"Content-Transfer-Encoding: base64",
		"Content-Disposition: attachment;",
		"\tfilename=\"" + m.FileName + `"`,
		"",
	} {
		b.WriteString(line + "\r\n")
	}

	enc := base64.StdEncoding.EncodeToString(m.Report)
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}

	b.WriteString(enc + "\r\n--" + boundary + "--\r\n")

	msg := []byte(b.String())

	sig, err := s.Sign(msg, signedFields, m.Date)
	if err != nil {
		return nil, err
	}

	return append(sig, msg...), nil
}

// mailAddress is the one address of a mailto target (RFC 6068); header fields
// the URI suggests are ignored.
func mailAddress(u *url.URL) (string, error) {
	errAddress := errors.New("tlsrpt: the mailto target is not one ASCII address")

	raw, err := url.PathUnescape(u.Opaque)
	if err != nil {
		return "", errAddress
	}

	a, err := mail.ParseAddress(raw)
	if err != nil || a.Name != "" || a.Address != raw || strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune(`"\<>`, r) }) {
		return "", errAddress
	}

	return raw, nil
}
