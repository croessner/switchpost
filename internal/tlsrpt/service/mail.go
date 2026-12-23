package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/croessner/switchpost/smtp"
)

// Submission hands reports for mailto targets to one mail server, which
// routes them like any other mail (M12.4). Without TLS it speaks cleartext,
// which the configuration allows on loopback only.
type Submission struct {
	Endpoint string
	// TLS returns the settings of the next submission.
	TLS func() *tls.Config
	// Timeout bounds one submission; default 1m.
	Timeout time.Duration
}

// mail signs the report and submits it for one mailto target. The Message-ID
// is the report ID, so a repeated submission after a lost reply is the same
// message to its reader.
func (s *Service) mail(ctx context.Context, o *Organization, d Day, to string, body []byte, name string) error {
	msg, err := reportMail{
		From: o.Contact, To: to, Domain: d.Domain, Submitter: o.submitter(), ReportID: d.ReportID, FileName: name, Report: body, Date: s.now(),
	}.message(o.DKIM)
	if err != nil {
		return err
	}

	from, err := smtp.ParseMailbox(o.Contact)
	if err != nil {
		return errors.New("tlsrpt: tlsrpt.sender is not a mail address")
	}

	rcpt, err := smtp.ParseMailbox(to)
	if err != nil {
		return errors.New("tlsrpt: the mailto target is not a mail address")
	}

	return s.Submission.send(ctx, o.submitter(), smtp.Envelope{From: from, To: []smtp.Path{rcpt}}, msg)
}

var errUnreachable = errors.New("tlsrpt: the submission server is not reachable")

func (s *Submission) send(ctx context.Context, hello string, env smtp.Envelope, msg []byte) error {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = time.Minute
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.Endpoint)
	if err != nil {
		return errUnreachable
	}

	defer func() { _ = conn.Close() }()

	cfg := smtp.ClientConfig{LocalName: hello, DataFinalTimeout: submissionReply}

	if s.TLS != nil {
		if t := s.TLS(); t != nil {
			cfg.TLS = &smtp.ClientTLS{Config: t, Required: true}
		}
	}

	res := cfg.Send(ctx, conn, env, bytes.NewReader(msg), smtp.Hooks{})

	switch r := res.Recipients[0]; {
	case r.Outcome == smtp.OutcomeAccepted:
		return nil
	case r.Reply.Code != 0:
		return fmt.Errorf("tlsrpt: the submission server answered %d", r.Reply.Code)
	case res.Err != nil:
		return fmt.Errorf("tlsrpt: submission: %w", res.Err)
	}

	return errors.New("tlsrpt: submission failed")
}

// mails reports whether the organization sends reports by mail.
func (s *Service) mails(o *Organization) bool { return s.Submission != nil && o.DKIM != nil }
