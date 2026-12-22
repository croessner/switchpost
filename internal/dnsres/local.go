package dnsres

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/croessner/switchpost/internal/dnssec"
)

// validated answers with the finding of the servers or of the local
// validator.
func (r *Resolver) validated(ctx context.Context, name string, qtype dnsmessage.Type) (Answer, error) {
	if r.local == nil {
		return r.ask(ctx, name, qtype)
	}

	// The whole chain shares the time of one question.
	ctx, cancel := context.WithTimeout(ctx, r.p.Timeout)
	defer cancel()

	raw, st, err := r.local.Resolve(ctx, name, uint16(qtype))
	if err != nil {
		if !errors.Is(err, ErrIndeterminate) {
			err = fmt.Errorf("%w: %s: %w", ErrIndeterminate, fqdn(name), err)
		}

		return Answer{Status: Indeterminate}, err
	}

	if st == dnssec.Bogus {
		return Answer{RCode: dnsmessage.RCodeServerFailure, Status: Bogus}, nil
	}

	var w dnsmessage.Message
	if err := w.Unpack(raw); err != nil {
		return Answer{Status: Indeterminate}, fmt.Errorf("%w: %w", ErrIndeterminate, err)
	}

	a := Answer{RCode: w.RCode, Status: Insecure, Answers: w.Answers, Authority: w.Authorities}
	if st == dnssec.Secure {
		a.Status = Secure
	}

	return a, nil
}

// fetch gets one signed answer for the validator.
func (r *Resolver) fetch(ctx context.Context, name string, qtype uint16) ([]byte, error) {
	n, err := dnsmessage.NewName(fqdn(name))
	if err != nil {
		return nil, fmt.Errorf("dnsres: name: %w", err)
	}

	var out []byte

	err = r.attempts(ctx, name, func(ctx context.Context, server string) error {
		m, raw, err := r.exchange(ctx, server, dnsmessage.Question{Name: n, Type: dnsmessage.Type(qtype), Class: dnsmessage.ClassINET})
		if err != nil {
			return err
		}

		if !m.RecursionAvailable || m.Truncated {
			return errors.New("dnsres: not a complete recursive answer")
		}

		if m.RCode != dnsmessage.RCodeSuccess && m.RCode != dnsmessage.RCodeNameError {
			return fmt.Errorf("dnsres: rcode %s", m.RCode)
		}

		out = raw

		return nil
	})

	return out, err
}
