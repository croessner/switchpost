package jmapserver

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"regexp"

	"github.com/croessner/switchpost/internal/config"
)

// record is one line of an import: the stored identities of an account.
type record struct {
	Account    string      `json:"account"`
	Identities []*identity `json:"identities"`
}

// validID is the form of an Id (RFC 8620 §1.2).
var validID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)

var errKept = errors.New("the account has identities")

func (r *record) check() error {
	if r.Account == "" || len(r.Identities) == 0 || len(r.Identities) > maxIdentities {
		return errors.New("an account and its identities are needed")
	}

	seen := map[string]bool{}

	for _, i := range r.Identities {
		if i == nil || !validID.MatchString(i.ID) || seen[i.ID] {
			return errors.New("an identity needs an ID of its own")
		}

		if err := i.check(); err != nil {
			return errors.New("identity " + i.ID + ": " + err.Description)
		}

		seen[i.ID] = true
	}

	if raw, err := json.Marshal(r.Identities); err != nil || len(raw) > maxIdentityRecord {
		return errors.New("the identities are too large together")
	}

	return nil
}

// Import stores the identities of the accounts in in, one JSON object for each.
// It checks all before it stores the first, and keeps the identities of an
// account that has some.
func Import(ctx context.Context, c config.Config, in io.Reader) (stored, kept int, _ error) {
	var list []*record

	for dec := jsontext.NewDecoder(in); ; {
		r := &record{}
		if err := json.UnmarshalDecode(dec, r, json.RejectUnknownMembers(true)); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return 0, 0, fmt.Errorf("entry %d: %w", len(list)+1, err)
		}

		if err := r.check(); err != nil {
			return 0, 0, fmt.Errorf("entry %d: %w", len(list)+1, err)
		}

		list = append(list, r)
	}

	st, err := openDatabase(ctx, c)
	if err != nil {
		return 0, 0, err
	}
	defer st.close()

	for _, r := range list {
		switch err := st.adoptIdentities(ctx, r); {
		case errors.Is(err, errKept):
			kept++
		case err != nil:
			return stored, kept, err
		default:
			stored++
		}
	}

	return stored, kept, nil
}

func (s *store) adoptIdentities(ctx context.Context, r *record) error {
	if _, err := s.pool.Exec(ctx, "INSERT INTO sp_jmap_account (account) VALUES ($1) ON CONFLICT DO NOTHING", r.Account); err != nil {
		return unavailable(err)
	}

	return s.changeIdentities(ctx, r.Account, func(there []*identity) ([]*identity, error) {
		if len(there) > 0 {
			return nil, errKept
		}

		return r.Identities, nil
	})
}
