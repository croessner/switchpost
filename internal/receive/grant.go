package receive

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/copygrant"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/smtp"
)

// copyCheck verifies the grant of a prepared copy (M6.1, ARCHITECTURE
// "Forwarding without shared queue access"): MAIL carries the token, RCPT
// binds it to the envelope and the end of data to the bytes. Without a
// key every method accepts. A refusal is temporary and logged: two parts
// of one installation disagree, most likely about the key, and a permanent
// reply would return every forward to its sender.
type copyCheck struct {
	log   *slog.Logger
	key   []byte
	token copygrant.Token
	// params are MAIL's parameters, for what the grant covers of them.
	params []smtp.Param
	// granted is the copy after its recipient; nil before.
	granted *copygrant.Copy
}

func (c *copyCheck) refuse(cause string) smtp.Reply {
	c.log.Warn("prepared copy refused: no valid grant", "cause", cause)

	return replyGrantDenied
}

// keyword is the extension the listener offers for grants, empty without
// a key.
func (c *copyCheck) keyword() string {
	if c.key == nil {
		return ""
	}

	return copygrant.Keyword
}

// mail reads the token of a new transaction.
func (c *copyCheck) mail(from smtp.MailFrom, now time.Time) smtp.Reply {
	c.granted, c.params = nil, from.Params

	if c.key == nil {
		return smtp.Reply{}
	}

	p, ok := smtp.Lookup(from.Params, copygrant.Keyword)
	if !ok {
		return c.refuse("missing")
	}

	var err error
	if c.token, err = copygrant.Parse(p.Value, now); err != nil {
		return c.refuse(err.Error())
	}

	return smtp.Reply{}
}

// rcpt binds the grant to the only recipient it names.
func (c *copyCheck) rcpt(sender string, to smtp.RcptTo, requireTLS bool) smtp.Reply {
	if c.key == nil {
		return smtp.Reply{}
	}

	if c.granted != nil {
		return c.refuse("second recipient")
	}

	dsn := copygrant.DSN(func(keyword string) (string, bool) {
		p, ok := smtp.Lookup(c.params, keyword)
		if !ok {
			p, ok = smtp.Lookup(to.Params, keyword)
		}

		return p.Value, ok
	})

	g, err := c.token.Verify(c.key, sender, to.Path.Local+"@"+to.Path.Domain, dsn, requireTLS)
	if err != nil {
		return c.refuse(err.Error())
	}

	c.granted = &g

	return smtp.Reply{}
}

// content compares the received bytes with the granted ones.
func (c *copyCheck) content(sum []byte) smtp.Reply {
	if c.key != nil && (c.granted == nil || string(sum) != string(c.granted.Digest[:])) {
		return c.refuse("other content")
	}

	return smtp.Reply{}
}

// wire is the grant for the queue's receipt; nil without one.
func (c *copyCheck) wire() *queuewire.Copy {
	if c.granted == nil {
		return nil
	}

	b := c.granted.Binding()

	return &queuewire.Copy{ID: hex.EncodeToString(c.granted.ID[:]), Binding: hex.EncodeToString(b[:]), Expires: c.granted.Expires.Unix()}
}

// grantKeys reads the listeners' smtpd.prepared_grant_key.
func grantKeys(ic config.Instance) (map[string][]byte, error) {
	out := map[string][]byte{}

	for name, l := range ic.Listeners {
		if !l.PreparedGrantKey.IsSet() {
			continue
		}

		k, err := credfile.ReadSecret(l.PreparedGrantKey, "smtpd.prepared_grant_key")
		if err != nil {
			return nil, fmt.Errorf("listener %s: %w", name, err)
		}

		if len(k) < copygrant.MinKey {
			return nil, fmt.Errorf("listener %s: %w", name, errShortGrantKey)
		}

		out[name] = []byte(k)
	}

	return out, nil
}

var errShortGrantKey = errors.New("smtpd.prepared_grant_key: at least 32 bytes")
