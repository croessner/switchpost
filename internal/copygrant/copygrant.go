// Package copygrant is the grant of one prepared copy (M6.1,
// ARCHITECTURE "Forwarding without shared queue access", the row "Deliver
// and reconcile"): the forwarding service authorizes the submission of one
// branch of one context with exactly these bytes, this envelope and this
// TLS requirement, and the egress queue answers a repetition with the
// first result instead of a second job. The token travels as the value of
// a private MAIL parameter on a listener with smtpd.prepared.
package copygrant

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Keyword is the EHLO keyword and MAIL parameter.
const Keyword = "XCOPY"

// MinKey is the least length of the shared key in bytes, MaxLife the
// longest time a grant may lie ahead of its expiry: a receipt is kept
// that long.
const (
	MinKey  = 32
	MaxLife = 8 * 24 * time.Hour
)

const (
	version  = "1"
	macLabel = "switchpost-copy-v1"
)

// Errors of a token. None names what differs: the peer is told only that
// the grant is not valid.
var (
	ErrMalformed = errors.New("copygrant: malformed")
	ErrExpired   = errors.New("copygrant: expired or too far ahead")
	ErrRefused   = errors.New("copygrant: not issued for this submission")
)

// Copy is what a grant authorizes.
type Copy struct {
	// ID identifies the branch of a context generation, Digest the
	// message bytes as DATA carries them, without the dot transparency.
	ID, Digest [sha256.Size]byte
	Expires    time.Time
	// Sender and Recipient are the paths of MAIL and RCPT without their
	// brackets, as the commands carry them.
	Sender, Recipient string
	// DSN is what the commands ask of delivery reports (see DSN).
	DSN        string
	RequireTLS bool
}

// dsnKeywords in the order a grant covers them (RFC 3461 §4).
var dsnKeywords = [...]string{"RET", "ENVID", "NOTIFY", "ORCPT"}

// DSN condenses the delivery report parameters of MAIL and RCPT: each
// present one as " KEYWORD=value", with the value as the command carries
// it. A value holds no space, so two sets never read the same.
func DSN(value func(keyword string) (string, bool)) string {
	var b strings.Builder

	for _, k := range dsnKeywords {
		if v, ok := value(k); ok {
			b.WriteString(" " + k + "=" + v)
		}
	}

	return b.String()
}

// BranchID derives a branch's identity from its provider-side names.
func BranchID(producer, context string, generation int64, branch string) [sha256.Size]byte {
	return sha256.Sum256(encode("switchpost-branch-v1", producer, context, strconv.FormatInt(generation, 10), branch))
}

// encode joins fields unambiguously: each behind its length.
func encode(fields ...string) []byte {
	var out []byte

	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f))) //nolint:gosec // paths and names are far below 4 GiB
		out = append(out, f...)
	}

	return out
}

func (c Copy) mac(key []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(encode(macLabel, string(c.ID[:]), string(c.Digest[:]), strconv.FormatInt(c.Expires.Unix(), 10),
		c.Sender, c.Recipient, c.DSN, strconv.FormatBool(c.RequireTLS)))

	return m.Sum(nil)
}

// Sign returns the token for c.
func (c Copy) Sign(key []byte) string {
	b := base64.RawURLEncoding

	return strings.Join([]string{version, b.EncodeToString(c.ID[:]), strconv.FormatInt(c.Expires.Unix(), 10),
		b.EncodeToString(c.Digest[:]), b.EncodeToString(c.mac(key))}, ".")
}

// Token is a parsed, still unverified token.
type Token struct {
	copy Copy
	mac  [sha256.Size]byte
}

// Parse reads a token and refuses one that is expired at now or expires
// later than MaxLife from it.
func Parse(s string, now time.Time) (Token, error) {
	var t Token

	f := strings.Split(s, ".")
	if len(f) != 5 || f[0] != version || !decode(f[1], &t.copy.ID) || !decode(f[3], &t.copy.Digest) || !decode(f[4], &t.mac) {
		return Token{}, ErrMalformed
	}

	sec, err := strconv.ParseInt(f[2], 10, 64)
	if err != nil || strconv.FormatInt(sec, 10) != f[2] || sec <= 0 {
		return Token{}, ErrMalformed
	}

	t.copy.Expires = time.Unix(sec, 0).UTC()
	if !now.Before(t.copy.Expires) || t.copy.Expires.Sub(now) > MaxLife {
		return Token{}, ErrExpired
	}

	return t, nil
}

func decode(s string, into *[sha256.Size]byte) bool {
	// The decoder skips line breaks; one value has one spelling.
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != len(into) || len(s) != base64.RawURLEncoding.EncodedLen(len(into)) {
		return false
	}

	copy(into[:], b)

	return true
}

// Verify binds the token to the envelope and returns the copy it
// authorizes.
func (t Token) Verify(key []byte, sender, recipient, dsn string, requireTLS bool) (Copy, error) {
	c := t.copy
	c.Sender, c.Recipient, c.DSN, c.RequireTLS = sender, recipient, dsn, requireTLS

	if len(key) < MinKey || !hmac.Equal(t.mac[:], c.mac(key)) {
		return Copy{}, ErrRefused
	}

	return c, nil
}

// Binding condenses everything a repetition must share with the first
// submission.
func (c Copy) Binding() [sha256.Size]byte {
	return sha256.Sum256(encode("switchpost-binding-v1", string(c.ID[:]), string(c.Digest[:]), c.Sender, c.Recipient, c.DSN, strconv.FormatBool(c.RequireTLS)))
}
