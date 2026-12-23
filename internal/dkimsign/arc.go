package dkimsign

import (
	"crypto/sha256"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Fields are the header fields an author's message is signed with: what a reader
// sees or a reply uses, and what says how to read the body. Trace fields and those
// a mailing list sets are left out.
var Fields = []string{
	"From", "Sender", "Reply-To", "Subject", "Date", "Message-ID", "To", "Cc", "In-Reply-To", "References",
	"MIME-Version", "Content-Type", "Content-Transfer-Encoding",
}

// sealed are the fields of an ARC-Message-Signature: the same and the DKIM
// signatures, but no other ARC field (RFC 8617 §4.1.2).
var sealed = append(slices.Clone(Fields), "DKIM-Signature")

// Unfold is a raw header field, with its line breaks, on one line.
func Unfold(raw []byte) string {
	return strings.ReplaceAll(strings.TrimSuffix(string(raw), "\r\n"), "\r\n", "")
}

// Signed reports a DKIM signature of the domain among the header fields.
func Signed(header []string, domain string) bool {
	return slices.ContainsFunc(header, func(f string) bool {
		name, value, _ := strings.Cut(f, ":")

		return sameName(name, "DKIM-Signature") && strings.EqualFold(tag(value, "d"), domain)
	})
}

// tag is the value of a tag in a tag list (RFC 6376 §3.2), without white space.
func tag(list, name string) string {
	for t := range strings.SplitSeq(list, ";") {
		if k, v, ok := strings.Cut(t, "="); ok && strings.TrimSpace(k) == name {
			return strings.Join(strings.Fields(v), "")
		}
	}

	return ""
}

// ErrChain is an ARC chain that cannot go on: it is not whole, already failed, or
// nobody vouches for it.
var ErrChain = errors.New("arc: the chain cannot be continued")

// maxSets is the highest instance (RFC 8617 §4.2.1).
const maxSets = 50

const (
	arcResults = "ARC-Authentication-Results"
	arcMessage = "ARC-Message-Signature"
	arcSeal    = "ARC-Seal"
)

// arcSets returns the ARC sets of a header in the order of their instances, each
// as results, message signature and seal. The chain is whole: instances from 1
// without a gap, every field once, and no seal that says it failed.
func arcSets(header []string) ([][3]string, error) {
	var sets [maxSets][3]string

	most := 0

	for _, f := range header {
		name, value, _ := strings.Cut(f, ":")

		at := slices.IndexFunc([]string{arcResults, arcMessage, arcSeal}, func(n string) bool { return sameName(name, n) })
		if at < 0 {
			continue
		}

		i, err := strconv.Atoi(tag(value, "i"))
		if err != nil || i < 1 || i > maxSets || sets[i-1][at] != "" || at == 2 && strings.EqualFold(tag(value, "cv"), "fail") {
			return nil, ErrChain
		}

		sets[i-1][at] = f
		most = max(most, i)
	}

	for _, s := range sets[:most] {
		if s[0] == "" || s[1] == "" || s[2] == "" {
			return nil, ErrChain
		}
	}

	return sets[:most], nil
}

// Seal returns the ARC set, three fields with their CRLF, that goes before a
// message with these unfolded header fields and body hash. results is the
// Authentication-Results value of the sealing domain. A message that carries sets
// goes on only when valid says that its chain passed.
func (s *Signer) Seal(header []string, bodyHash []byte, results string, valid bool, now time.Time) ([]byte, error) {
	sets, err := arcSets(header)
	if err != nil || len(sets) == maxSets || len(sets) > 0 && !valid {
		return nil, ErrChain
	}

	cv := "none"
	if len(sets) > 0 {
		cv = "pass"
	}

	instance := "i=" + strconv.Itoa(len(sets)+1)
	report := arcResults + ": " + instance + "; " + foldResults(results) + "\r\n"

	message, err := s.signature(arcMessage, instance, header, bodyHash, sealed, now)
	if err != nil {
		return nil, err
	}

	h := sha256.New()

	for _, set := range append(sets, [3]string{Unfold([]byte(report)), Unfold(message)}) {
		for _, f := range set {
			if f != "" {
				name, value, _ := strings.Cut(f, ":")
				_, _ = h.Write([]byte(relaxed(name, value) + "\r\n"))
			}
		}
	}

	seal, err := s.finish(arcSeal, " "+instance+"; a="+s.algorithm+"; t="+strconv.FormatInt(now.Unix(), 10)+"; cv="+cv+";\r\n\td="+s.domain+"; s="+s.selector+";\r\n\tb=", h)
	if err != nil {
		return nil, err
	}

	return slices.Concat(seal, message, []byte(report)), nil
}

// foldResults breaks a results value after each semicolon, and before a property
// that would make the line long, never inside a quoted string.
func foldResults(v string) string {
	var b strings.Builder

	quoted, width := false, 0

	for i := range len(v) {
		if v[i] == ' ' && !quoted && i > 0 && (v[i-1] == ';' || width > 60) {
			b.WriteString("\r\n\t")

			width = 8
		}

		if v[i] == '"' && (i == 0 || v[i-1] != '\\') {
			quoted = !quoted
		}

		b.WriteByte(v[i])

		width++
	}

	return b.String()
}
