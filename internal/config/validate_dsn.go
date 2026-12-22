package config

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// dsnPlaceholders are the values a report text may insert; the subject
// carries report-wide values only (ARCHITECTURE "Optional templates for
// failures and delays").
var dsnPlaceholders = map[string]bool{"queue_id": true, "recipient": false, "reason": false, "status_code": false}

// maxDSNLine bounds a body line, so a rendered line stays below the
// 998-octet limit with an inserted address (RFC 5322 §2.1.1).
const maxDSNLine = 500

// validateDSN checks the report templates and the instances' references
// (M3.5 WP-5b).
func validateDSN(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.DSNTemplates) {
		t, tp := c.DSNTemplates[name], Path{"dsn.templates", name}
		validateDSNText(t.Failure, tp.Child("dsn.failure"), fail)
		validateDSNText(t.Delay, tp.Child("dsn.delay"), fail)
	}

	for _, name := range sortedKeys(c.Instances) {
		if ref := c.Instances[name].TemplateRef; ref != "" {
			if _, ok := c.DSNTemplates[string(ref)]; !ok {
				fail(CodeUnknownReference, Path{"core.instances", name, "dsn.template_ref"}, "a dsn.templates entry")
			}
		}
	}
}

// validateRejectPolicy refuses a second entry for the same reason
// (M3.5 WP-6c).
func validateRejectPolicy(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.Instances) {
		seen := map[string]bool{}

		for i, p := range c.Instances[name].RejectPolicy {
			if seen[p.ReplyKey] {
				fail(CodeConflict, Path{"core.instances", name, "smtpd.reject_policy"}.Index(i).Child("smtpd.reply_key"), "one entry per reason")
			}

			seen[p.ReplyKey] = true
		}
	}
}

// footerPlaceholders are the values a reject footer may insert.
var footerPlaceholders = map[string]bool{"session_id": true, "server_name": true, "timestamp_utc": true, "queue_id": true}

// validateRejectFooters refuses a second entry for one key (also a
// second wildcard) and a text that is not one line of printable ASCII
// with known placeholders (M3.5 WP-6c2).
func validateRejectFooters(c *Config, fail func(Code, Path, string, ...Source)) {
	for _, name := range sortedKeys(c.Instances) {
		seen := map[string]bool{}

		for i, f := range c.Instances[name].RejectFooters {
			p := Path{"core.instances", name, "smtpd.reject_footers"}.Index(i)
			if seen[f.ReplyKey] {
				fail(CodeConflict, p.Child("smtpd.reply_key"), "one entry per key")
			}

			seen[f.ReplyKey] = true

			switch {
			case !ValidFooterText(f.Text):
				fail(CodeInvalidValue, p.Child("smtpd.text"), "printable ASCII with at most {session_id}, {server_name}, {timestamp_utc} or {queue_id}")
			case strings.Contains(f.Text, "{queue_id}") && f.ReplyKey != "message.denied" && f.ReplyKey != "message.deferred":
				// Only a message cleanup refused had a queue ID; any other
				// refusal could never send the footer.
				fail(CodeConflict, p.Child("smtpd.text"), "{queue_id} with smtpd.reply_key message.denied or message.deferred only")
			}
		}
	}
}

// ValidFooterText reports whether s is a non-empty line of printable
// ASCII whose braces enclose only known placeholders.
func ValidFooterText(s string) bool {
	if strings.TrimSpace(s) == "" {
		return false
	}

	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}

	for rest := s; ; {
		open, closing := strings.IndexByte(rest, '{'), strings.IndexByte(rest, '}')

		switch {
		case open < 0 && closing < 0:
			return true
		case open < 0 || closing < open:
			return false
		}

		end := strings.IndexByte(rest[open:], '}')
		if !footerPlaceholders[rest[open+1:open+end]] {
			return false
		}

		rest = rest[open+end+1:]
	}
}

func validateDSNText(t DSNText, p Path, fail func(Code, Path, string, ...Source)) {
	if t.Subject != "" && !ValidDSNText(t.Subject, true) {
		fail(CodeInvalidValue, p.Child("dsn.subject"), "one line of text with at most {queue_id}")
	}

	if t.Body != "" && !ValidDSNText(t.Body, false) {
		fail(CodeInvalidValue, p.Child("dsn.body"), "text lines of at most 500 octets with {recipient}, {reason}, {status_code} or {queue_id}")
	}
}

// ValidDSNText reports whether s is a valid report subject or body: valid
// UTF-8 without control characters (a body may break lines with LF),
// every brace part of a known placeholder, and a subject that uses only
// report-wide placeholders.
func ValidDSNText(s string, subject bool) bool {
	if !utf8.ValidString(s) {
		return false
	}

	for line := range strings.SplitSeq(s, "\n") {
		if subject && line != s || len(line) > maxDSNLine {
			return false
		}

		if strings.ContainsFunc(line, unicode.IsControl) {
			return false
		}
	}

	for rest := s; ; {
		open := strings.IndexAny(rest, "{}")
		if open < 0 {
			return true
		}

		if rest[open] == '}' {
			return false
		}

		end := strings.IndexByte(rest[open:], '}')
		if end < 0 {
			return false
		}

		wide, ok := dsnPlaceholders[rest[open+1:open+end]]
		if !ok || subject && !wide {
			return false
		}

		rest = rest[open+end+1:]
	}
}
