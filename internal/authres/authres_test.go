package authres

import (
	"reflect"
	"strings"
	"testing"
)

// TestParse reads what common filters write and the forms RFC 8601 allows.
func TestParse(t *testing.T) {
	for in, want := range map[string]struct {
		id      string
		results string
	}{
		"mx.example.test; dkim=pass header.d=example.org header.s=s1 header.b=\"Ab/c+=\"; spf=pass (mx.example.test: domain of a@example.org designates 192.0.2.1 as permitted sender) smtp.mailfrom=a@example.org; dmarc=pass (policy=reject) header.from=example.org": {
			"mx.example.test", `dkim=pass header.d=example.org header.s=s1 header.b="Ab/c+="; spf=pass smtp.mailfrom=a@example.org; dmarc=pass header.from=example.org`},
		"example.com 1; none": {"example.com", ""},
		"example.com; none":   {"example.com", ""},
		"example.com":         {"example.com", ""},
		"\"mx one\" ; SPF=Fail SMTP.MailFrom=x.test":                         {"mx one", "spf=fail smtp.mailfrom=x.test"},
		"a.test;\r\n\tdkim=fail reason=\"bad; signature\" header.i=@b.test;": {"a.test", "dkim=fail header.i=@b.test"},
		"a.test (c (nested) \\) c) 1 ; dkim / 1 = pass policy.x = \"a b\"":   {"a.test", `dkim=pass policy.x="a b"`},
		"a.test; spf=pass smtp (x) . (y) mailfrom (z) = a@b.test":            {"a.test", "spf=pass smtp.mailfrom=a@b.test"},
		"a.test; arc=pass (i=1 spf=pass dkim=pass)":                          {"a.test", "arc=pass"},
	} {
		id, rs, err := Parse(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)

			continue
		}

		var out []string
		for _, r := range rs {
			out = append(out, r.String())
		}

		if got := strings.Join(out, "; "); id != want.id || got != want.results {
			t.Errorf("%q: %q %q", in, id, got)
		}

		// What is written reads the same.
		if _, again, err := Parse(id + "; " + strings.Join(out, "; ")); id == want.id && !strings.Contains(id, " ") && (err != nil || !reflect.DeepEqual(again, rs)) {
			t.Errorf("%q: again %v %v", in, again, err)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for _, in := range []string{
		"", ";", "; dkim=pass", "a.test 2; dkim=pass", "a.test dkim=pass", "a.test; dkim", "a.test; dkim=", "a.test; =pass", "a.test; dkim=pass header.d", "a.test; dkim=pass header.d=",
		"a.test; dkim=pass foo=bar", "a.test; none; dkim=pass", "a.test; dkim=pass; none", "a.test; none; none", "a.test; dkim=pass header.=x", "a.test; dkim=pass .d=x", "a.test; dkim=pass a.b.c=x", "a.test; dkim=pass (open", "a.test; dkim=pass header.d=\"open", "a.test; d/2=pass", "a.test; dk\x01im=pass", "a.test; dkim=pass header.d=\"a\x00b\"",
		"a.test" + strings.Repeat("; dkim=pass", maxResults+1),
	} {
		if id, rs, err := Parse(in); err == nil {
			t.Errorf("%q: %q %v", in, id, rs)
		}
	}
}

func TestAuthservID(t *testing.T) {
	for in, want := range map[string]string{
		"mx.a.test; spf=pass": "mx.a.test", "(c) \"mx a\"; x": "mx a", " mx.a.test 1; none": "mx.a.test", "(open mx.a.test": "", "mx.a.test(c);": "mx.a.test", "\"open": "",
	} {
		if got := AuthservID(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}

	if !SameAuthserv("MX.a.test.", "mx.A.test") || SameAuthserv("", "") || SameAuthserv("a", "b") {
		t.Error("comparison")
	}
}

func FuzzParse(f *testing.F) {
	f.Add("mx.example.test; dkim=pass header.d=example.org; spf=fail (x) smtp.mailfrom=\"a b\"@c")
	f.Fuzz(func(t *testing.T, in string) {
		id, rs, err := Parse(in)
		if err != nil {
			return
		}

		if id != AuthservID(in) {
			t.Fatalf("two authserv-ids: %q %q", id, AuthservID(in))
		}

		var out []string

		for _, r := range rs {
			if strings.ContainsAny(r.String(), "\r\n") {
				t.Fatalf("a line break in %q", r)
			}

			out = append(out, r.String())
		}

		if len(out) == 0 {
			return
		}

		if _, again, err := Parse("a.test; " + strings.Join(out, "; ")); err != nil || !reflect.DeepEqual(again, rs) {
			t.Fatalf("%q reads back as %v %v", out, again, err)
		}
	})
}
