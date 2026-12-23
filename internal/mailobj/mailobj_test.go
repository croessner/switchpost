package mailobj

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func all(string) bool { return true }

// clone copies a JSON value, octets included.
func clone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			out[k] = clone(e)
		}

		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = clone(e)
		}

		return out
	}

	return v
}

func equal(a, b any) bool { return reflect.DeepEqual(a, b) }

const mixed = "Received: from x\r\n\tby y\r\nFrom: =?iso-8859-1?q?J=F6rg?= <joerg@example.org>, \"B, C\" <b@example.org>\r\nTo: g: a@example.test, b@example.test;\r\n" +
	"Subject: =?utf-8?b?R3LDvMOfZQ==?=\r\n folded\r\nDate: Wed, 23 Dec 2026 02:00:00 +0100\r\nMessage-ID: <1@example.org>\r\nReferences: <a@x> <b@x>\r\n" +
	"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\npreamble\r\n--outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n\r\n" +
	"--inner\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nGr=FC=DFe =\r\nan alle\r\n\r\n" +
	"--inner\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hallo</p>\r\n--inner--\r\n\r\n--outer  \r\nContent-Type: application/pdf; name=\"a.pdf\"\r\n" +
	"Content-Disposition: attachment; filename=\"b.pdf\"\r\nContent-Transfer-Encoding: base64\r\nContent-ID: <c1@x>\r\n\r\nJVBE\r\nRg==\r\n--outer--\r\nepilogue\r\n"

// TestObject checks the Email object of a message with an alternative and an
// attachment (RFC 8621 §4.1).
func TestObject(t *testing.T) {
	o := Parse([]byte(mixed)).Object(all)

	for k, want := range map[string]string{
		"subject": `"Grüße folded"`, "sentAt": `"2026-12-23T02:00:00+01:00"`, "messageId": `["1@example.org"]`, "references": `["a@x","b@x"]`,
		"inReplyTo": `null`, "from": `[{"email":"joerg@example.org","name":"Jörg"},{"email":"b@example.org","name":"B, C"}]`,
		"to": `[{"email":"a@example.test","name":null},{"email":"b@example.test","name":null}]`, "cc": `null`, "hasAttachment": `true`, "preview": `"Grüße an alle"`,
		"bodyValues": `{"1":{"isEncodingProblem":false,"isTruncated":false,"value":"Grüße an alle\n"},"2":{"isEncodingProblem":false,"isTruncated":false,"value":"<p>Hallo</p>"}}`,
	} {
		var b bytes.Buffer

		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		_ = e.Encode(o[k])

		if strings.TrimSpace(b.String()) != want {
			t.Errorf("%s: %s", k, b.String())
		}
	}

	ids := func(list string) string {
		var out []string

		for _, p := range o[list].([]any) {
			id, _ := p.(map[string]any)["partId"].(string)
			out = append(out, id)
		}

		return strings.Join(out, ",")
	}
	if ids("textBody") != "1" || ids("htmlBody") != "2" || ids("attachments") != "3" {
		t.Errorf("lists %s %s %s", ids("textBody"), ids("htmlBody"), ids("attachments"))
	}

	root := o["bodyStructure"].(map[string]any)
	pdf := root["subParts"].([]any)[1].(map[string]any)

	if string(pdf["blob"].([]byte)) != "%PDF" || pdf["name"] != "b.pdf" || pdf["cid"] != "c1@x" || pdf["disposition"] != "attachment" || pdf["size"] != json.Number("4") || root["partId"] != nil {
		t.Errorf("attachment %v", pdf)
	}
}

// change applies edit to the object of raw and builds the message.
func change(t *testing.T, raw string, edit func(o map[string]any)) (string, error) {
	t.Helper()

	m := Parse([]byte(raw))
	before := m.Object(all)
	after := clone(before).(map[string]any)
	edit(after)

	out, err := m.Change(before, after, equal)

	return string(out), err
}

func at(o map[string]any, path ...int) map[string]any {
	p := o["bodyStructure"].(map[string]any)
	for _, i := range path {
		p = p["subParts"].([]any)[i].(map[string]any)
	}

	return p
}

// TestChangeNothing: a message whose object did not change keeps its octets,
// odd ones included.
func TestChangeNothing(t *testing.T) {
	for _, raw := range []string{
		mixed, "Subject : odd name\r\nX: a\r\n\r\nbody\r\n", "Subject: s\r\n\r\n", "Subject: s\nX: bare\n\nbody\n",
		"Content-Type: multipart/mixed; boundary=b\r\n\r\nno parts\r\n", "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nopen\r\n",
	} {
		if out, err := change(t, raw, func(map[string]any) {}); err != nil || out != raw {
			t.Errorf("%q becomes %q %v", raw, out, err)
		}
	}
}

// TestChangeText: a changed text is written in UTF-8, everything else stays
// octet for octet (draft-03 §5.5).
func TestChangeText(t *testing.T) {
	out, err := change(t, mixed, func(o map[string]any) {
		o["bodyValues"].(map[string]any)["1"].(map[string]any)["value"] = "Schöne Grüße\nan alle"
	})
	if err != nil {
		t.Fatal(err)
	}

	want := strings.Replace(mixed, "charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nGr=FC=DFe =\r\nan alle\r\n\r\n--inner",
		"charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nSch=C3=B6ne Gr=C3=BC=C3=9Fe\r\nan alle\r\n--inner", 1)
	if out != want {
		t.Errorf("%s", out)
	}

	// A message that was plain text becomes a MIME message.
	out, err = change(t, "From: a@b.test\r\n\r\nold\r\n", func(o map[string]any) {
		o["bodyValues"].(map[string]any)["1"].(map[string]any)["value"] = "ü"
		o["headers"] = append(o["headers"].([]any), map[string]any{"name": "X-New", "value": " 1"})
	})
	if err != nil || out != "From: a@b.test\r\nX-New: 1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\nMIME-Version: 1.0\r\n\r\n=C3=BC\r\n" {
		t.Errorf("%q %v", out, err)
	}
}

// TestChangeStructure: parts replaced, renamed, removed, added and wrapped.
func TestChangeStructure(t *testing.T) {
	parts := func(o map[string]any, path ...int) []any { return at(o, path...)["subParts"].([]any) }

	for name, tc := range map[string]struct {
		raw  string
		edit func(o map[string]any)
		has  []string
		not  []string
	}{
		"blob": {mixed, func(o map[string]any) { at(o, 1)["blob"] = []byte("removed") }, []string{
			"--outer\r\nContent-Type: application/pdf; name=\"a.pdf\"\r\nContent-Disposition: attachment; filename=\"b.pdf\"", "cmVtb3ZlZA==\r\n--outer--\r\n", "Gr=FC=DFe =\r\nan alle\r\n\r\n--inner"}, []string{"JVBE"}},
		"rename": {mixed, func(o map[string]any) { at(o, 1)["name"] = "naïve.pdf"; at(o, 1)["type"] = "application/octet-stream" }, []string{
			"Content-Type: application/octet-stream; name*=utf-8''na%C3%AFve.pdf\r\n", "filename*=utf-8''na%C3%AFve.pdf", "JVBE\r\nRg==\r\n--outer--"}, []string{"b.pdf"}},
		"remove":  {mixed, func(o map[string]any) { at(o)["subParts"] = parts(o)[:1] }, []string{"preamble\r\n--outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n", "<p>Hallo</p>\r\n--inner--\r\n\r\n--outer--\r\n"}, []string{"pdf"}},
		"reorder": {mixed, func(o map[string]any) { slices.Reverse(parts(o, 0)) }, []string{"--inner\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hallo</p>\r\n--inner\r\nContent-Type: text/plain; charset=iso-8859-1"}, nil},
		"add text": {mixed, func(o map[string]any) {
			o["bodyValues"].(map[string]any)["note"] = map[string]any{"value": "Hinweis"}
			at(o)["subParts"] = append(parts(o), map[string]any{"partId": "note", "type": "text/plain", "disposition": "inline"})
		}, []string{"Rg==\r\n--outer\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Disposition: inline\r\nContent-Transfer-Encoding: 7bit\r\n\r\nHinweis\r\n--outer--\r\n"}, nil},
		"wrap": {"From: a@b.test\r\nContent-Type: text/plain; charset=latin1\r\n\r\ngr\xfcn\r\n", func(o map[string]any) {
			old := at(o)
			root := maps.Clone(old)
			root["type"], root["partId"], root["blob"], root["charset"] = "multipart/mixed", nil, nil, nil
			root["subParts"] = []any{old, map[string]any{"type": "text/html", "blob": []byte("<b>x</b>"), "charset": "utf-8"}}
			o["bodyStructure"] = root
		}, []string{"From: a@b.test\r\nContent-Type: multipart/mixed;\r\n\tboundary=\"=_", "\r\nMIME-Version: 1.0\r\n\r\n--=_", "\r\nContent-Type: text/plain; charset=latin1\r\n\r\ngr\xfcn\r\n", "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nPGI+eDwvYj4=\r\n--=_"}, nil},
	} {
		out, err := change(t, tc.raw, tc.edit)
		if err != nil {
			t.Errorf("%s: %v", name, err)

			continue
		}

		for _, s := range tc.has {
			if !strings.Contains(out, s) {
				t.Errorf("%s lacks %q:\n%s", name, s, out)
			}
		}

		for _, s := range tc.not {
			if strings.Contains(out, s) {
				t.Errorf("%s keeps %q", name, s)
			}
		}

		if m := Parse([]byte(out)); m.wellFormed(m.root) != nil {
			t.Errorf("%s: %v\n%s", name, m.wellFormed(m.root), out)
		}
	}
}

// TestChangeRefused: changes that yield no well-formed message.
func TestChangeRefused(t *testing.T) {
	for name, edit := range map[string]func(o map[string]any){
		"unknown value":    func(o map[string]any) { o["bodyValues"].(map[string]any)["9"] = map[string]any{"value": "x"} },
		"flag":             func(o map[string]any) { o["bodyValues"].(map[string]any)["1"].(map[string]any)["isTruncated"] = true },
		"no content":       func(o map[string]any) { at(o, 1)["partId"] = nil; at(o, 1)["blob"] = nil },
		"root header":      func(o map[string]any) { at(o)["headers"] = []any{} },
		"bad type":         func(o map[string]any) { at(o, 1)["type"] = "x\r\ny/z" },
		"empty multipart":  func(o map[string]any) { at(o, 0)["subParts"] = []any{} },
		"parts below leaf": func(o map[string]any) { at(o, 1)["subParts"] = []any{map[string]any{}} },
		"injected name":    func(o map[string]any) { at(o, 1)["name"] = "a\r\nBcc: x" },
		"injected cid":     func(o map[string]any) { at(o, 1)["cid"] = "a>\r\nBcc: x" },
		"injected header": func(o map[string]any) {
			at(o, 1)["headers"] = []any{map[string]any{"name": "X", "value": " a\r\nBcc: x"}}
		},
		"language":          func(o map[string]any) { at(o, 1)["language"] = []any{"de\r\n"} },
		"size":              func(o map[string]any) { at(o, 1)["size"] = json.Number("7") },
		"multipart as blob": func(o map[string]any) { at(o, 0)["blob"] = []byte("x") },
		"delimiter in text": func(o map[string]any) {
			o["bodyValues"].(map[string]any)["2"].(map[string]any)["value"] = "a\n--inner\nb"
		},
	} {
		if out, err := change(t, mixed, edit); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}

// TestCheckRaw: a whole new message is well formed; what was odd before and
// stayed is not judged.
func TestCheckRaw(t *testing.T) {
	for name, tc := range map[string]struct {
		before, after string
		ok            bool
	}{
		"footer":           {"A: b\r\n\r\nx\r\n", "A: b\r\n\r\nx\r\n-- \r\nfooter\r\n", true},
		"header only":      {"A: b\r\n\r\n\x00odd", "A: b\r\nC: d\r\n\r\n\x00odd", true},
		"no header":        {"A: b\r\n\r\nx\r\n", "x\r\n", false},
		"empty":            {"A: b\r\n\r\nx\r\n", "", false},
		"bare LF":          {"A: b\r\n\r\nx\r\n", "A: b\r\n\r\nx\ny\r\n", false},
		"injected":         {"A: b\r\n\r\nx\r\n", "A: b\r\nB\xc3\xa4: c\r\n\r\nx\r\n", false},
		"long line":        {"A: b\r\n\r\nx\r\n", "A: b\r\n\r\n" + strings.Repeat("x", 999) + "\r\n", false},
		"new 8-bit":        {"A: b\r\n\r\nx\r\n", "A: b\r\n\r\n\xfc\r\n", false},
		"open multipart":   {"A: b\r\n\r\nx\r\n", "A: b\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nx\r\n", false},
		"closed multipart": {"A: b\r\n\r\nx\r\n", "A: b\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nx\r\n--b--\r\n", true},
		"no parts":         {"A: b\r\n\r\nx\r\n", "A: b\r\nContent-Type: multipart/mixed\r\n\r\ny\r\n", false},
	} {
		if err := CheckRaw([]byte(tc.before), []byte(tc.after)); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// FuzzParse: any octets have an object, and an unchanged one builds them
// again; a changed text is what the next scanner reads.
func FuzzParse(f *testing.F) {
	f.Add([]byte(mixed), "x")
	f.Add([]byte("Content-Type: multipart/digest; boundary=\"a b\"\r\n\r\n--a b\r\n\r\nSubject: x\r\n\r\ny\r\n--a b--"), "ü\ny")

	f.Fuzz(func(t *testing.T, raw []byte, value string) {
		m := Parse(raw)
		before := m.Object(all)

		out, err := m.Change(before, clone(before).(map[string]any), equal)
		if err != nil || !bytes.Equal(out, raw) {
			t.Fatalf("%q becomes %q %v", raw, out, err)
		}

		after := clone(before).(map[string]any)

		for id, v := range after["bodyValues"].(map[string]any) {
			if v.(map[string]any)["value"] == value {
				return
			}

			v.(map[string]any)["value"] = value

			out, err := m.Change(before, after, equal)
			if err != nil || value == "" {
				return
			}

			now, _ := Parse(out).Object(all)["bodyValues"].(map[string]any)[id].(map[string]any)
			if got, _ := now["value"].(string); strings.TrimRight(got, "\n") != strings.TrimRight(strings.ReplaceAll(lines.Replace(value), "\r\n", "\n"), "\n") {
				t.Fatalf("part %s of %q: %q instead of %q\n%q", id, raw, got, value, out)
			}

			return
		}
	})
}
