package tlsrpt

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// TestParseRecord (RFC 8460 §3): other TXT records are ignored, exactly
// one TLSRPTv1 record must remain, rua is required and only mailto and
// https URIs count.
func TestParseRecord(t *testing.T) {
	for _, tc := range []struct {
		name    string
		records []string
		want    string
		err     error
	}{
		{"https and mailto", []string{"v=spf1 -all", "v=TLSRPTv1; rua=mailto:r@example.net,https://r.example.net/v1"}, "mailto:r@example.net https://r.example.net/v1", nil},
		{"unknown field ignored", []string{"v=TLSRPTv1;ext=1;rua=https://r.example.net/"}, "https://r.example.net/", nil},
		{"other schemes dropped", []string{"v=TLSRPTv1; rua=http://r.example.net/,https://r.example.net/"}, "https://r.example.net/", nil},
		{"none", []string{"v=spf1 -all"}, "", ErrNoRecord},
		{"two", []string{"v=TLSRPTv1; rua=https://a.example/", "v=TLSRPTv1; rua=https://b.example/"}, "", ErrNotOneRecord},
		{"no rua", []string{"v=TLSRPTv1;"}, "", ErrBadRecord},
		{"only http", []string{"v=TLSRPTv1; rua=http://r.example.net/"}, "", ErrBadRecord},
		{"another version", []string{"v=TLSRPTv10; rua=https://r.example.net/"}, "", ErrNoRecord},
		{"another version beside a record", []string{"v=TLSRPTv10; rua=https://a.example/", "v=TLSRPTv1 ; rua=https://b.example/"}, "https://b.example/", nil},
	} {
		got, err := ParseRecord(tc.records)
		if !errors.Is(err, tc.err) {
			t.Errorf("%s: error %v, want %v", tc.name, err, tc.err)

			continue
		}

		var s []string
		for _, u := range got {
			s = append(s, u.String())
		}

		if strings.Join(s, " ") != tc.want {
			t.Errorf("%s: %v, want %s", tc.name, s, tc.want)
		}
	}
}

// TestBuildReport (RFC 8460 §4): the date range is the UTC day, mx-host
// is the pattern list for sts and the exchanger name for tlsa, the
// policies come in a stable order, failure-details is always present and
// merged increments of one policy add up.
func TestBuildReport(t *testing.T) {
	sts := Policy{Type: PolicySTS, Domain: "Example.NET", Strings: []string{"version: STSv1"}, MXHost: []string{"*.example.net"}}
	tlsa := Policy{Type: PolicyTLSA, Domain: "example.net", Strings: []string{"3 1 1 AB"}, MXHost: []string{"mx1.example.net"}}
	m := map[string]*PolicyCount{}

	Merge(m, PolicyCount{Policy: tlsa, Success: 1})
	Merge(m, PolicyCount{Policy: sts, Success: 2, Failure: 1, Details: []FailureDetail{{Result: STSPolicyInvalid, Count: 1}}})
	Merge(m, PolicyCount{Policy: sts, Failure: 2, Details: []FailureDetail{{Result: STSPolicyInvalid, Count: 2}}})

	r := BuildReport("Org", "r@example.org", "id-1", time.Date(2026, 12, 18, 13, 0, 0, 0, time.FixedZone("x", 3600)), m)

	gz, err := r.Gzip()
	if err != nil {
		t.Fatal(err)
	}

	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}

	raw, _ := io.ReadAll(zr)

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	dr := doc["date-range"].(map[string]any)
	if dr["start-datetime"] != "2026-12-18T00:00:00Z" || dr["end-datetime"] != "2026-12-18T23:59:59Z" {
		t.Fatalf("date range %v", dr)
	}

	ps := doc["policies"].([]any)
	if len(ps) != 2 {
		t.Fatalf("policies %v", ps)
	}

	first, second := ps[0].(map[string]any), ps[1].(map[string]any)
	if _, ok := first["policy"].(map[string]any)["mx-host"].([]any); !ok {
		t.Errorf("sts mx-host not a list: %v", first["policy"])
	}

	if second["policy"].(map[string]any)["mx-host"] != "mx1.example.net" || second["failure-details"] == nil {
		t.Errorf("tlsa entry: %v", second)
	}

	sum := first["summary"].(map[string]any)
	det := first["failure-details"].([]any)

	if sum["total-successful-session-count"] != 2.0 || sum["total-failure-session-count"] != 3.0 || len(det) != 1 || det[0].(map[string]any)["failed-session-count"] != 3.0 {
		t.Errorf("merged sts entry: %v", first)
	}

	if got := FileName("example.org", "example.net", time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC), ""); got != "example.org!example.net!1797552000!1797638399.json.gz" {
		t.Errorf("file name %s", got)
	}
}
