package mtasts

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// TestParse (M3.4 WP-4): RFC 8461 §3.2 documents, LF or CRLF, unknown
// keys ignored; a missing field, a bad mode or max_age and a version that
// is not first are refused.
func TestParse(t *testing.T) {
	good := "version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net.\r\nmax_age: 604800\r\nextra: x\r\n"

	p, err := Parse([]byte(good))
	if err != nil || p.Mode != ModeEnforce || len(p.MX) != 2 || p.MX[1] != "*.example.net" || p.MaxAge != 7*24*time.Hour {
		t.Fatalf("%+v %v", p, err)
	}

	if p, err := Parse([]byte("version: STSv1\nmode: none\nmax_age: 0\n")); err != nil || p.Mode != ModeNone {
		t.Fatalf("none: %+v %v", p, err)
	}

	// A repeated field keeps its first value.
	if p, err := Parse([]byte("version: STSv1\nmode: enforce\nmode: none\nmx: a.test\nmax_age: 100\nmax_age: 5\nversion: STSv1\n")); err != nil || p.Mode != ModeEnforce || p.MaxAge != 100*time.Second {
		t.Fatalf("duplicates: %+v %v", p, err)
	}

	for name, body := range map[string]string{
		"no version":      "mode: enforce\nmx: a\nmax_age: 1\n",
		"version later":   "mode: enforce\nversion: STSv1\nmx: a\nmax_age: 1\n",
		"wrong version":   "version: STSv2\nmode: enforce\nmx: a\nmax_age: 1\n",
		"bad mode":        "version: STSv1\nmode: strict\nmx: a\nmax_age: 1\n",
		"no mx":           "version: STSv1\nmode: enforce\nmax_age: 1\n",
		"no max_age":      "version: STSv1\nmode: testing\nmx: a\n",
		"max_age too big": "version: STSv1\nmode: testing\nmx: a\nmax_age: 31557601\n",
		"negative age":    "version: STSv1\nmode: testing\nmx: a\nmax_age: -1\n",
		"no colon":        "version: STSv1\nmode testing\n",
		"bare wildcard":   "version: STSv1\nmode: enforce\nmx: *\nmax_age: 1\n",
		"double wildcard": "version: STSv1\nmode: enforce\nmx: *.*.test\nmax_age: 1\n",
		"empty mx":        "version: STSv1\nmode: enforce\nmx:\nmax_age: 1\n",
		"wildcard on tld": "version: STSv1\nmode: enforce\nmx: *.test\nmax_age: 1\n",
	} {
		if _, err := Parse([]byte(body)); !errors.Is(err, ErrPolicy) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestDiscoveryAndMatch (M3.4 WP-4): exactly one v=STSv1 record with a
// valid id; wildcards stand for one leftmost label (RFC 8461 §§3.1, 4.1).
func TestDiscoveryAndMatch(t *testing.T) {
	for _, tc := range []struct {
		records []string
		id      string
		ok      bool
	}{
		{[]string{"v=STSv1; id=20261219T01;"}, "20261219T01", true},
		{[]string{"v=spf1 -all", "v=STSv1;id=abc"}, "abc", true},
		{[]string{"v=STSv1; id=a", "v=STSv1; id=b"}, "", false},
		{[]string{"v=STSv1; id=bad-id"}, "", false},
		{[]string{"v=STSv1;"}, "", false},
		{nil, "", false},
	} {
		if id, ok := DiscoveryID(tc.records); id != tc.id || ok != tc.ok {
			t.Errorf("%v: %q %t", tc.records, id, ok)
		}
	}

	for _, tc := range []struct {
		pattern, host string
		want          bool
	}{
		{"mail.example.com", "MAIL.example.com.", true},
		{"*.example.com", "mx1.example.com", true},
		{"*.example.com", "a.b.example.com", false},
		{"*.example.com", "example.com", false},
		{"mail.example.com", "mx.example.com", false},
	} {
		if got := Matches(tc.pattern, tc.host); got != tc.want {
			t.Errorf("%s %s: %t", tc.pattern, tc.host, got)
		}
	}
}

// TestFetch (M3.4 WP-4): a 200 text/plain policy is read; a redirect,
// another status, another content type and an oversized body fail.
func TestFetch(t *testing.T) {
	policy := "version: STSv1\nmode: testing\nmx: mx.example.test\nmax_age: 86400\n"

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "mta-sts.good.test":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte(policy))
		case "mta-sts.moved.test":
			http.Redirect(w, r, "https://mta-sts.good.test"+wellKnown, http.StatusFound)
		case "mta-sts.html.test":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(policy))
		case "mta-sts.big.test":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(make([]byte, maxBody+1))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := srv.Client()
	target, _ := url.Parse(srv.URL)
	tr := client.Transport.(*http.Transport).Clone() //nolint:forcetypeassert // httptest's transport
	tr.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer

		return d.DialContext(ctx, network, target.Host)
	}
	tr.TLSClientConfig.InsecureSkipVerify = true
	client = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	if p, err := Fetch(t.Context(), client, "good.test"); err != nil || p.Mode != ModeTesting {
		t.Fatalf("good: %+v %v", p, err)
	}

	for _, d := range []string{"moved.test", "html.test", "big.test", "missing.test"} {
		if _, err := Fetch(t.Context(), client, d); err == nil {
			t.Errorf("%s fetched", d)
		}
	}
}

type fakeSource struct {
	txt      []string
	txtErr   error
	policy   Policy
	fetchErr error
	fetches  int
}

func (f *fakeSource) DiscoveryRecords(context.Context, string) ([]string, error) {
	return f.txt, f.txtErr
}

func (f *fakeSource) FetchPolicy(context.Context, string) (Policy, error) {
	f.fetches++

	return f.policy, f.fetchErr
}

// TestCache (M3.4 WP-4, ARCHITECTURE acceptance 3): the first lookup
// fetches; the same id reuses; a new id with the HTTPS host offline keeps
// the old policy until max_age; after expiry nothing applies; a valid
// successor replaces it; a DNS failure keeps the cached policy.
func TestCache(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	src := &fakeSource{txt: []string{"v=STSv1; id=one"}, policy: Policy{Mode: ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: time.Hour}}
	c := &Cache{Source: src, Now: func() time.Time { return now }}

	step := func(name string, wantFound bool, wantID string, wantFetches int) {
		t.Helper()

		r := c.Lookup(t.Context(), "Example.test")
		if r.Found != wantFound || (wantFound && r.Policy.ID != wantID) || src.fetches != wantFetches {
			t.Fatalf("%s: %+v fetches %d", name, r, src.fetches)
		}
	}

	step("first", true, "one", 1)
	step("same id", true, "one", 1)

	src.txt, src.fetchErr = []string{"v=STSv1; id=two"}, errors.New("offline")

	step("new id offline", true, "one", 2)

	src.txt, src.txtErr = nil, errors.New("timeout")

	step("dns failure", true, "one", 2)

	now = now.Add(61 * time.Minute)
	src.txtErr = nil
	src.txt = []string{"v=STSv1; id=two"}

	step("expired, still offline", false, "", 3)

	// A failed fetch is remembered for the backoff.
	step("inside the failure backoff", false, "", 3)

	now = now.Add(6 * time.Minute)
	src.fetchErr = nil
	src.policy.Mode = ModeTesting

	step("successor", true, "two", 4)

	src.txt = nil

	step("record removed, cache valid", true, "two", 4)

	// Past half its lifetime the policy is fetched again under the same
	// id; a failure then keeps it.
	src.txt = []string{"v=STSv1; id=two"}
	now = now.Add(31 * time.Minute)
	src.fetchErr = errors.New("offline")

	step("refresh failed, policy kept", true, "two", 5)
	step("refresh backoff", true, "two", 5)

	now = now.Add(6 * time.Minute)
	src.fetchErr = nil

	step("refreshed", true, "two", 6)
}

// TestCacheBound: a full cache drops expired entries and
// otherwise refuses new domains.
func TestCacheBound(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	src := &fakeSource{txt: []string{"v=STSv1; id=one"}, policy: Policy{Mode: ModeEnforce, MX: []string{"mx.example.test"}, MaxAge: time.Minute}}
	c := &Cache{Source: src, Now: func() time.Time { return now }, MaxEntries: 2}

	for _, d := range []string{"a.test", "b.test", "c.test"} {
		c.Lookup(t.Context(), d)
	}

	if len(c.entries) != 2 {
		t.Fatalf("full cache: %d entries", len(c.entries))
	}

	now = now.Add(2 * time.Minute)

	c.Lookup(t.Context(), "d.test")

	if _, ok := c.entries["d.test"]; !ok || len(c.entries) != 1 {
		t.Fatalf("expired entries kept: %v", c.entries)
	}
}
