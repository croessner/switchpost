package dnsres

import (
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func record(t dnsmessage.Type, ttl uint32, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Type: t, TTL: ttl}, Body: body}
}

// TestCache (M12.3): an answer lives as long as its shortest record, a
// missing one as its SOA says, within the bounds; failures, bogus answers
// and answers without a lifetime are asked again; the finding stays with the
// answer.
func TestCache(t *testing.T) {
	now := time.Now()
	c := newCache(100, time.Hour)
	c.now = func() time.Time { return now }

	mx := func(ttl uint32) dnsmessage.Resource {
		return record(dnsmessage.TypeMX, ttl, &dnsmessage.MXResource{})
	}
	soa := func(ttl, least uint32) []dnsmessage.Resource {
		return []dnsmessage.Resource{record(dnsmessage.TypeSOA, ttl, &dnsmessage.SOAResource{MinTTL: least})}
	}
	cname := record(dnsmessage.TypeCNAME, 50, &dnsmessage.CNAMEResource{})

	for name, tc := range map[string]struct {
		a     Answer
		lives time.Duration
	}{
		"records":           {Answer{Status: Secure, Answers: []dnsmessage.Resource{mx(300), mx(200)}}, 200 * time.Second},
		"alias":             {Answer{Status: Secure, Answers: []dnsmessage.Resource{cname, mx(200)}}, 50 * time.Second},
		"beyond the bound":  {Answer{Status: Insecure, Answers: []dnsmessage.Resource{mx(1 << 20)}}, time.Hour},
		"no name":           {Answer{Status: Secure, RCode: dnsmessage.RCodeNameError, Authority: soa(600, 60)}, time.Minute},
		"no record":         {Answer{Status: Secure, Authority: soa(30, 600)}, 30 * time.Second},
		"alias to nothing":  {Answer{Status: Secure, Answers: []dnsmessage.Resource{cname}, Authority: soa(600, 600)}, 50 * time.Second},
		"negative bound":    {Answer{Status: Secure, Authority: soa(1<<20, 1<<20)}, negativeTTL},
		"no SOA":            {Answer{Status: Secure}, 0},
		"zero":              {Answer{Status: Secure, Answers: []dnsmessage.Resource{mx(0)}}, 0},
		"highest bit":       {Answer{Status: Secure, Answers: []dnsmessage.Resource{mx(1 << 31)}}, 0},
		"bogus":             {Answer{Status: Bogus, Answers: []dnsmessage.Resource{mx(300)}}, 0},
		"indeterminate one": {Answer{Answers: []dnsmessage.Resource{mx(300)}}, 0},
	} {
		start := now

		c.put("Name.Test", dnsmessage.TypeMX, tc.a)

		if tc.lives > 0 {
			now = start.Add(tc.lives - time.Second)

			if a, ok := c.get("name.test.", dnsmessage.TypeMX); !ok || a.Status != tc.a.Status {
				t.Errorf("%s: gone before its end", name)
			}
		}

		if _, ok := c.get("name.test", dnsmessage.TypeA); ok {
			t.Errorf("%s: another type hits", name)
		}

		now = start.Add(tc.lives)

		if _, ok := c.get("name.test", dnsmessage.TypeMX); ok {
			t.Errorf("%s: outlives %v", name, tc.lives)
		}
	}

	small := newCache(3, time.Hour)
	for i := range 50 {
		small.put(strconv.Itoa(i)+".test", dnsmessage.TypeMX, Answer{Status: Secure, Answers: []dnsmessage.Resource{mx(300)}})
	}

	if _, ok := small.get("49.test", dnsmessage.TypeMX); !ok || len(small.entries) != 3 {
		t.Errorf("%d entries", len(small.entries))
	}

	if newCache(0, time.Hour) != nil {
		t.Error("a cache without entries")
	}

	var off *cache

	off.put("a.test", dnsmessage.TypeMX, Answer{})

	if _, ok := off.get("a.test", dnsmessage.TypeMX); ok {
		t.Error("a cache that is off answers")
	}
}
