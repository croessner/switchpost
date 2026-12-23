package service

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/internal/queue"
)

// TestRevision: a one-to-one forward of mail nobody submitted, on an
// onward route, is revised with the forwarder-owned reverse-path at the
// received recipient's domain; everything else is not (M3.5 WP-7c4b).
func TestRevision(t *testing.T) {
	svc := &Service{cfg: Config{ForwardReturn: "fwd", FinalRoutes: map[string]bool{"local": true}}}
	via := func(o int, a string) []queue.Via { return []queue.Via{{Origin: o, Address: a}} }
	job := func(edit func(*queue.Envelope)) queue.Job {
		e := queue.Envelope{From: "a@origin.test", Recipients: []queue.Recipient{
			{Effective: "local@here.test", Via: via(0, "local@here.test")},
			{Effective: "bob@far.test", Via: via(1, "Team@Forwarder.TEST")},
		}}
		if edit != nil {
			edit(&e)
		}

		return queue.Job{Env: e}
	}
	cand := func() queue.Candidate {
		return queue.Candidate{Route: "relay", Rcpts: []int{0, 1}, Addrs: []string{"local@here.test", "bob@far.test"}, Bound: []string{"", "e"}}
	}

	c := cand()

	r := svc.revision(svc.live(), job(nil), &c)
	if r == nil || r.MailFrom != "fwd@forwarder.test" || r.Domain != "forwarder.test" || r.InFrom != "a@origin.test" ||
		!slices.Equal(r.InRcpts, []string{"Team@Forwarder.TEST"}) {
		t.Fatalf("revision %+v", r)
	}

	if !slices.Equal(c.Rcpts, []int{1}) || !slices.Equal(c.Addrs, []string{"bob@far.test"}) || !slices.Equal(c.Bound, []string{"e"}) {
		t.Fatalf("candidate %+v", c)
	}

	for name, tc := range map[string]struct {
		svc  *Service
		job  queue.Job
		cand func(*queue.Candidate)
	}{
		"disabled":     {&Service{}, job(nil), nil},
		"submitted":    {svc, job(func(e *queue.Envelope) { e.Account = "acct" }), nil},
		"report":       {svc, job(func(e *queue.Envelope) { e.Report = &queue.ReportOf{QueueID: "Q"} }), nil},
		"null sender":  {svc, job(func(e *queue.Envelope) { e.From = "" }), nil},
		"prepared":     {svc, job(func(e *queue.Envelope) { e.Prepared = true }), nil},
		"final route":  {svc, job(nil), func(c *queue.Candidate) { c.Route = "local" }},
		"hidden":       {svc, job(nil), func(c *queue.Candidate) { c.Hidden = true }},
		"not replaced": {svc, job(func(e *queue.Envelope) { e.Recipients[1].Effective = "Team@forwarder.test" }), nil},
		"other lease":  {svc, job(nil), func(c *queue.Candidate) { c.Rcpts, c.Addrs, c.Bound = c.Rcpts[:1], c.Addrs[:1], c.Bound[:1] }},
		"too long": {svc, job(func(e *queue.Envelope) {
			e.Recipients[1].Via[0].Address = strings.Repeat("x", 250) + "@forwarder.test"
		}), nil},
		"forwarded twice": {svc, job(func(e *queue.Envelope) {
			e.Recipients = append(e.Recipients, queue.Recipient{Effective: "carol@far.test", Route: "relay", Via: via(2, "pat@forwarder.test")})
		}), func(c *queue.Candidate) {
			c.Rcpts, c.Addrs, c.Bound = append(c.Rcpts, 2), append(c.Addrs, "carol@far.test"), append(c.Bound, "")
		}},
		"address literal": {svc, job(func(e *queue.Envelope) { e.Recipients[1].Via[0].Address = "team@[192.0.2.1]" }), nil},
		"utf-8 sender":    {svc, job(func(e *queue.Envelope) { e.From = "jöra@origin.test" }), nil},
		"utf-8 received":  {svc, job(func(e *queue.Envelope) { e.Recipients[1].Via[0].Address = "tëam@forwarder.test" }), nil},
		"fan-out": {svc, job(func(e *queue.Envelope) {
			e.Recipients = append(e.Recipients, queue.Recipient{Effective: "carol@far.test", Via: via(1, "Team@Forwarder.TEST")})
		}), nil},
		"two paths": {svc, job(func(e *queue.Envelope) {
			e.Recipients[1].Via = append(e.Recipients[1].Via, queue.Via{Origin: 0, Address: "x@here.test"})
		}), nil},
		"automatic": {svc, job(func(e *queue.Envelope) { e.Recipients[1].Via[0].Origin = queue.NoOrigin }), nil},
		"no domain": {svc, job(func(e *queue.Envelope) { e.Recipients[1].Via[0].Address = "team@" }), nil},
	} {
		c := cand()
		if tc.cand != nil {
			tc.cand(&c)
		}

		n := len(c.Rcpts)
		if r := tc.svc.revision(svc.live(), tc.job, &c); r != nil || len(c.Rcpts) != n {
			t.Errorf("%s: %+v, %+v", name, r, c)
		}
	}
}

// TestRevisionCase: a rewrite of the local part's case is a forward; one
// of the domain's case is not.
// TestRevisionHiddenTwin: a hidden path of the same received RCPT on
// the same recipient keeps the forward one-to-one.
func TestRevisionHiddenTwin(t *testing.T) {
	svc := &Service{cfg: Config{ForwardReturn: "fwd"}}
	j := queue.Job{Env: queue.Envelope{From: "a@origin.test", Recipients: []queue.Recipient{
		{Effective: "bob@far.test", Via: []queue.Via{{Origin: 0, Address: "team@forwarder.test"}, {Origin: 0, Address: "team@forwarder.test", Hidden: true}}},
	}}}
	c := queue.Candidate{Route: "relay", Rcpts: []int{0}, Addrs: []string{"bob@far.test"}}

	if r := svc.revision(svc.live(), j, &c); r == nil || r.Plan != nil {
		t.Fatalf("revision %+v", r)
	}
}

func TestRevisionCase(t *testing.T) {
	svc := &Service{cfg: Config{ForwardReturn: "fwd"}}
	j := queue.Job{Env: queue.Envelope{From: "a@origin.test", Recipients: []queue.Recipient{
		{Effective: "team@forwarder.test", Via: []queue.Via{{Origin: 0, Address: "Team@forwarder.test"}}},
	}}}
	c := queue.Candidate{Route: "relay", Rcpts: []int{0}, Addrs: []string{"team@forwarder.test"}}

	if r := svc.revision(svc.live(), j, &c); r == nil {
		t.Fatal("local-part rewrite not revised")
	}
}

// TestRevisionFinalSibling: a second forward the message makes on a
// final route is no second revised copy.
func TestRevisionFinalSibling(t *testing.T) {
	svc := &Service{cfg: Config{ForwardReturn: "fwd", FinalRoutes: map[string]bool{"local": true}}}
	j := queue.Job{Env: queue.Envelope{From: "a@origin.test", Recipients: []queue.Recipient{
		{Effective: "x@here.test", Route: "local", Via: []queue.Via{{Origin: 0, Address: "alias@here.test"}}},
		{Effective: "bob@far.test", Route: "relay", Via: []queue.Via{{Origin: 1, Address: "team@forwarder.test"}}},
	}}}
	c := queue.Candidate{Route: "relay", Rcpts: []int{1}, Addrs: []string{"bob@far.test"}}

	if r := svc.revision(svc.live(), j, &c); r == nil || r.Domain != "forwarder.test" {
		t.Fatalf("revision %+v", r)
	}
}

// TestRevisable: the daemon takes ASCII paths within the length limit
// under a domain name.
func TestRevisable(t *testing.T) {
	ok := queuewire.Revision{MailFrom: "f@x.test", Domain: "x.test", InFrom: "a@o.test", InRcpts: []string{"t@x.test"}}
	long := fmt.Sprintf("%0255d", 0)

	for name, edit := range map[string]func(*queuewire.Revision){
		"long reverse-path": func(r *queuewire.Revision) { r.MailFrom = long },
		"long sender":       func(r *queuewire.Revision) { r.InFrom = long },
		"literal":           func(r *queuewire.Revision) { r.Domain = "[192.0.2.1]" },
		"space":             func(r *queuewire.Revision) { r.InFrom = "a b@o.test" },
		"no local part":     func(r *queuewire.Revision) { r.InRcpts = []string{"@x.test"} },
	} {
		r := ok
		edit(&r)

		if revisable(&r) {
			t.Errorf("%s revisable", name)
		}
	}

	if r := ok; !revisable(&r) {
		t.Fatal("plain revision refused")
	}

	if r := ok; func() bool { r.InFrom = long[:247] + "@o.test"; return !revisable(&r) }() {
		t.Fatal("254 octets refused")
	}
}

// TestRevisionBatch: with the batch route each forwarded copy of a
// fan-out carries the complete copy set, local copies with the received
// reverse-path, and its own ID (M3.5 WP-7c4c).
func TestRevisionBatch(t *testing.T) {
	svc := &Service{cfg: Config{ForwardReturn: "fwd", ForwardBatch: true, FinalRoutes: map[string]bool{"local": true}}}
	via := func(o int, a string) []queue.Via { return []queue.Via{{Origin: o, Address: a}} }
	env := func() queue.Envelope {
		return queue.Envelope{From: "a@origin.test", Recipients: []queue.Recipient{
			{Effective: "box@forwarder.test", Route: "local", Via: via(0, "team@forwarder.test")},
			{Effective: "bob@far.test", Route: "relay", Via: via(0, "team@forwarder.test")},
			{Effective: "carol@far.test", Route: "relay", Via: via(1, "Pat@Other.TEST")},
		}}
	}
	cand := func() queue.Candidate {
		return queue.Candidate{Route: "relay", Rcpts: []int{1, 2}, Addrs: []string{"bob@far.test", "carol@far.test"}}
	}

	c := cand()

	r := svc.revision(svc.live(), queue.Job{Env: env()}, &c)
	if r == nil || r.Self != "r1" || r.MailFrom != "fwd@forwarder.test" || r.Domain != "forwarder.test" || r.InFrom != "a@origin.test" ||
		!slices.Equal(r.InRcpts, []string{"team@forwarder.test", "Pat@Other.TEST"}) || !slices.Equal(c.Rcpts, []int{1}) {
		t.Fatalf("revision %+v, candidate %+v", r, c)
	}

	want := []queuewire.PlanCopy{
		{ID: "r0", Local: true, Rcpt: "box@forwarder.test"},
		{ID: "r1", MailFrom: "fwd@forwarder.test", Rcpt: "bob@far.test", Domain: "forwarder.test"},
		{ID: "r2", MailFrom: "fwd@other.test", Rcpt: "carol@far.test", Domain: "other.test"},
	}
	if !slices.Equal(r.Plan, want) {
		t.Fatalf("plan %+v", r.Plan)
	}

	for name, edit := range map[string]func(*queue.Envelope){
		"automatic copy": func(e *queue.Envelope) {
			e.Recipients = append(e.Recipients, queue.Recipient{Effective: "bcc@here.test", Route: "relay", Via: []queue.Via{{Origin: queue.NoOrigin, Address: "bcc@here.test"}}})
		},
		"onward unchanged": func(e *queue.Envelope) { e.Recipients[2].Effective = "Pat@other.test" },
		"utf-8 local":      func(e *queue.Envelope) { e.Recipients[0].Effective = "bóx@forwarder.test" },
		"utf-8 merged path": func(e *queue.Envelope) {
			e.Recipients[0].Via = append(e.Recipients[0].Via, queue.Via{Origin: 5, Address: "bóx@forwarder.test"})
		},
		"literal": func(e *queue.Envelope) { e.Recipients[2].Via[0].Address = "pat@[192.0.2.1]" },
		"too many": func(e *queue.Envelope) {
			for range 30 {
				e.Recipients = append(e.Recipients, e.Recipients[0])
			}
		},
	} {
		e := env()
		edit(&e)

		c := cand()
		if r := svc.revision(svc.live(), queue.Job{Env: e}, &c); r != nil || len(c.Rcpts) != 2 {
			t.Errorf("%s: %+v", name, r)
		}
	}

	checkBatchLimits(t, svc, env, cand)
}

// checkBatchLimits: without the batch route a fan-out leaves unrevised;
// 32 copies are taken.
func checkBatchLimits(t *testing.T, svc *Service, env func() queue.Envelope, cand func() queue.Candidate) {
	t.Helper()

	// Without the batch route a fan-out leaves unrevised.
	c := cand()

	plain := &Service{cfg: Config{ForwardReturn: "fwd", FinalRoutes: map[string]bool{"local": true}}}
	if r := plain.revision(plain.live(), queue.Job{Env: env()}, &c); r != nil {
		t.Fatalf("no batch route: %+v", r)
	}

	// 32 copies are taken.
	e := env()
	for range 29 {
		e.Recipients = append(e.Recipients, e.Recipients[0])
	}

	if c := cand(); svc.revision(svc.live(), queue.Job{Env: e}, &c) == nil {
		t.Fatal("32 copies refused")
	}
}

// TestRevisionBatchMerged: a local copy that merges two received paths
// stays in the plan.
func TestRevisionBatchMerged(t *testing.T) {
	svc := &Service{cfg: Config{ForwardReturn: "fwd", ForwardBatch: true, FinalRoutes: map[string]bool{"local": true}}}
	j := queue.Job{Env: queue.Envelope{From: "a@origin.test", Recipients: []queue.Recipient{
		{Effective: "box@forwarder.test", Route: "local", Via: []queue.Via{{Origin: 0, Address: "team@forwarder.test"}, {Origin: 1, Address: "box@forwarder.test"}}},
		{Effective: "bob@far.test", Route: "relay", Via: []queue.Via{{Origin: 0, Address: "team@forwarder.test"}}},
	}}}
	c := queue.Candidate{Route: "relay", Rcpts: []int{1}, Addrs: []string{"bob@far.test"}}

	if r := svc.revision(svc.live(), j, &c); r == nil || len(r.Plan) != 2 || !slices.Equal(r.InRcpts, []string{"team@forwarder.test", "box@forwarder.test"}) {
		t.Fatalf("revision %+v", r)
	}
}

// TestFitsFrame: a revision over its share of the lease frame is
// refused; escaped octets count as written.
func TestFitsFrame(t *testing.T) {
	rev := &queuewire.Revision{MailFrom: "f@x.test", Domain: "x.test", InFrom: "a@o.test", InRcpts: []string{"t@x.test"}}
	if !fitsFrame(rev) {
		t.Fatal("small revision refused")
	}

	rev.Plan = []queuewire.PlanCopy{{ID: "r0", Rcpt: strings.Repeat(`\`, maxRevisionBytes/2) + "@x.test"}}
	if fitsFrame(rev) {
		t.Fatal("escaped revision over the bound fits")
	}
}

// TestAliasReturn (M12.5): every forwarded copy gets the return address at
// its received domain, alone in its lease, submitted mail included; what
// hides no destination, or has no originator to hide it from, keeps its
// reverse-path.
func TestAliasReturn(t *testing.T) {
	svc := &Service{cfg: Config{AliasReturn: "back", FinalRoutes: map[string]bool{"local": true}, SRSModes: map[string]string{"srs": "redirect"}}}
	via := func(as ...string) (out []queue.Via) {
		for i, a := range as {
			v := queue.Via{Origin: i, Address: a, Rule: "alias"}
			if strings.EqualFold(a, "bob@far.test") || strings.HasPrefix(a, "plain") {
				v.Rule = ""
			}

			out = append(out, v)
		}

		return out
	}

	for name, tc := range map[string]struct {
		vias []queue.Via
		edit func(*queue.Envelope)
		cand func(*queue.Candidate)
		want string
	}{
		"a forward":             {via("Team@Here.test"), nil, nil, "back@here.test"},
		"submitted":             {via("team@here.test"), func(e *queue.Envelope) { e.Account = "acct" }, nil, "back@here.test"},
		"two aliases":           {via("team@here.test", "all@here.test"), nil, nil, "back@here.test"},
		"addressed as well":     {via("team@here.test", "bob@far.test"), nil, nil, ""},
		"no forward":            {via("bob@FAR.test"), nil, nil, ""},
		"a null reverse-path":   {via("team@here.test"), func(e *queue.Envelope) { e.From = "" }, nil, "<>"},
		"a canonical rewrite":   {[]queue.Via{{Address: "old@external.test", Rule: "canonical"}}, nil, nil, ""},
		"the postmaster":        {[]queue.Via{{Address: "postmaster", Rule: "postmaster"}}, nil, nil, ""},
		"canonical, then alias": {[]queue.Via{{Address: "old@external.test", Rule: "alias", Path: []string{"team@Here.test"}}}, nil, nil, "back@here.test"},
		"an added alias":        {[]queue.Via{{Origin: queue.NoOrigin, Address: "team@here.test", Rule: "edit", Expanded: true}}, nil, nil, "back@here.test"},
		"an added address":      {[]queue.Via{{Origin: queue.NoOrigin, Address: "team@here.test", Rule: "edit"}}, nil, nil, ""},
		"a report":              {via("team@here.test"), func(e *queue.Envelope) { e.Report = &queue.ReportOf{QueueID: "Q"} }, nil, ""},
		"prepared by srsmail":   {via("team@here.test"), func(e *queue.Envelope) { e.Prepared = true }, nil, ""},
		"an automatic copy":     {via("team@here.test"), nil, func(c *queue.Candidate) { c.Hidden = true }, ""},
		"a mailbox":             {via("team@here.test"), nil, func(c *queue.Candidate) { c.Route = "local" }, ""},
		"on an srsmail route":   {via("team@here.test"), nil, func(c *queue.Candidate) { c.Route = "srs" }, ""},
		"without any path left": {nil, nil, nil, ""},
	} {
		e := queue.Envelope{From: "a@origin.test", Recipients: []queue.Recipient{
			{Effective: "plain@far.test", Via: via("plain@far.test")}, {Effective: "bob@far.test", Via: tc.vias},
		}}
		if tc.edit != nil {
			tc.edit(&e)
		}

		c := queue.Candidate{Route: "relay", Rcpts: []int{0, 1}, Addrs: []string{"plain@far.test", "bob@far.test"}}
		if tc.cand != nil {
			tc.cand(&c)
		}

		rcpts := []int{0, 1}
		if tc.want != "" {
			rcpts = []int{1}
		}

		if got := svc.aliasReturn(svc.live(), queue.Job{Env: e}, &c); got != tc.want || !slices.Equal(c.Rcpts, rcpts) {
			t.Errorf("%s: %q for %v", name, got, c.Rcpts)
		}
	}

	if got := (&Service{}).aliasReturn(&Live{}, queue.Job{Env: queue.Envelope{From: "a@b.test"}}, &queue.Candidate{}); got != "" {
		t.Errorf("switched off: %q", got)
	}
}
