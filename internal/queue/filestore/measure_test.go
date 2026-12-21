package filestore

import (
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/queue"
)

// TestMeasurePausedSelect measures what one selection costs while n due
// recipients sit behind a paused route and the only runnable one is the
// last in due order (M2.5). It runs only when
// SWITCHPOST_MEASURE is set; the numbers are local and indicative.
func TestMeasurePausedSelect(t *testing.T) {
	if os.Getenv("SWITCHPOST_MEASURE") == "" {
		t.Skip("SWITCHPOST_MEASURE is not set")
	}

	for _, n := range []int{1000, 10000, 100000} {
		f := newFixture(t)
		_, seed := f.accept("synthetic\r\n", 1)
		tmpl := f.s.st.Jobs[string(seed)]
		delete(f.s.st.Jobs, string(seed))

		for i := range n {
			j := *tmpl
			j.QID = fmt.Sprintf("p%07d", i)
			j.Env.Recipients = []queue.Recipient{{Original: "a@down.test", Effective: "a@down.test", Route: "down"}}

			j.Rcpts = append([]RecipientInfo(nil), tmpl.Rcpts...)
			j.Rcpts[0].Due = tmpl.Rcpts[0].Due.Add(-time.Duration(n-i) * time.Second)
			f.s.st.Jobs[j.QID] = &j
		}

		up := *tmpl
		up.QID = "zup"
		up.Env.Recipients = []queue.Recipient{{Original: "a@up.test", Effective: "a@up.test", Route: "up"}}
		f.s.st.Jobs[up.QID] = &up

		var seen int

		keep := func(c *Candidate) bool {
			seen++

			return c.Route != "down"
		}

		const rounds = 5

		t0 := time.Now()

		for range rounds {
			if got := f.s.Select(16, keep); len(got) != 1 || got[0].Route != "up" {
				t.Fatalf("n=%d: %+v", n, got)
			}
		}

		per := time.Since(t0) / rounds
		t.Logf("paused=%d select=%s groups_examined=%s", n, per, strconv.Itoa(seen/rounds))
	}
}
