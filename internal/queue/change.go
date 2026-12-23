package queue

import (
	"slices"
	"time"
)

// ReasonCancelled ends a recipient an operator cancelled (M16.2).
const ReasonCancelled = "admin.cancelled"

// Change is an operator's change of a job's open recipients (M16.2; ARCHITECTURE
// "Delivery slots and overload control"). One under way is never touched: what it
// transfers cannot be recalled, and its result stands.
type Change struct {
	// Cancel ends them without another attempt; Report says whether their
	// sender is told, where a failure owes a report.
	Cancel, Report bool
	// Route moves them to another route. Without it and Cancel they are due now
	// on their own.
	Route string
}

// ChangePlan names the recipients c changes among the wanted ones, all without
// any, by the rules both stores share:
//   - a final recipient and one with a lease stay as they are;
//   - a held one is cancelled, but neither retried nor moved: its hold says so;
//   - one that may have been handed over already is not moved to another route,
//     where nothing would recognize the second copy.
func ChangePlan(all []RecipientInfo, wanted []int, c Change, now time.Time) ([]int, error) {
	if c.Cancel && c.Route != "" || c.Report && !c.Cancel {
		return nil, ErrInvalid
	}

	if len(wanted) == 0 {
		for i := range all {
			wanted = append(wanted, i)
		}
	}

	seen := map[int]bool{}

	var changed []int

	for _, i := range wanted {
		if i < 0 || i >= len(all) || seen[i] {
			return nil, ErrInvalid
		}

		if seen[i] = true; c.applies(all[i], now) {
			changed = append(changed, i)
		}
	}

	slices.Sort(changed)

	return changed, nil
}

func (c Change) applies(r RecipientInfo, now time.Time) bool {
	switch {
	case r.State.Final() || r.State == StateActive:
		return false
	case c.Cancel:
		return true
	case len(r.Locks) > 0:
		return false
	case c.Route != "":
		return r.State != StateUncertain && !r.Doubt
	}

	return r.Due.After(now)
}
