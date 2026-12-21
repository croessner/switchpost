package queuewire

import "testing"

// TestValidReportOfReturn (M4.4 WP-3c): a report link names one of the
// known return modes, or none from an older queue.
func TestValidReportOfReturn(t *testing.T) {
	for ret, want := range map[string]bool{"": true, "full": true, "headers": true, "none": true, "FULL": false, "body": false} {
		if got := ValidReportOf(&ReportOf{QueueID: "q1", Recipients: []int{0}, Return: ret}); got != want {
			t.Errorf("%q: %v", ret, got)
		}
	}
}
