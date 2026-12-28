package cli

import (
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/config"
)

func TestOnlyInstance(t *testing.T) {
	for _, tc := range []struct {
		names []string
		want  string
		err   string
	}{
		{nil, "", "no instance"},
		{[]string{"mx"}, "mx", ""},
		{[]string{"mx", "relay"}, "", "--instance is required"},
	} {
		view := config.Config{Instances: map[string]config.Instance{}}
		for _, n := range tc.names {
			view.Instances[n] = config.Instance{}
		}

		got, err := onlyInstance(view)
		if got != tc.want || (err == nil) != (tc.err == "") || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%v: %q, %v", tc.names, got, err)
		}
	}
}
