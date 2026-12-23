package queuewire

import (
	"strings"
	"testing"
)

// TestHookData: bounds and shape of what scanners keep, and how two attempts'
// changes join.
func TestHookData(t *testing.T) {
	for in, ok := range map[string]bool{
		"": true, `{"traceId":"a"}`: true, `{"ext":{"org.a":{}}}`: true, `{"ext":{"org.a":1}}`: false, `{"ext":{"":{}}}`: false, `{"more":1}`: false,
		`{"traceId":"a\u0001"}`: false, `{"traceId":"` + strings.Repeat("x", 129) + `"}`: false, `{} {}`: false,
		`{"ext":{"org.a":{"v":"` + strings.Repeat("x", MaxHookData) + `"}}}`: false,
	} {
		if _, err := DecodeHookData(in); (err == nil) != ok {
			t.Errorf("%.60s: %v", in, err)
		}
	}

	for _, tc := range [][3]string{
		{"", `{"traceId":"a","ext":{"o":{"n":1}}}`, `{"traceId":"a","ext":{"o":{"n":1}}}`},
		{`{"traceId":"a"}`, `{"traceId":"b"}`, `{"traceId":"a"}`},
		{`{"ext":{"o":{"n":1},"p":{}}}`, `{"ext":{"o":null}}`, `{"ext":{"p":{}}}`},
		{`{"ext":{"o":{}}}`, `{"ext":{"o":null}}`, ""},
	} {
		if got, err := MergeHookData(tc[0], tc[1]); err != nil || got != tc[2] {
			t.Errorf("%s with %s: %s %v", tc[0], tc[1], got, err)
		}
	}
}
