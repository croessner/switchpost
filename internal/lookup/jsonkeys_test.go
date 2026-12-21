package lookup

import "testing"

// TestUniqueObject: a top-level key named twice, also in another case,
// is refused; nested objects and other values are not inspected.
func TestUniqueObject(t *testing.T) {
	for in, want := range map[string]bool{
		`{"status":"accepted"}`:                               true,
		`{"status":"error","code":"x"}`:                       true,
		`{"a":{"b":1,"b":2}}`:                                 true,
		`{"status":"error","status":"accepted"}`:              false,
		`{"status":"error","Status":"accepted"}`:              false,
		`{"recipient":"a@b","RECIPIENT":"c@d"}`:               false,
		"{\"status\":\"error\",\"\u017ftatus\":\"accepted\"}": false,
		`[]`:         false,
		`{"status":`: false,
		`"x"`:        false,
	} {
		if got := UniqueObject([]byte(in)); got != want {
			t.Errorf("%s: %v", in, got)
		}
	}
}

// TestStrictText: surrogate escapes must pair; an escaped backslash is
// no escape.
func TestStrictText(t *testing.T) {
	for in, want := range map[string]bool{
		`{"a":"x"}`:             true,
		`{"a":"\ud83d\ude00"}`:  true,
		`{"a":"\u00e9\n"}`:      true,
		`{"a":"\\ud800"}`:       true,
		`{"a":"\ud800"}`:        false,
		`\ud800`:                false,
		`{"a":"\ud800x\udc00"}`: false,
		`{"a":"\udc00"}`:        false,
		`{"a":"\ud800x"}`:       false,
		`{"a":"\ud800\n"}`:      false,
		`{"a":"\ud800\u0041"}`:  false,
		`{"a":"\ud800\ud800"}`:  false,
		`{"a":"\u12"}`:          false,
		`{"a":"\u12zz"}`:        false,
		"{\"a\":\"\xff\"}":      false,
	} {
		if got := StrictText([]byte(in)); got != want {
			t.Errorf("%s: %v", in, got)
		}
	}
}
