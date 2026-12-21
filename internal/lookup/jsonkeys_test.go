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
