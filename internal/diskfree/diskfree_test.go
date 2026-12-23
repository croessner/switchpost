package diskfree

import "testing"

func TestBytes(t *testing.T) {
	if n, err := Bytes(t.TempDir()); err != nil || n <= 0 {
		t.Errorf("%d %v", n, err)
	}

	if _, err := Bytes("/does/not/exist"); err == nil {
		t.Error("no such directory")
	}
}
