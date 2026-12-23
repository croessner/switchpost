package pgstore

import (
	"os"
	"regexp"
	"strconv"
	"testing"
)

// TestSchemaVersionNamed: the version this binary records is the last one the
// schema's steps name; a step added without it would never reach an existing
// database.
func TestSchemaVersionNamed(t *testing.T) {
	b, err := os.ReadFile("schema.go")
	if err != nil {
		t.Fatal(err)
	}

	last := 0

	for _, m := range regexp.MustCompile(`// Version (\d+)`).FindAllStringSubmatch(string(b), -1) {
		n, _ := strconv.Atoi(m[1])
		last = max(last, n)
	}

	if last != schemaVersion {
		t.Errorf("schemaVersion is %d, the steps end at %d", schemaVersion, last)
	}
}
