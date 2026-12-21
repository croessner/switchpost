package ipc

import (
	"errors"
	"strings"
	"testing"
)

// TestBatch: batches respect the count and the encoded size; an item that
// alone exceeds the size is an error, never dropped.
func TestBatch(t *testing.T) {
	small := make([]string, 120)
	for i := range small {
		small[i] = "x"
	}

	b, err := Batch(small, 50)
	if err != nil || len(b) != 3 || len(b[0]) != 50 || len(b[2]) != 20 {
		t.Fatalf("by count: %d %v", len(b), err)
	}

	big := []string{strings.Repeat("a", 30<<10), strings.Repeat("b", 30<<10), strings.Repeat("c", 30<<10)}

	// Two 30 KiB items exceed BatchBytes (56 KiB): one per batch.
	b, err = Batch(big, 50)
	if err != nil || len(b) != 3 {
		t.Fatalf("by size: %d %v", len(b), err)
	}

	for _, batch := range b {
		n := 0
		for _, s := range batch {
			n += len(s) + 3
		}

		if n > BatchBytes {
			t.Fatalf("batch of %d bytes", n)
		}
	}

	if _, err := Batch([]string{strings.Repeat("z", BatchBytes)}, 50); !errors.Is(err, ErrBatchItem) {
		t.Fatalf("oversize item: %v", err)
	}

	if b, err := Batch([]string(nil), 50); err != nil || len(b) != 0 {
		t.Fatalf("empty: %v %v", b, err)
	}
}
