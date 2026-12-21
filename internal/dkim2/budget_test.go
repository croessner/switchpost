package dkim2

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestBudget: acquire waits for room and gives up with its context.
func TestBudget(t *testing.T) {
	b := NewBudget(10)
	if err := b.Acquire(context.Background(), 8); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	if err := b.Acquire(ctx, 4); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("no room: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- b.Acquire(context.Background(), 4) }()

	b.Release(8)

	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
