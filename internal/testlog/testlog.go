// Package testlog holds what tests read while the code under test still writes it.
package testlog

import (
	"bytes"
	"sync"
)

// Buffer is a bytes.Buffer for a log of running services.
type Buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *Buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.b.Write(p)
}

// String is what was written so far.
func (b *Buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.b.String()
}

// Len is the number of octets written so far.
func (b *Buffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.b.Len()
}

// Bytes is a copy of what was written so far.
func (b *Buffer) Bytes() []byte { return []byte(b.String()) }

// Reset forgets it.
func (b *Buffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.b.Reset()
}
