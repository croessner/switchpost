package ipc

import (
	"encoding/json"
	"errors"
)

// ErrBatchItem reports an item that alone does not fit a batch. A caller
// refuses the whole message; it never drops the item.
var ErrBatchItem = errors.New("ipc: an item exceeds the batch limit")

// BatchBytes is the encoded size a batch of items may reach, leaving room
// in a control frame for the message around it.
const BatchBytes = MaxControl - 8<<10

// Batch splits items into consecutive batches of at most maxCount items
// whose JSON encodings together stay within BatchBytes.
func Batch[T any](items []T, maxCount int) ([][]T, error) {
	var (
		out   [][]T
		start int
		size  int
	)

	for i, it := range items {
		b, err := json.Marshal(it)
		if err != nil {
			return nil, err
		}

		n := len(b) + 1
		if n > BatchBytes {
			return nil, ErrBatchItem
		}

		if i-start == maxCount || size+n > BatchBytes {
			out = append(out, items[start:i])
			start, size = i, 0
		}

		size += n
	}

	if start < len(items) {
		out = append(out, items[start:])
	}

	return out, nil
}
