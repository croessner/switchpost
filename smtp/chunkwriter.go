package smtp

import (
	"errors"
	"strconv"
)

const (
	// chunkSize is the content of one BDAT command. The client waits for
	// the reply to each, so a refusal stops the content early.
	chunkSize = 256 << 10
	// lastChunk ends the message (RFC 3030 §2). It is empty, so like the
	// final dot nothing before it can make the peer accept the message.
	lastChunk = "BDAT 0 LAST\r\n"
)

// errChunkRefused: the peer answered a chunk with something other than 250.
var errChunkRefused = errors.New("smtp: chunk refused")

// chunkWriter sends content in BDAT chunks and reads the reply to each.
type chunkWriter struct {
	c       *client
	buf     []byte
	refused *Reply
}

func (w *chunkWriter) Write(p []byte) (int, error) {
	n := len(p)

	for len(p) > 0 {
		if w.buf == nil {
			w.buf = make([]byte, 0, chunkSize)
		}

		take := min(chunkSize-len(w.buf), len(p))
		w.buf, p = append(w.buf, p[:take]...), p[take:]

		if len(w.buf) == chunkSize {
			if err := w.send(); err != nil {
				return 0, err
			}
		}
	}

	return n, nil
}

// send sends what is buffered as one chunk, if anything is.
func (w *chunkWriter) send() error {
	if len(w.buf) == 0 {
		return nil
	}

	c := w.c

	if err := EncodeCommand(c.w, "BDAT", strconv.Itoa(len(w.buf)), Extensions{}); err != nil {
		return err
	}

	if _, err := c.w.Write(w.buf); err != nil {
		c.synced = false

		return writeFailure(err)
	}

	w.buf = w.buf[:0]

	if err := c.flush(c.cfg.DataBlockTimeout); err != nil {
		return err
	}

	c.expect("BDAT", -1, false)

	rp, err := c.read(c.cfg.DataFinalTimeout, c.ext.enhanced)
	if err != nil {
		return err
	}

	if rp.Code != 250 {
		w.refused = &rp

		return errChunkRefused
	}

	return nil
}
