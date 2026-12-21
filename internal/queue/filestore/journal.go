package filestore

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// A journal record is a 4-octet big-endian payload length, a 4-octet
// CRC-32C of the payload and the JSON payload.
const (
	recordHeader = 8
	maxRecord    = 16 << 20
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// ErrCorrupt reports journal damage that is not a torn tail: the store
// refuses to start, and an operator restores a verified copy.
var ErrCorrupt = errors.New("filestore: journal corrupt")

func encodeRecord(r *record) ([]byte, error) {
	p, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}

	if len(p) > maxRecord {
		return nil, fmt.Errorf("filestore: record too large")
	}

	b := make([]byte, recordHeader, recordHeader+len(p))
	binary.BigEndian.PutUint32(b[0:4], uint32(len(p))) //nolint:gosec // bounded by maxRecord
	binary.BigEndian.PutUint32(b[4:8], crc32.Checksum(p, crcTable))

	return append(b, p...), nil
}

// readSegment decodes the records of one segment. last allows a torn tail:
// an incomplete final record, or a final record whose checksum fails, is
// cut off at offset tail. Damage anywhere else is ErrCorrupt.
func readSegment(data []byte, last bool) (recs []record, tail int, err error) {
	off := 0

	for off < len(data) {
		rest := len(data) - off
		if rest < recordHeader {
			return tornOrCorrupt(recs, off, last)
		}

		// Some file systems leave a zero-filled tail after a crash. A
		// record is never empty, so zeros up to the end are a torn tail.
		if allZero(data[off:]) {
			return tornOrCorrupt(recs, off, last)
		}

		n := int(binary.BigEndian.Uint32(data[off : off+4]))
		if n == 0 || n > maxRecord {
			return nil, 0, fmt.Errorf("%w: record length at %d", ErrCorrupt, off)
		}

		if rest < recordHeader+n {
			return tornOrCorrupt(recs, off, last)
		}

		p := data[off+recordHeader : off+recordHeader+n]
		if crc32.Checksum(p, crcTable) != binary.BigEndian.Uint32(data[off+4:off+8]) {
			if off+recordHeader+n == len(data) {
				return tornOrCorrupt(recs, off, last)
			}

			return nil, 0, fmt.Errorf("%w: checksum at %d", ErrCorrupt, off)
		}

		var r record
		if err := json.Unmarshal(p, &r); err != nil {
			return nil, 0, fmt.Errorf("%w: record at %d", ErrCorrupt, off)
		}

		recs = append(recs, r)
		off += recordHeader + n
	}

	return recs, off, nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}

	return true
}

func tornOrCorrupt(recs []record, off int, last bool) ([]record, int, error) {
	if !last {
		return nil, 0, fmt.Errorf("%w: damaged record in a closed segment", ErrCorrupt)
	}

	return recs, off, nil
}

func segmentName(seq uint64) string { return fmt.Sprintf("%016x.log", seq) }

// segments lists the journal segments in order.
func segments(dir string) ([]uint64, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}

	var seqs []uint64

	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), ".log")
		if !ok || len(name) != 16 {
			continue
		}

		seq, err := strconv.ParseUint(name, 16, 64)
		if err != nil {
			continue
		}

		seqs = append(seqs, seq)
	}

	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })

	return seqs, nil
}

// syncDir makes directory entries (created, renamed, removed files)
// durable.
func syncDir(dir string, sync func(*os.File) error) error {
	d, err := os.Open(dir) //nolint:gosec // store directory
	if err != nil {
		return err
	}

	err = sync(d)

	if cerr := d.Close(); err == nil {
		err = cerr
	}

	return err
}

// writeFileSynced writes data to path through a temporary file, syncs it
// and renames it into place, then syncs the directory.
func writeFileSynced(path string, data []byte, sync func(*os.File) error) error {
	tmp := path + ".tmp"

	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // store directory
	if err != nil {
		return err
	}

	if _, err := f.Write(data); err != nil {
		_ = f.Close()

		return err
	}

	if err := sync(f); err != nil {
		_ = f.Close()

		return err
	}

	if err := f.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmp, path); err != nil {
		return err
	}

	return syncDir(filepath.Dir(path), sync)
}

func readAll(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // store directory
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return io.ReadAll(f)
}
