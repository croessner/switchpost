// Package mapfile reads and writes the text form of a lookup map, the
// source of Postfix's postmap(1) and access(5) tables, for switchpost-map.
package mapfile

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/croessner/switchpost/internal/lmdb"
)

// maxLine bounds one line of a source.
const maxLine = lmdb.MaxValue + 4096

// Read reads a source: one "key value" per line, the key up to the first
// blank or in double quotes with backslash escapes. A line that starts with
// blanks continues the one before; empty lines and lines whose first
// non-blank is '#' are skipped. With fold, keys become lower case, as
// postmap makes them by default.
func Read(r io.Reader, fold bool) ([]lmdb.Entry, error) {
	var (
		out     []lmdb.Entry
		logical []byte
		start   int
		seen    = map[string]int{}
	)

	flush := func() error {
		if logical == nil {
			return nil
		}

		key, value, err := split(string(logical))
		logical = nil

		if err != nil {
			return fmt.Errorf("line %d: %w", start, err)
		}

		if fold {
			key = strings.ToLower(key)
		}

		if at, dup := seen[key]; dup {
			return fmt.Errorf("line %d: the key of line %d again", start, at)
		}

		seen[key] = start
		out = append(out, lmdb.Entry{Key: []byte(key), Value: []byte(value)})

		return nil
	}

	s := bufio.NewScanner(r)
	s.Buffer(nil, maxLine)

	no := 0

	for s.Scan() {
		no++

		line := bytes.TrimRight(s.Bytes(), " \t\r")
		text := bytes.TrimLeft(line, " \t")

		if len(text) == 0 || text[0] == '#' {
			continue
		}

		if len(text) < len(line) {
			if logical == nil {
				return nil, fmt.Errorf("line %d: continues no line", no)
			}

			logical = append(logical, line...)

			continue
		}

		if err := flush(); err != nil {
			return nil, err
		}

		logical, start = bytes.Clone(line), no
	}

	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("line %d: %w", no+1, err)
	}

	return out, flush()
}

// split separates the key of a logical line from its value.
func split(line string) (key, value string, err error) {
	if line[0] != '"' {
		i := strings.IndexAny(line, " \t")
		if i < 0 {
			return "", "", errors.New("a key without a value")
		}

		return line[:i], strings.TrimLeft(line[i:], " \t"), nil
	}

	var k strings.Builder

	for i := 1; i < len(line); i++ {
		switch line[i] {
		case '\\':
			if i++; i < len(line) {
				k.WriteByte(line[i])
			}
		case '"':
			rest := strings.TrimLeft(line[i+1:], " \t")

			switch {
			case rest == "":
				return "", "", errors.New("a key without a value")
			case len(rest) == len(line)-i-1:
				return "", "", errors.New("no blank after the closing quote; a quoted key is quoted as a whole")
			}

			return k.String(), rest, nil
		default:
			k.WriteByte(line[i])
		}
	}

	return "", "", errors.New("a quoted key without its closing quote")
}

// Write writes an entry in the form Read reads. An entry the form cannot
// carry, one with an empty value for example, is an error.
func Write(w io.Writer, key, value []byte) error {
	if v := string(value); v == "" || strings.Trim(v, " \t\r") != v || strings.Contains(v, "\n") || bytes.IndexByte(key, '\n') >= 0 {
		return fmt.Errorf("the entry of key %q has no text form: an empty value, blanks around it or a line break", key)
	}

	k := string(key)
	if strings.ContainsAny(k, " \t\"\\") || k[0] == '#' {
		k = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(k) + `"`
	}

	_, err := fmt.Fprintf(w, "%s\t%s\n", k, value)

	return err
}
