package luahost

import (
	"errors"
	"os"
	"sync"

	"github.com/croessner/switchpost/internal/luaapi"
)

// sourceStore keeps the sources that generations of this process were built from, so
// that a rollback runs the script its configuration came with and not the one that
// has replaced it on disk (M16.3).
type sourceStore struct {
	mu     sync.Mutex
	texts  map[string][]byte // by digest
	recent []string          // the latest last
}

// keepSources bounds the store. A rollback reaches three configurations back.
const keepSources = 256

var texts sourceStore

// errReplaced: the file is another one than the configuration was compiled with.
var errReplaced = errors.New("the script changed while the configuration was loaded; load it again")

// read returns the source the configuration was compiled with, whose digest is want:
// the file if it still is that one, else what this process has read of it before. Only
// a file that passed every check of readFile gets into the store. An empty want takes
// the file as it is.
func (s *sourceStore) read(root *os.Root, file string, most int64, want string) ([]byte, error) {
	text, err := readFile(root, file, most)
	if err == nil && (want == "" || luaapi.Digest(text) == want) {
		s.keep(text)

		return text, nil
	}

	if want != "" {
		if old, ok := s.get(want); ok {
			return old, nil
		}
	}

	if err == nil {
		err = errReplaced
	}

	return nil, err
}

func (s *sourceStore) keep(text []byte) {
	d := luaapi.Digest(text)

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.texts[d]; ok {
		return
	}

	if s.texts == nil {
		s.texts = map[string][]byte{}
	}

	s.texts[d] = text
	s.recent = append(s.recent, d)

	if len(s.recent) > keepSources {
		delete(s.texts, s.recent[0])
		s.recent = s.recent[1:]
	}
}

func (s *sourceStore) get(digest string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	text, ok := s.texts[digest]

	return text, ok
}
