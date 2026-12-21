//go:build unix

package ipc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// shortDir returns a directory short enough for a socket path (macOS
// limits it to 104 octets).
func shortDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	if len(dir) < 80 {
		return dir
	}

	dir, err := os.MkdirTemp("/tmp", "ipc")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	return dir
}

func pipe() (*Conn, *Conn) {
	a, b := net.Pipe()

	return NewConn(a), NewConn(b)
}

func rawFrame(t FrameType, n uint32, payload string) []byte {
	var hdr [headerSize]byte

	binary.BigEndian.PutUint32(hdr[:4], n)
	hdr[4] = byte(t)

	return append(hdr[:], payload...)
}

func readerConn(p []byte) *Conn {
	a, b := net.Pipe()

	go func() {
		_, _ = b.Write(p)
		_ = b.Close()
	}()

	return NewConn(a)
}

func TestFrameRoundTrip(t *testing.T) {
	a, b := pipe()
	content := bytes.Repeat([]byte("x"), MaxContent+10)

	go func() {
		_ = a.WriteMessage("start", map[string]int{"n": 1})
		_ = a.WriteContent(content)
		_ = a.WriteMessage("end", nil)
		_ = a.Flush()
	}()

	m, err := b.ReadMessage()
	if err != nil || m.Op != "start" {
		t.Fatalf("%v %+v", err, m)
	}

	var body struct {
		N int `json:"n"`
	}
	if err := DecodeBody(m, &body); err != nil || body.N != 1 {
		t.Fatalf("%v %+v", err, body)
	}

	var got []byte

	for range 2 {
		ft, p, err := b.ReadFrame()
		if err != nil || ft != FrameContent {
			t.Fatalf("%v %d", err, ft)
		}

		got = append(got, p...)
	}

	if !bytes.Equal(got, content) {
		t.Fatal("content differs")
	}

	if m, err := b.ReadMessage(); err != nil || m.Op != "end" || len(m.Body) != 0 {
		t.Fatalf("%v %+v", err, m)
	}
}

func TestFrameRejects(t *testing.T) {
	cases := map[string]struct {
		in   []byte
		want error
	}{
		"control too large": {rawFrame(FrameControl, MaxControl+1, ""), ErrFrameTooLarge},
		"content too large": {rawFrame(FrameContent, MaxContent+1, ""), ErrFrameTooLarge},
		"empty content":     {rawFrame(FrameContent, 0, ""), ErrMalformed},
		"unknown type":      {rawFrame(9, 1, "x"), ErrFrameType},
		"truncated payload": {rawFrame(FrameControl, 10, "{}"), io.ErrUnexpectedEOF},
		"truncated header":  {[]byte{0, 0}, io.ErrUnexpectedEOF},
	}

	for name, tc := range cases {
		if _, _, err := readerConn(tc.in).ReadFrame(); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for _, js := range []string{`{"op":"x","extra":1}`, `{"op":"x"} {}`, `{"body":{}}`, `not json`, `{"op":"x"}x`} {
		if _, err := readerConn(rawFrame(FrameControl, uint32(len(js)), js)).ReadMessage(); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: %v", js, err)
		}
	}

	if _, err := readerConn(rawFrame(FrameContent, 1, "x")).ReadMessage(); !errors.Is(err, ErrFrameType) {
		t.Errorf("content as message: %v", err)
	}

	var v struct{ A int }
	if DecodeBody(Message{Op: "x", Body: []byte(`{"A":1,"B":2}`)}, &v) == nil || DecodeBody(Message{Op: "x"}, &v) == nil {
		t.Error("body must be strict and present")
	}

	a, _ := pipe()
	if err := a.WriteMessage("big", strings.Repeat("x", MaxControl)); !errors.Is(err, ErrFrameTooLarge) {
		t.Errorf("oversized write: %v", err)
	}
}

func TestListenPermissionsAndOwnership(t *testing.T) {
	dir := filepath.Join(shortDir(t), "run")
	path := filepath.Join(dir, "queue.sock")

	l, err := Listen(ListenConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}

	fi, _ := os.Stat(dir)
	si, _ := os.Lstat(path)

	if fi.Mode().Perm() != DirMode || si.Mode().Perm() != SocketMode || si.Mode().Type() != fs.ModeSocket {
		t.Fatalf("dir %v socket %v", fi.Mode(), si.Mode())
	}

	if _, err := Listen(ListenConfig{Path: path}); !errors.Is(err, ErrInUse) {
		t.Fatalf("second server: %v", err)
	}

	_ = l.Close()

	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("socket left after Close: %v", err)
	}

	// A stale socket without an owner is replaced.
	ul, _ := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	ul.SetUnlinkOnClose(false)
	_ = ul.Close()

	l, err = Listen(ListenConfig{Path: path})
	if err != nil {
		t.Fatalf("stale socket: %v", err)
	}

	_ = l.Close()

	// A regular file is never removed.
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Listen(ListenConfig{Path: path}); !errors.Is(err, ErrNotSocket) {
		t.Fatalf("regular file: %v", err)
	}

	if b, _ := os.ReadFile(path); string(b) != "keep" {
		t.Fatal("regular file changed")
	}

	unsafe := filepath.Join(shortDir(t), "open")
	if err := os.Mkdir(unsafe, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(unsafe, 0o777); err != nil {
		t.Fatal(err)
	}

	if _, err := Listen(ListenConfig{Path: filepath.Join(unsafe, "s.sock")}); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("unsafe dir: %v", err)
	}
}

func TestAcceptChecksPeerBeforeReading(t *testing.T) {
	path := filepath.Join(shortDir(t), "c.sock")

	t.Run("own uid via the kernel", func(t *testing.T) {
		l, err := Listen(ListenConfig{Path: path})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()

		go func() {
			c, err := Dial(context.Background(), path, time.Second, ServerUID(-1))
			if err == nil {
				_ = c.Close()
			}
		}()

		c, uid, err := l.Accept()
		if err != nil || uid != uint32(os.Getuid()) {
			t.Fatalf("%v uid %d", err, uid)
		}

		_ = c.Close()
	})

	t.Run("unlisted uid", func(t *testing.T) {
		l, err := Listen(ListenConfig{Path: path, AllowedUIDs: []uint32{uint32(os.Getuid()) + 1}})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()

		got := make(chan error, 1)

		go func() {
			c, err := Dial(context.Background(), path, time.Second, ServerUID(-1))
			if err != nil {
				got <- err

				return
			}

			_ = c.WriteMessage(OpHello, Hello{Role: "receive"})
			_ = c.Flush()

			_, err = c.ReadMessage()
			got <- err
		}()

		if _, _, err := l.Accept(); !errors.Is(err, ErrPeerRefused) {
			t.Fatalf("accept: %v", err)
		}

		if err := <-got; err == nil {
			t.Fatal("refused peer got an answer")
		}
	})

	t.Run("credential failure", func(t *testing.T) {
		l, err := Listen(ListenConfig{Path: path, PeerUID: func(*net.UnixConn) (uint32, error) { return 0, errors.New("no creds") }})
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()

		go func() {
			if c, err := Dial(context.Background(), path, time.Second, ServerUID(-1)); err == nil {
				_ = c.Close()
			}
		}()

		if _, _, err := l.Accept(); !errors.Is(err, ErrPeerRefused) {
			t.Fatalf("accept: %v", err)
		}
	})
}

func TestHandshake(t *testing.T) {
	now := time.Now()

	cases := map[string]struct {
		hello  Hello
		reason string
	}{
		"accepted, other generation": {Hello{Role: "receive", Instance: "ingress", Generation: "g9"}, ""},
		"wrong role":                 {Hello{Role: "deliver", Instance: "ingress"}, RefuseRole},
		"wrong instance":             {Hello{Role: "receive", Instance: "egress"}, RefuseInstance},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			a, b := pipe()
			srv := make(chan error, 1)

			go func() {
				_, err := ServerHandshake(b, now, time.Second, "ingress", "g1", "receive")
				srv <- err
			}()

			r, err := ClientHandshake(a, now, time.Second, tc.hello)
			serr := <-srv

			if tc.reason == "" {
				if err != nil || serr != nil || r.Generation != "g1" {
					t.Fatalf("%v %v %+v", err, serr, r)
				}

				return
			}

			if !errors.Is(err, ErrRefused) || !strings.HasSuffix(err.Error(), tc.reason) || !errors.Is(serr, ErrRefused) {
				t.Fatalf("%v %v", err, serr)
			}
		})
	}

	t.Run("wrong protocol", func(t *testing.T) {
		a, b := pipe()
		srv := make(chan error, 1)

		go func() {
			_, err := ServerHandshake(b, now, time.Second, "ingress", "g1", "receive")
			srv <- err
		}()

		_ = a.WriteMessage(OpHello, Hello{Protocol: "switchpost-ipc/0", Role: "receive", Instance: "ingress"})
		_ = a.Flush()

		m, err := a.ReadMessage()
		if err != nil || m.Op != OpRefused || !errors.Is(<-srv, ErrRefused) {
			t.Fatalf("%v %+v", err, m)
		}
	})

	t.Run("malformed and silent clients", func(t *testing.T) {
		a, b := pipe()
		srv := make(chan error, 1)

		go func() {
			_, err := ServerHandshake(b, time.Now(), time.Second, "ingress", "g1", "receive")
			srv <- err
		}()

		_ = a.WriteMessage("ready", Ready{})
		_ = a.Flush()

		if err := <-srv; !errors.Is(err, ErrMalformed) {
			t.Fatal(err)
		}

		_, b = pipe()

		if _, err := ServerHandshake(b, time.Now(), 20*time.Millisecond, "ingress", "g1", "receive"); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("silent client: %v", err)
		}
	})
}

// A live socket is never unlinked, even when its lock file was deleted
// (review m10).
func TestListenLiveSocketWithoutLock(t *testing.T) {
	path := filepath.Join(shortDir(t), "q.sock")

	l, err := Listen(ListenConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	go func() {
		for {
			c, _, err := l.Accept()
			if err != nil {
				return
			}

			_ = c.Close()
		}
	}()

	if err := os.Remove(path + ".lock"); err != nil {
		t.Fatal(err)
	}

	if _, err := Listen(ListenConfig{Path: path}); !errors.Is(err, ErrInUse) {
		t.Fatalf("second server: %v", err)
	}

	if fi, err := os.Lstat(path); err != nil || fi.Mode().Type() != os.ModeSocket {
		t.Fatalf("live socket removed: %v", err)
	}
}

func TestSafeDir(t *testing.T) {
	const self, other = 1000, 1001

	for _, tc := range []struct {
		name  string
		mode  fs.FileMode
		owner uint32
		want  bool
	}{
		{"own private", 0o700, self, true},
		{"root private", 0o755, 0, true},
		{"other user's", 0o700, other, false},
		{"group writable, own", 0o770, self, false},
		{"group writable, root, not sticky", 0o770, 0, false},
		{"group writable, root, sticky", 0o1770, 0, true},
		{"group writable, other owner, sticky", 0o1770, other, false},
		{"world writable, root, sticky", 0o1777, 0, false},
		{"world writable", 0o777, self, false},
	} {
		mode := tc.mode.Perm() | fs.ModeDir
		if tc.mode&0o1000 != 0 {
			mode |= fs.ModeSticky
		}

		if got := safeDir(mode, tc.owner, self); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A client sends nothing to a socket served by another user.
func TestDialChecksServer(t *testing.T) {
	path := filepath.Join(shortDir(t), "s.sock")

	l, err := Listen(ListenConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	go func() {
		for {
			c, _, err := l.Accept()
			if err != nil {
				return
			}

			_ = c.Close()
		}
	}()

	self := ServerUID(-1)
	other := func(*net.UnixConn) (uint32, error) { return self + 1, nil }

	if _, err := dial(context.Background(), path, time.Second, self, other); !errors.Is(err, ErrServerRefused) {
		t.Fatalf("foreign server: %v", err)
	}

	c, err := Dial(context.Background(), path, time.Second, self)
	if err != nil {
		t.Fatalf("own server: %v", err)
	}

	_ = c.Close()

	if _, err := Dial(context.Background(), path, time.Second, self+1); !errors.Is(err, ErrServerRefused) {
		t.Fatalf("expected another user: %v", err)
	}
}
