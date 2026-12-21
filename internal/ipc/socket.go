//go:build unix

package ipc

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

// Socket errors.
var (
	ErrInUse       = errors.New("ipc: socket is served by another process")
	ErrNotSocket   = errors.New("ipc: path exists and is not a socket")
	ErrUnsafeDir   = errors.New("ipc: runtime directory is not safe")
	ErrPeerRefused = errors.New("ipc: peer refused")
	// ErrServerRefused: the socket is not served by the expected user.
	ErrServerRefused = errors.New("ipc: server refused")
)

// staleProbe bounds the connection attempt that tells a live socket from a
// stale one.
const staleProbe = time.Second

// Socket file permissions: the serving role owns both, and one shared group
// per instance reaches the socket.
const (
	SocketMode = 0o660
	DirMode    = 0o750
)

// ListenConfig configures a served socket.
type ListenConfig struct {
	// Path is the socket path inside the instance's runtime directory.
	Path string
	// AllowedUIDs are the peer user IDs that may connect. Empty allows
	// only the serving process's own user.
	AllowedUIDs []uint32
	// PeerUID reads the peer's user ID. Nil selects the platform's
	// peer-credential call; tests substitute it.
	PeerUID func(*net.UnixConn) (uint32, error)
}

// Listener serves one socket. Its lock file proves exclusive ownership.
type Listener struct {
	ul      *net.UnixListener
	lock    *os.File
	allowed []uint32
	peerUID func(*net.UnixConn) (uint32, error)
}

// Listen creates the socket. The directory is created with DirMode when it
// is missing and must not be writable by group or others. A lock file next
// to the socket makes a second server fail with ErrInUse; with the lock
// held, a leftover socket file is stale and removed. A path that exists and
// is not a socket is never removed.
func Listen(cfg ListenConfig) (*Listener, error) {
	dir := filepath.Dir(cfg.Path)
	if err := checkDir(dir); err != nil {
		return nil, err
	}

	lock, err := os.OpenFile(cfg.Path+".lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("ipc: lock: %w", err)
	}

	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()

		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrInUse
		}

		return nil, fmt.Errorf("ipc: lock: %w", err)
	}

	l, err := listenLocked(cfg)
	if err != nil {
		_ = lock.Close()

		return nil, err
	}

	l.lock = lock

	return l, nil
}

func listenLocked(cfg ListenConfig) (*Listener, error) {
	if fi, err := os.Lstat(cfg.Path); err == nil {
		if fi.Mode().Type() != fs.ModeSocket {
			return nil, ErrNotSocket
		}

		// The lock alone is not proof: a deleted lock file would let a
		// second server unlink a live socket. A socket that accepts a
		// connection is served.
		// Only a refused connection proves it stale; a full backlog
		// (EAGAIN) or a timeout means it may be served.
		c, err := net.DialTimeout("unix", cfg.Path, staleProbe)
		if err == nil {
			_ = c.Close()

			return nil, ErrInUse
		}

		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("ipc: probe existing socket: %w", err)
		}

		if err := os.Remove(cfg.Path); err != nil {
			return nil, fmt.Errorf("ipc: remove stale socket: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("ipc: %w", err)
	}

	ul, err := net.ListenUnix("unix", &net.UnixAddr{Name: cfg.Path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("ipc: listen: %w", err)
	}

	ul.SetUnlinkOnClose(true)

	if err := os.Chmod(cfg.Path, SocketMode); err != nil { //nolint:gosec // group access is the deployment model (one group per instance)
		_ = ul.Close()

		return nil, fmt.Errorf("ipc: chmod socket: %w", err)
	}

	allowed := cfg.AllowedUIDs
	if len(allowed) == 0 {
		allowed = []uint32{uint32(os.Getuid())} //nolint:gosec // user IDs are non-negative
	}

	peer := cfg.PeerUID
	if peer == nil {
		peer = peerUID
	}

	return &Listener{ul: ul, allowed: slices.Clone(allowed), peerUID: peer}, nil
}

func checkDir(dir string) error {
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(dir, DirMode); err != nil {
			return fmt.Errorf("ipc: create runtime directory: %w", err)
		}

		fi, err = os.Lstat(dir)
	}

	if err != nil {
		return fmt.Errorf("ipc: runtime directory: %w", err)
	}

	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || !safeDir(fi.Mode(), st.Uid, uint32(os.Geteuid())) { //nolint:gosec // user IDs are non-negative
		return ErrUnsafeDir
	}

	return nil
}

// safeDir accepts a runtime directory that no other unprivileged user can
// use to swap a socket or its lock: owned by the serving user or root and
// writable by neither group nor others, or, for roles of one instance that
// run as different users, owned by root, writable by the instance group,
// never by others, and sticky, so that no user can remove or rename
// another user's socket or lock.
func safeDir(mode fs.FileMode, owner, self uint32) bool {
	perm := mode.Perm()

	switch {
	case perm&0o002 != 0:
		return false
	case perm&0o020 == 0:
		return owner == 0 || owner == self
	default:
		return owner == 0 && mode&fs.ModeSticky != 0
	}
}

// Accept waits for a connection and checks the peer's user ID before any
// byte is read. A refused peer is closed and reported as ErrPeerRefused;
// the caller keeps accepting. After Close it returns net.ErrClosed.
func (l *Listener) Accept() (*Conn, uint32, error) {
	uc, err := l.ul.AcceptUnix()
	if err != nil {
		return nil, 0, err
	}

	uid, err := l.peerUID(uc)
	if err != nil {
		_ = uc.Close()

		return nil, 0, fmt.Errorf("%w: credentials: %w", ErrPeerRefused, err)
	}

	if !slices.Contains(l.allowed, uid) {
		_ = uc.Close()

		return nil, uid, fmt.Errorf("%w: uid %d not allowed", ErrPeerRefused, uid)
	}

	return NewConn(uc), uid, nil
}

// Close stops accepting, removes the socket and releases the lock.
func (l *Listener) Close() error {
	err := l.ul.Close()

	if l.lock != nil {
		_ = l.lock.Close()
	}

	return err
}

// Dial connects to a served socket.
//
// The server must run as server: in a runtime directory shared by roles of
// different users, any of them could bind a free socket name, so a client
// checks who serves before it sends a byte.
func Dial(ctx context.Context, path string, timeout time.Duration, server uint32) (*Conn, error) {
	return dial(ctx, path, timeout, server, peerUID)
}

func dial(ctx context.Context, path string, timeout time.Duration, server uint32, peer func(*net.UnixConn) (uint32, error)) (*Conn, error) {
	d := net.Dialer{Timeout: timeout}

	nc, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}

	uc, ok := nc.(*net.UnixConn)
	if !ok {
		_ = nc.Close()

		return nil, fmt.Errorf("%w: not a Unix socket", ErrServerRefused)
	}

	uid, err := peer(uc)
	if err != nil {
		_ = nc.Close()

		return nil, fmt.Errorf("%w: credentials: %w", ErrServerRefused, err)
	}

	if uid != server {
		_ = nc.Close()

		return nil, fmt.Errorf("%w: served by uid %d, want %d", ErrServerRefused, uid, server)
	}

	return NewConn(nc), nil
}

// ServerUID maps a configured serving user (-1: the caller's own user) to
// the user ID Dial expects.
func ServerUID(configured int64) uint32 {
	if configured < 0 {
		return uint32(os.Getuid()) //nolint:gosec // user IDs are non-negative
	}

	return uint32(configured) //nolint:gosec // the configuration bounds it to 32 bits
}
