//go:build failpoints

package failpoint

import (
	"os"
	"syscall"
)

var armed = os.Getenv(Env)

func init() {
	// A test build must never pass for a release build.
	_, _ = os.Stderr.WriteString("switchpost: failpoints build, not for production\n")
}

// Hit kills the process with SIGKILL when name is the armed point: no
// deferred call, flush or shutdown runs, as in a crash.
func Hit(name string) {
	if armed != "" && armed == name {
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)

		select {}
	}
}
