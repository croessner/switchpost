package cli

import (
	"cmp"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/croessner/switchpost/internal/config"
)

// LogOutput opens logging.output for a role: the program's standard error or output,
// or a file in the directory, named after the instance and the role.
func LogOutput(cmd *cobra.Command, c config.Config, role, instance string) (io.Writer, error) {
	switch c.LogOutput {
	case "", "stderr":
		return cmd.ErrOrStderr(), nil
	case "stdout":
		return cmd.OutOrStdout(), nil
	}

	name := role + ".log"
	if instance != "" {
		name = instance + "-" + name
	}

	f := &logFile{path: filepath.Join(c.LogOutput, name), lost: cmd.ErrOrStderr()}
	if err := f.open(); err != nil {
		return nil, fmt.Errorf("logging.output: %w", err)
	}

	return f, nil
}

// lookEvery is how often a log file is compared with what its name leads to.
const lookEvery = time.Second

// logFile appends to a file by its name: once a rotation has renamed or removed it,
// the next line starts a new one, without a signal. A line that cannot be written
// goes to standard error, so no line is lost to a full disk without a trace.
type logFile struct {
	path string
	lost io.Writer

	mu     sync.Mutex
	f      *os.File
	looked time.Time
}

func (l *logFile) open() error {
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640) //nolint:gosec // the operator names the directory; its group reads the log
	if err != nil {
		return err
	}

	if l.f != nil {
		_ = l.f.Close()
	}

	l.f = f

	return nil
}

// moved reports that the name no longer leads to the open file.
func (l *logFile) moved() bool {
	if l.f == nil {
		return true
	}

	if time.Since(l.looked) < lookEvery {
		return false
	}

	l.looked = time.Now()

	mine, err := l.f.Stat()
	named, nerr := os.Stat(l.path)

	return cmp.Or(err, nerr) != nil || !os.SameFile(mine, named)
}

// Write appends one line; slog hands over whole lines.
func (l *logFile) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	var err error
	if l.moved() {
		err = l.open() // a failure keeps the file that is open
	}

	if l.f != nil {
		_, werr := l.f.Write(p)
		if werr == nil {
			return len(p), nil
		}

		err = werr
	}

	_, _ = fmt.Fprintf(l.lost, "log file not written: %v\n", err)

	return l.lost.Write(p)
}
