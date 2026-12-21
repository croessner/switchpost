package worker

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
)

// maxFrames bounds the sanitized stack in a PanicError.
const maxFrames = 32

// ErrUnsafeState marks a failure after which shared process state may be
// inconsistent. Supervisors do not restart a worker that fails with it; the
// owner must stop admission, withdraw readiness and exit for an external
// restart.
var ErrUnsafeState = errors.New("worker: shared state may be inconsistent")

// ErrGoexit reports that a function started with Go ended its goroutine
// through runtime.Goexit instead of returning.
var ErrGoexit = errors.New("worker: goroutine exited without returning")

// Frame is one sanitized stack frame: function name and source location
// only, never arguments or values.
type Frame struct {
	Function string
	File     string
	Line     int
}

// PanicError reports a recovered panic. It deliberately does not retain the
// panic value, which may contain secrets or message content.
type PanicError struct {
	Component string
	Phase     string
	// ValueType is the Go type of the panic value (for example
	// "runtime.boundsError"), never the value itself.
	ValueType string
	Frames    []Frame
}

// Error describes where the panic happened without its value.
func (e *PanicError) Error() string {
	return fmt.Sprintf("panic in %s/%s", e.Component, e.Phase)
}

// Protect runs fn inside a recovery boundary in the calling goroutine. A
// panic in fn becomes a *PanicError; fn's own error is returned unchanged.
// Goroutines started by fn need their own boundary (use Go). A
// runtime.Goexit in fn cannot be stopped: it still ends the calling
// goroutine, so isolate code that may call it with Go.
func Protect(component, phase string, fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = &PanicError{Component: component, Phase: phase, ValueType: fmt.Sprintf("%T", r), Frames: panicFrames()}
		}
	}()

	return fn()
}

// Go starts fn in a new goroutine with its own recovery boundary and passes
// the outcome to done exactly once: fn's error, a *PanicError, or ErrGoexit
// if fn ended the goroutine with runtime.Goexit. done must not be nil and
// must not panic; it runs outside the boundary.
func Go(component, phase string, fn func() error, done func(error)) {
	go func() {
		returned := false

		defer func() {
			if !returned {
				done(fmt.Errorf("%w in %s/%s", ErrGoexit, component, phase))
			}
		}()

		err := Protect(component, phase, fn)
		returned = true

		done(err)
	}()
}

// panicFrames captures the stack of the panicking goroutine from inside the
// deferred recovery function, skipping the runtime's panic machinery and
// this package's boundary.
func panicFrames() []Frame {
	pcs := make([]uintptr, maxFrames+8)
	n := runtime.Callers(3, pcs)
	frames := runtime.CallersFrames(pcs[:n])

	out := make([]Frame, 0, maxFrames)

	for len(out) < maxFrames {
		f, more := frames.Next()
		if f.Function != "" && !strings.HasPrefix(f.Function, "runtime.") {
			out = append(out, Frame{Function: f.Function, File: f.File, Line: f.Line})
		}

		if !more {
			break
		}
	}

	return out
}
