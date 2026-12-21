package worker

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

const secret = "AUTH-PLAIN-c2VjcmV0 Subject: Zq7xMarker"

func panicWithSecret() error {
	panic(fmt.Errorf("leak %s", secret))
}

func TestProtectRecoversWithoutPanicValue(t *testing.T) {
	err := Protect("receive", "data", panicWithSecret)

	var pe *PanicError
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v", err)
	}

	if pe.Component != "receive" || pe.Phase != "data" {
		t.Fatalf("panic error: %+v", pe)
	}

	text := fmt.Sprintf("%v %+v %#v", err, pe, pe)
	if strings.Contains(text, "c2VjcmV0") || strings.Contains(text, "Zq7xMarker") {
		t.Fatalf("diagnostic contains the panic value: %s", text)
	}

	found := false

	for _, f := range pe.Frames {
		if strings.HasPrefix(f.Function, "runtime.") {
			t.Fatalf("runtime frame kept: %+v", f)
		}

		if strings.HasSuffix(f.Function, ".panicWithSecret") && f.Line > 0 && strings.HasSuffix(f.File, "recover_test.go") {
			found = true
		}
	}

	if !found {
		t.Fatalf("panic site missing from frames: %+v", pe.Frames)
	}

	if len(pe.Frames) > maxFrames {
		t.Fatalf("%d frames exceed the bound", len(pe.Frames))
	}
}

func TestProtectPassesErrorsThrough(t *testing.T) {
	want := errors.New("plain failure")

	if err := Protect("c", "p", func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("err = %v", err)
	}

	if err := Protect("c", "p", func() error { return nil }); err != nil {
		t.Fatalf("err = %v", err)
	}
}

func TestProtectRecoversNilPanic(t *testing.T) {
	err := Protect("c", "p", func() error { panic(nil) })

	var pe *PanicError
	if !errors.As(err, &pe) {
		t.Fatalf("panic(nil) not reported: %v", err)
	}
}

func TestGoIsolatesChildPanic(t *testing.T) {
	done := make(chan error, 1)

	Go("deliver", "child", func() error { panic("child") }, func(err error) { done <- err })

	var pe *PanicError
	if err := <-done; !errors.As(err, &pe) || pe.Phase != "child" {
		t.Fatalf("child outcome: %v", err)
	}
}
