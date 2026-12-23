package luavm

import (
	"errors"
	"runtime"

	lua "github.com/croessner/gopher-lua-jit"
)

// qualified are the platforms whose native code passes make lua-jit-qual: the
// same results, refusals, deadlines and memory bounds as the interpreter,
// inside the worker's isolation.
var qualified = map[string]bool{"linux/amd64": true, "linux/arm64": true, "darwin/arm64": true}

// A state maps at most jitCodeBytes of native code, which lives as long as the
// call, and native code returns to Go at least every jitSafePoint iterations of
// a loop, where the deadline takes effect.
const (
	jitCodeBytes = 1 << 20
	jitSafePoint = 1 << 12
)

func jitOptions(on bool) lua.JITOptions {
	return lua.JITOptions{Enabled: on, MaxCodeBytes: jitCodeBytes, SafePointInterval: jitSafePoint}
}

// JITReady reports why this process cannot run native code: the platform is not
// qualified, or the system refuses executable memory. The compiler itself would
// fall back to the interpreter without a word.
func JITReady() error {
	if p := runtime.GOOS + "/" + runtime.GOARCH; !qualified[p] {
		return errors.New("native code is not qualified on " + p)
	}

	L := lua.NewState(lua.Options{SkipOpenLibs: true, JIT: jitOptions(true)})
	defer L.Close()

	if err := L.DoString("local n = 0 for i = 1, 1000 do n = n + i end return n"); err != nil {
		return err
	}

	if s := L.JITStats(); !s.Enabled || s.Compiled == 0 || L.Get(-1) != lua.LNumber(500500) {
		return errors.New("the system runs no native code")
	}

	return nil
}
