package luavm

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	lua "github.com/croessner/gopher-lua-jit"
)

func needJIT(t *testing.T) {
	t.Helper()

	err := JITReady()

	switch {
	case err == nil:
	case os.Getenv("SWITCHPOST_LUA_JIT") != "":
		t.Fatal(err) // the qualification skips nothing
	default:
		t.Skip(err)
	}
}

func module(body string) string {
	return "local p = { inbound = {} }\nfunction p.inbound.rcpt(ctx, params)\n" + body + "\nend\nreturn p"
}

// TestNativeParity (M17.3): scripts whose loops are hot enough to be compiled
// give the same result, or the same refusal, as in the interpreter.
func TestNativeParity(t *testing.T) {
	needJIT(t)

	list := make([]any, 300)
	for i := range list {
		list[i] = fmt.Sprintf("user%d@example.test", i)
	}

	mixed := []any{1.0, "x", true, map[string]any{"n": 2.5}, []any{3.0}}
	for range 100 {
		mixed = append(mixed, 7.0, "y", false)
	}

	in := map[string]any{"list": list, "mixed": mixed, "s": strings.Repeat("aéb", 200)}

	for name, body := range map[string]string{
		"sum":               `local n = 0 for i = 1, 5000 do n = n + i % 7 * 1.5 end return { n = n }`,
		"negative zero":     `local n = 0 for i = 1, 200 do n = -n * 0 end return { n = 1 / (n + 1), s = type(n) }`,
		"fractions":         `local n = 1 for i = 1, 300 do n = n / 3 + i ^ 0.5 end return { n = n }`,
		"overflow":          `local n = 1 for i = 1, 2000 do n = n * 2 end return { n = n }`,
		"nested":            `local n = 0 for i = 1, 80 do for j = i, 80 do if (i + j) % 3 == 0 then n = n + 1 else n = n - 1 end end end return { n = n }`,
		"while and break":   `local i, n = 0, 0 while true do i = i + 1 if i > 900 then break end if i % 2 == 0 then n = n + i end end return { n = n }`,
		"repeat":            `local i = 0 repeat i = i + 3 until i >= 1000 return { n = i }`,
		"downwards":         `local n = 0 for i = 1000, 1, -3 do n = n * 0.5 + i end return { n = n }`,
		"arrays":            `local t = {} for i = 1, 400 do t[i] = i * i end local n = 0 for i = 2, #t do n = n + t[i] - t[i - 1] end return { n = n, l = #t }`,
		"array turns text":  `local t = {} for i = 1, 400 do t[i] = i end for i = 1, 400 do if i % 50 == 0 then t[i] = "x" .. i end end local n = 0 for i = 1, 400 do if type(t[i]) == "string" then n = n + 1 end end return { n = n, s = t[400] }`,
		"holes":             `local t = {} for i = 1, 400 do t[i] = i end for i = 1, 400, 7 do t[i] = nil end local n = 0 for i = 1, 400 do if t[i] == nil then n = n + 1 end end return { n = n }`,
		"fields":            `local o = { x = 0, y = 1 } for i = 1, 600 do o.x = o.x + o.y o.y = o.y + 0.25 end return { x = o.x, y = o.y }`,
		"closures":          `local n = 0 local function add(v) n = n + v return n end for i = 1, 500 do add(i) end return { n = n }`,
		"inlined calls":     `local function f(a, b) if a > b then return a - b end return b - a end local n = 0 for i = 1, 800 do n = n + f(i, 400) end return { n = n }`,
		"list":              `local n, last = 0, "" for i, a in ipairs(ctx.list) do n = n + string.len(a) + i last = a end return { n = n, s = last }`,
		"list compare":      `local n = 0 for _, a in ipairs(ctx.list) do if a == "user250@example.test" then n = n + 1 end end return { n = n }`,
		"mixed list":        `local n = 0 for _, v in ipairs(ctx.mixed) do if type(v) == "number" then n = n + v elseif v == true then n = n + 1000 elseif type(v) == "table" then n = n + (v.n or v[1]) end end return { n = n }`,
		"string scan":       `local n = 0 for i = 1, string.len(ctx.s) do if string.sub(ctx.s, i, i) == "b" then n = n + 1 end end return { n = n }`,
		"concatenation":     `local s = "" for i = 1, 300 do s = s .. i % 10 end return { s = s }`,
		"tonumber":          `local n = 0 for i = 1, 300 do n = n + tonumber("0x" .. i % 10) + (tonumber("z" .. i) or 1) end return { n = n }`,
		"order of text":     `local n = 0 for i = 1, #ctx.list - 1 do if ctx.list[i] < ctx.list[i + 1] then n = n + 1 end end return { n = n }`,
		"late type error":   `local t = {} for i = 1, 400 do t[i] = i end t[390] = "x" local n = 0 for i = 1, 400 do n = n + t[i] * 2 end return { n = n }`,
		"late nil error":    `local t = {} for i = 1, 300 do t[i] = { v = i } end t[290] = nil local n = 0 for i = 1, 300 do n = n + t[i].v end return { n = n }`,
		"late call error":   `local f = tonumber for i = 1, 300 do if i == 290 then f = nil end f("1") end return {}`,
		"registry":          `local function f(n) local a, b, c, d = n, n, n, n if n == 0 then return 0 end return 1 + f(n - 1) + a - b end local n = 0 for i = 1, 200 do n = n + f(i % 20) end return { n = n }`,
		"endless recursion": `local function f(n) return 1 + f(n + 1) end return { n = f(1) }`,
	} {
		t.Run(name, func(t *testing.T) { _, _ = run(t, module(body), "inbound.rcpt", in, nil) })
	}
}

// TestNativeParityRandom compares random programs of loops, arithmetic, tables
// and branches.
func TestNativeParityRandom(t *testing.T) {
	needJIT(t)

	const programs = 400

	for seed := range uint64(programs) {
		g := &generator{r: rand.New(rand.NewPCG(seed, 17))}
		body := g.program()

		if _, _ = run(t, module(body), "inbound.rcpt", nil, nil); t.Failed() {
			t.Fatalf("program %d:\n%s", seed, body)
		}
	}
}

type generator struct {
	r *rand.Rand
	b strings.Builder
}

func (g *generator) pick(s ...string) string { return s[g.r.IntN(len(s))] }

func (g *generator) value(depth int) string {
	if depth == 0 || g.r.IntN(3) == 0 {
		return g.pick("a", "b", "c", "i", "t[i]", "t[i % 9 + 1]", "o.x", "o.y", "1", "0", "-3", "2.5", "1e15", "#t")
	}

	return "(" + g.value(depth-1) + " " + g.pick("+", "-", "*", "/", "%", "+", "-") + " " + g.value(depth-1) + ")"
}

func (g *generator) statement(depth int) {
	switch g.r.IntN(7) {
	case 0:
		fmt.Fprintf(&g.b, "if %s %s %s then ", g.value(1), g.pick("<", "<=", "==", "~=", ">"), g.value(1))
		g.statement(depth)
		g.b.WriteString("else ")
		g.statement(depth)
		g.b.WriteString("end ")
	case 1:
		if depth > 0 {
			fmt.Fprintf(&g.b, "for j = 1, %d do ", g.r.IntN(12))
			g.statement(depth - 1)
			g.b.WriteString("end ")
		}
	case 2:
		fmt.Fprintf(&g.b, "t[%s] = %s ", g.pick("i", "i + 1", "i % 9 + 1"), g.value(2))
	case 3:
		fmt.Fprintf(&g.b, "o.%s = %s ", g.pick("x", "y"), g.value(2))
	case 4:
		fmt.Fprintf(&g.b, "if i %% %d == 0 then t[i] = %s end ", 40+g.r.IntN(200), g.pick(`"s"`, "nil", "true", "{}"))
	default:
		fmt.Fprintf(&g.b, "%s = %s ", g.pick("a", "b", "c"), g.value(2))
	}
}

// program returns text for every value, so that infinities and not-a-number
// compare too.
func (g *generator) program() string {
	g.b.WriteString("local a, b, c, t, o = 1, 2.5, -1, {}, { x = 0, y = 1 }\nfor i = 1, 60 do t[i] = i end\n")
	fmt.Fprintf(&g.b, "for i = 1, %d do ", 60+g.r.IntN(400))

	for range 1 + g.r.IntN(5) {
		g.statement(1)
	}

	g.b.WriteString("end\nlocal s = a .. ' ' .. b .. ' ' .. c .. ' ' .. o.x .. ' ' .. o.y .. ' ' .. #t\nfor i = 1, 9 do s = s .. ' ' .. type(t[i]) if type(t[i]) == 'number' then s = s .. t[i] end end\nreturn { s = s }")

	return g.b.String()
}

// TestNativeLoopEnds: native code honours the deadline inside a loop that never
// returns to the interpreter, and the state gives its code back.
func TestNativeLoopEnds(t *testing.T) {
	needJIT(t)

	p, err := Prepare("loop.lua", []byte(module(`local n = 0 while true do for i = 1, 1000000000 do n = n + i % 3 end end`)))
	if err != nil {
		t.Fatal(err)
	}

	l := lim
	l.JIT = true

	before := mappings(t)

	for range 200 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		start := time.Now()
		_, err := Call(ctx, p, "inbound.rcpt", nil, nil, nil, l)
		took := time.Since(start)

		cancel()

		if !errors.Is(err, context.DeadlineExceeded) || took > 250*time.Millisecond {
			t.Fatalf("the loop ended after %v: %v", took, err)
		}
	}

	if after := mappings(t); after > before+4 {
		t.Errorf("%d executable mappings after 200 calls, %d before", after, before)
	}
}

// mappings counts the executable mappings of the process; 0 where the system
// does not list them.
func mappings(t *testing.T) int {
	t.Helper()

	if runtime.GOOS != "linux" {
		return 0
	}

	b, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}

	n := 0

	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) > 1 && strings.Contains(f[1], "x") {
			n++
		}
	}

	return n
}

// TestNativeCompiles: the loops of a call really run as native code.
func TestNativeCompiles(t *testing.T) {
	needJIT(t)

	l := lim
	l.JIT = true

	L := newState(context.Background(), l)
	defer L.Close()

	if err := L.DoString(`local n = 0 for i = 1, 100000 do n = n + i % 3 end return n`); err != nil {
		t.Fatal(err)
	}

	if s := L.JITStats(); s.Compiled == 0 || s.Entries == 0 || s.MaxCodeBytes != jitCodeBytes || L.Get(-1) != lua.LNumber(100000) {
		t.Errorf("%v, result %v", s, L.Get(-1))
	}
}
