// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Command switchpost-lua is the restricted Lua worker of SwitchPost
// (ARCHITECTURE "Isolation and failure contract"). A mail role starts it
// with two pipes and no other descriptors, environment or privileges; it
// prepares the generation's sources, runs one call at a time in a fresh
// interpreter state and answers only on its pipe. It holds no sockets,
// queue rights, credentials or message files.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"time"

	lua "github.com/croessner/gopher-lua-jit"

	"github.com/croessner/switchpost/internal/buildinfo"
	"github.com/croessner/switchpost/internal/luaapi"
	"github.com/croessner/switchpost/internal/luavm"
)

func main() {
	memory := flag.Int64("memory", 128<<20, "memory limit in octets")
	maxIPC := flag.Int("max-ipc", 128<<10, "largest frame in octets")
	maxSource := flag.Int("max-source", 256<<10, "largest source in octets")
	maxCode := flag.Int("max-code", 1<<20, "largest compiled chunk in octets")
	jit := flag.Bool("jit", false, "compile hot loops to native code; refuse every source where the platform is not qualified for it")
	version := flag.Bool("version", false, "print the version and exit")

	flag.Parse()

	if *version {
		fmt.Println(buildinfo.Line("switchpost-lua"))

		return
	}

	if err := isolate(*memory); err != nil {
		fmt.Fprintln(os.Stderr, "switchpost-lua: isolation unavailable:", err)
		os.Exit(3)
	}

	debug.SetMemoryLimit(*memory)

	w := &worker{in: bufio.NewReader(os.Stdin), out: os.Stdout, maxIPC: *maxIPC, maxSource: *maxSource, maxCode: *maxCode, protos: map[string]*lua.FunctionProto{}, jit: *jit}
	if *jit {
		w.noJIT = luavm.JITReady() != nil
	}

	if err := w.serve(); err != nil && !errors.Is(err, errEOF) {
		fmt.Fprintln(os.Stderr, "switchpost-lua:", err)
		os.Exit(1)
	}
}

var errEOF = errors.New("closed")

type worker struct {
	in        *bufio.Reader
	out       *os.File
	maxIPC    int
	maxSource int
	maxCode   int

	// jit runs calls with native code; noJIT says that this process cannot.
	jit, noJIT bool

	instance   string
	generation uint64
	protos     map[string]*lua.FunctionProto // by digest
}

func (w *worker) serve() error {
	for {
		f, err := luaapi.ReadFrame(w.in, w.maxIPC)
		if err != nil {
			if f == nil && isEOF(err) {
				return errEOF
			}

			return err
		}

		var reply *luaapi.Frame

		switch f.Type {
		case luaapi.FramePrepare:
			reply = w.prepare(f)
		case luaapi.FrameCall:
			reply = w.call(f)
		default:
			return errors.New("unexpected frame")
		}

		if err := luaapi.WriteFrame(w.out, reply, w.maxIPC); err != nil {
			return err
		}
	}
}

// prepare compiles a source of the generation and checks its exports;
// the first prepare fixes the instance and generation of this worker.
func (w *worker) prepare(f *luaapi.Frame) *luaapi.Frame {
	reply := &luaapi.Frame{Type: luaapi.FramePrepared, ID: f.ID, Digest: f.Digest}

	if w.instance == "" {
		w.instance, w.generation = f.Instance, f.Generation
	}

	if f.Instance != w.instance || f.Generation != w.generation || len(f.Source) > w.maxSource || luaapi.Digest([]byte(f.Source)) != f.Digest {
		reply.Error = luaapi.FailPrepare

		return reply
	}

	// Never the interpreter in its place: the operator chose otherwise.
	if w.noJIT {
		reply.Error = luaapi.FailJIT

		return reply
	}

	proto, err := luavm.Prepare(f.Name, []byte(f.Source))
	if err != nil || luavm.CodeBytes(proto) > w.maxCode {
		reply.Error = luaapi.FailPrepare

		return reply
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	for _, st := range f.Stages {
		if luavm.Exports(ctx, proto, st, luavm.Limits{MaxDepth: 1, CallStack: 64, Registry: 4096, MaxStrBytes: 1}) != nil {
			reply.Error = luaapi.FailExport

			return reply
		}
	}

	w.protos[f.Digest] = proto

	return reply
}

// call runs one invocation; lookups go to the role over the same pipe.
func (w *worker) call(f *luaapi.Frame) *luaapi.Frame {
	reply := &luaapi.Frame{Type: luaapi.FrameResult, ID: f.ID}

	proto, ok := w.protos[f.Digest]
	if !ok || f.Instance != w.instance || f.Generation != w.generation || f.Limits == nil {
		reply.Error = luaapi.FailUnknown

		return reply
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(f.DeadlineMs)*time.Millisecond)
	defer cancel()

	lim := luavm.Limits{
		MaxDepth: f.Limits.MaxDepth, MaxOutput: f.Limits.MaxOutput, MaxLookups: f.Limits.MaxLookups,
		CallStack: f.Limits.CallStack, Registry: f.Limits.Registry, MaxStrBytes: w.maxIPC, JIT: w.jit,
	}

	var lookupFail bool

	lookup := func(m, k string) (string, string, string) {
		req := &luaapi.Frame{Type: luaapi.FrameLookup, ID: f.ID, Map: m, Key: []byte(k)}
		if luaapi.WriteFrame(w.out, req, w.maxIPC) != nil {
			lookupFail = true

			return "error", "", "ipc"
		}

		a, err := luaapi.ReadFrame(w.in, w.maxIPC)
		if err != nil || a.Type != luaapi.FrameLookupResult || a.ID != f.ID {
			lookupFail = true

			return "error", "", "ipc"
		}

		return a.Status, string(a.Value), a.Code
	}

	in, ok := input(f.Input)
	if !ok {
		reply.Error = luaapi.FailInput

		return reply
	}

	res, err := luavm.Call(ctx, proto, f.Stage, in.Ctx, in.Params, lookup, lim)

	switch {
	case lookupFail:
		reply.Error = luaapi.FailProtocol
	case errors.Is(err, context.DeadlineExceeded):
		reply.Error = luaapi.FailTimeout
	case err != nil:
		reply.Error = luaapi.FailScript
	default:
		b, err := json.Marshal(res)
		if err != nil || len(b) > lim.MaxOutput {
			reply.Error = luaapi.FailOutput
		} else {
			reply.Result = b
		}
	}

	return reply
}

// input reads the call's arguments with their numbers as written.
func input(raw json.RawMessage) (luaapi.Input, bool) {
	var in luaapi.Input

	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()

	return in, d.Decode(&in) == nil && !d.More()
}

func isEOF(err error) bool {
	return err.Error() == "EOF"
}
