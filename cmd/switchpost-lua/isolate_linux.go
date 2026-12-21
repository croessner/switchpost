// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"errors"
	"os"
	"syscall"
)

// isolate applies the minimum isolation on Linux: no new privileges, not
// dumpable, no core files, a few descriptors, a data segment limit, an
// empty environment and the root directory as working directory.
// Any failure refuses the worker, and the role refuses the generation.
func isolate(memory int64) error {
	const prSetNoNewPrivs, prSetDumpable = 38, 4

	// The attributes are per thread: set them on every thread the
	// runtime has started.
	if _, _, e := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		return e
	}

	if _, _, e := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prSetDumpable, 0, 0, 0, 0, 0); e != 0 {
		return e
	}

	return common(memory, syscall.RLIMIT_DATA)
}

func common(memory int64, dataLimit int) error {
	if memory <= 0 {
		return errors.New("memory limit")
	}

	if len(os.Environ()) != 0 {
		return errors.New("environment not empty")
	}

	if err := os.Chdir("/"); err != nil {
		return err
	}

	limits := map[int]uint64{
		syscall.RLIMIT_CORE:   0,
		syscall.RLIMIT_FSIZE:  0, // the worker writes no files
		syscall.RLIMIT_NOFILE: 16,
		dataLimit:             uint64(memory) * 2,
	}

	for res, v := range limits {
		if err := syscall.Setrlimit(res, &syscall.Rlimit{Cur: v, Max: v}); err != nil {
			return err
		}
	}

	return nil
}
