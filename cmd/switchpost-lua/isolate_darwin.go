// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"errors"
	"os"
	"syscall"
)

// isolate applies the minimum isolation on macOS, a development
// platform: no core files, a few descriptors, an empty environment and
// the root directory. macOS does not enforce RLIMIT_DATA for mapped
// memory, so memory is bounded by the Go memory limit and the role's
// supervisor only.
func isolate(memory int64) error {
	if memory <= 0 {
		return errors.New("memory limit")
	}

	if len(os.Environ()) != 0 {
		return errors.New("environment not empty")
	}

	if err := os.Chdir("/"); err != nil {
		return err
	}

	for res, v := range map[int]uint64{syscall.RLIMIT_CORE: 0, syscall.RLIMIT_NOFILE: 16} {
		if err := syscall.Setrlimit(res, &syscall.Rlimit{Cur: v, Max: v}); err != nil {
			return err
		}
	}

	return nil
}
