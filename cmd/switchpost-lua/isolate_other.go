// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

//go:build !linux && !darwin

package main

import "errors"

// isolate refuses platforms without a stated minimum isolation.
func isolate(int64) error { return errors.New("no isolation profile for this platform") }
