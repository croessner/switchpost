// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Package buildinfo holds the build version shared by every SwitchPost program.
//
// Make sets Version for all role programs through the Go linker:
//
//	go build -ldflags "-X github.com/croessner/switchpost/internal/buildinfo.Version=1.2.3"
//
// A build without an explicit version reports DefaultVersion.
package buildinfo

// DefaultVersion is reported by local builds that did not receive VERSION.
const DefaultVersion = "dev"

// Version is the externally supplied build version. It must stay a plain
// string variable so that the linker can replace it.
var Version = DefaultVersion

// Line returns the single version line that a program prints for --version,
// for example "switchpost-queue 1.2.3".
func Line(program string) string {
	return program + " " + Effective()
}

// Effective returns Version, or DefaultVersion if the linker set it empty.
func Effective() string {
	if Version == "" {
		return DefaultVersion
	}

	return Version
}
