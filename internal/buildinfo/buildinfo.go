// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

// Package buildinfo holds the build version shared by every SwitchPost program.
//
// Make sets Version for all role programs through the Go linker:
//
//	go build -ldflags "-X github.com/croessner/switchpost/internal/buildinfo.Version=1.2.3"
//
// A program that go install fetched reports the version of the module; any other
// build without an explicit version reports DefaultVersion.
package buildinfo

import (
	"runtime/debug"
	"strings"
)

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

// Effective returns Version where the linker set one, else the module's version, else
// DefaultVersion.
func Effective() string {
	if Version != "" && Version != DefaultVersion {
		return Version
	}

	info, ok := debug.ReadBuildInfo()
	if !ok {
		return DefaultVersion
	}

	return installed(info)
}

// installed is the version go install fetched. A build in a checkout has a version
// too, one derived from its last commit: that stays a local build.
func installed(info *debug.BuildInfo) string {
	for _, s := range info.Settings {
		if s.Key == "vcs" {
			return DefaultVersion
		}
	}

	if v, ok := strings.CutPrefix(info.Main.Version, "v"); ok {
		return v
	}

	return DefaultVersion
}
