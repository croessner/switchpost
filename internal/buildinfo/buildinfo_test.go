// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package buildinfo

import (
	"runtime/debug"
	"testing"
)

func TestLineUsesVersion(t *testing.T) {
	saved := Version

	t.Cleanup(func() { Version = saved })

	Version = "1.2.3"

	if got, want := Line("switchpost-queue"), "switchpost-queue 1.2.3"; got != want {
		t.Fatalf("Line() = %q, want %q", got, want)
	}
}

func TestEmptyVersionFallsBackToDefault(t *testing.T) {
	saved := Version

	t.Cleanup(func() { Version = saved })

	Version = ""

	if got, want := Line("switchpost-receive"), "switchpost-receive dev"; got != want {
		t.Fatalf("Line() = %q, want %q", got, want)
	}
}

func TestDefaultIsDev(t *testing.T) {
	if DefaultVersion != "dev" {
		t.Fatalf("DefaultVersion = %q, want dev", DefaultVersion)
	}
}

// TestInstalled: only a fetched module names its version.
func TestInstalled(t *testing.T) {
	vcs := []debug.BuildSetting{{Key: "vcs", Value: "git"}}

	for want, info := range map[string]*debug.BuildInfo{
		"1.2.3":        {Main: debug.Module{Version: "v1.2.3"}},
		DefaultVersion: {Main: debug.Module{Version: "v1.2.4-0.20260102030405-abcdef012345"}, Settings: vcs},
	} {
		if got := installed(info); got != want {
			t.Errorf("%+v: %q, want %q", info.Main, got, want)
		}
	}

	if got := installed(&debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}); got != DefaultVersion {
		t.Errorf("no version: %q", got)
	}
}
