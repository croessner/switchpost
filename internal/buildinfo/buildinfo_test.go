// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package buildinfo

import "testing"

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
