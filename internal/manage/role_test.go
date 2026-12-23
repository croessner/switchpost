//go:build unix

package manage

import "testing"

// TestRenewsTLS (M16.3): a role renews the TLS profiles it builds with a generation,
// not the ones of what it opened once, and no other restart-class value.
func TestRenewsTLS(t *testing.T) {
	renews := RenewsTLS(nil, "", "daemon")

	for path, want := range map[string]bool{
		"tls.profiles/mail/tls.min_version": true, "tls.profiles/daemon2/tls.ca_file": true, "tls.profiles/daemon/tls.ca_file": false,
		"tls.profiles/daemon": false, "core.instances/mx1/queue.store": false,
	} {
		if renews(path) != want {
			t.Errorf("%s: %t", path, !want)
		}
	}
}
