// Package daemonconf builds the DKIM2 daemon client a role needs from its
// configuration: the endpoint, on loopback or on a private network inside
// TLS, and the capabilities of the role's own routes.
package daemonconf

import (
	"fmt"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/dkim2"
)

// Open builds the client of daemon d for the routes in caps.
func Open(d config.DKIM2Daemon, profiles map[string]config.TLSProfile, caps map[dkim2.Route]dkim2.Capability) (*dkim2.Client, error) {
	cfg := dkim2.Config{Endpoint: d.Endpoint, Timeout: d.Timeout.Std(), Capabilities: caps}

	if d.TLSProfile != "" {
		t, err := credfile.ClientTLS(profiles[string(d.TLSProfile)], d.ServerName)
		if err != nil {
			return nil, fmt.Errorf("dkim2.tls_profile_ref: %w", err)
		}

		cfg.TLS = t
	}

	c, err := dkim2.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("dkim2.daemon: %w", err)
	}

	return c, nil
}
