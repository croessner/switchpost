// Package dnsprofile builds a trusted validating resolver from a
// configured dns.profiles entry (M3.4 WP-2b). Deliver and the TLS
// reporting service share it.
package dnsprofile

import (
	"fmt"
	"net"
	"strconv"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/credfile"
	"github.com/croessner/switchpost/internal/dnsres"
	"github.com/croessner/switchpost/internal/dnssec"
)

// New returns the resolver of profile name in c.
func New(c config.Config, name config.Ref) (*dnsres.Resolver, error) {
	p, ok := c.DNS[string(name)]
	if !ok {
		return nil, fmt.Errorf("dns profile %s: not configured", name)
	}

	port := p.Port
	if port == 0 {
		port = 53
		if p.Transport == dnsres.TransportTLS {
			port = 853
		}
	}

	prof := dnsres.Profile{Transport: p.Transport, Attempts: int(p.Attempts), Timeout: p.Timeout.Std(), CacheEntries: int(p.CacheEntries), CacheTTL: p.CacheTTL.Std()}
	for _, s := range p.Servers {
		prof.Servers = append(prof.Servers, net.JoinHostPort(s, strconv.FormatInt(port, 10)))
	}

	if p.DNSSEC == "local_validator" {
		anchors, err := trustAnchors(p.TrustAnchorFile)
		if err != nil {
			return nil, fmt.Errorf("dns profile %s: %w", name, err)
		}

		prof.Anchors = anchors
	}

	if p.Transport == dnsres.TransportTLS {
		cfg, err := credfile.ClientTLS(c.TLS[string(p.TLSProfile)], p.ServerName)
		if err != nil {
			return nil, fmt.Errorf("dns profile %s: %w", name, err)
		}

		prof.TLS = cfg
	}

	return dnsres.New(prof)
}

// trustAnchors reads the anchor file; without one the root's own hold.
func trustAnchors(path string) ([]*dnssec.Anchor, error) {
	if path == "" {
		return dnssec.RootAnchors(), nil
	}

	b, err := credfile.ReadPEM(path)
	if err != nil {
		return nil, fmt.Errorf("dns.trust_anchor_file: %w", err)
	}

	return dnssec.ParseAnchors(string(b))
}
