package config

import "testing"

// TestSTSStateRequired (release gate 18): an instance with a resolver
// profile must name the directory that keeps its MTA-STS policies.
func TestSTSStateRequired(t *testing.T) {
	c := &Config{
		DNS:       map[string]DNSProfile{"r": {Servers: []string{"127.0.0.1"}, Transport: "udp", Attempts: 1}},
		Instances: map[string]Instance{"mx1": {DNSProfile: "r"}},
	}

	var got []string

	fail := func(code Code, p Path, _ string, _ ...Source) {
		if code == CodeRequired {
			got = append(got, p.String())
		}
	}

	validateDNS(c, fail)

	if len(got) != 1 || got[0] != "core.instances/mx1/smtp.sts_state_directory" {
		t.Fatalf("diagnostics %v", got)
	}

	got = nil
	in := c.Instances["mx1"]
	in.STSStateDirectory = "/var/lib/switchpost/sts"
	c.Instances["mx1"] = in

	validateDNS(c, fail)

	if len(got) != 0 {
		t.Fatalf("with a directory: %v", got)
	}
}
