package config

import "testing"

// serviceOnly are configurations of the programs that belong to no instance.
var serviceOnly = map[string]string{
	"tlsrpt": `dns.profiles:
  local:
    dns.servers: ["127.0.0.1"]
    dns.transport: udp
tls.profiles:
  batches:
    tls.client_auth: require_and_verify
    tls.client_ca_file: "/run/secrets/ca.pem"
    tls.certificates:
      - tls.chain: "${file:/run/secrets/c.pem}"
        tls.private_key: "${file:/run/secrets/k.pem}"
tlsrpt.service:
  tlsrpt.listen: "127.0.0.1:9443"
  tlsrpt.tls_profile_ref: batches
  tlsrpt.dns_profile_ref: local
`,
	"mcp": `mcp.service:
  mcp.listen: "127.0.0.1:9097"
  mcp.trusted_proxies: ["127.0.0.1/32"]
  mcp.allowed_hosts: ["mail.example.test"]
  mcp.oauth:
    mcp.resource: "https://mail.example.test/mcp"
    mcp.issuer: "https://login.example.test"
    mcp.clients: ["cli"]
    mcp.introspection_url: "https://login.example.test/introspect"
    mcp.client_id: "sp"
    mcp.client_secret: "${file:/run/secrets/secret}"
  mcp.principals:
    - mcp.group: "ops"
      mcp.instances: [mx]
  mcp.instances:
    mx:
      mcp.runtime_directory: "/run/switchpost/mx"
`,
	"jmap": `postgresql.profiles:
  jmap:
    postgresql.endpoint: "/run/postgresql/.s.PGSQL.5432"
    postgresql.database: switchpost
    postgresql.username: sp-jmap
tls.profiles:
  server:
    tls.certificates:
      - tls.chain: "${file:/run/secrets/c.pem}"
        tls.private_key: "${file:/run/secrets/k.pem}"
nauthilus.profiles:
  login:
    nauthilus.password:
      nauthilus.endpoint: "127.0.0.1:9444"
      nauthilus.tls_profile_ref: server
      nauthilus.service_auth:
        nauthilus.method: bearer
        nauthilus.token: "${file:/run/secrets/token}"
jmap.service:
  jmap.listen: "127.0.0.1:9446"
  jmap.tls_profile_ref: server
  jmap.public_url: "https://mail.example.test"
  jmap.storage_profile_ref: jmap
  jmap.authentication:
    jmap.nauthilus_profile_ref: login
  jmap.mail_store:
    jmap.session_url: "https://store.example.test/jmap/session"
  jmap.handoff:
    jmap.endpoint: "127.0.0.1:9445"
    jmap.instance: submission
    jmap.tls_profile_ref: server
`,
}

// TestServiceWithoutInstance: a service that is no part of an instance loads
// without one, and nothing else does.
func TestServiceWithoutInstance(t *testing.T) {
	for role, src := range serviceOnly {
		g, diags := compileBytes("switchpost.yaml", []byte(src), Options{Offline: true})
		if g == nil {
			t.Errorf("%s: %v", role, diags)

			continue
		}

		if v := g.View(role); len(v.Instances) != 0 {
			t.Errorf("%s: instances %v", role, v.Instances)
		}

		// An entry that is there has to be complete.
		if _, diags = compileBytes("switchpost.yaml", []byte(src+"core.instances: {}\n"), Options{Offline: true}); !hasDiag(diags, CodeEmptyList, "core.instances") {
			t.Errorf("%s: empty core.instances: %v", role, diags)
		}
	}

	// Defaults of a service and what only the roles of an instance use do
	// not replace an instance.
	for _, src := range []string{
		"logging.format: json\n",
		"core.postmaster: \"postmaster@example.test\"\n",
		"mcp.service:\n  mcp.limits:\n    mcp.max_concurrent: 4\n",
	} {
		if g, diags := compileString(src); g != nil || !hasDiag(diags, CodeRequired, "core.instances") {
			t.Errorf("%q: %v", src, diags)
		}
	}
}
