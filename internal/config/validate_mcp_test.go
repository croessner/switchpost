package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMCPService (M19): the endpoint's load checks.
func TestMCPService(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	base := readFixture(t, "valid.yaml")
	valid := strings.Replace(base, "logging.format: json", `logging.format: json
tls.profiles:
  client:
    tls.ca_file: "/etc/switchpost/ca.pem"
mcp.service:
  mcp.listen: "127.0.0.1:9097"
  mcp.metrics_listen: "127.0.0.1:9469"
  mcp.trusted_proxies: ["127.0.0.1/32"]
  mcp.allowed_hosts: ["mail.example.test"]
  mcp.allowed_origins: ["https://app.example.test"]
  mcp.oauth:
    mcp.resource: "https://mail.example.test/switchpost/mcp"
    mcp.issuer: "https://login.example.test"
    mcp.clients: ["cli"]
    mcp.scopes: ["mail:read"]
    mcp.introspection_url: "https://login.example.test/introspect"
    mcp.tls_profile_ref: client
    mcp.client_id: "sp"
    mcp.client_secret: "${file:`+secret+`}"
  mcp.principals:
    - mcp.group: "ops"
      mcp.instances: [mx]
  mcp.limits:
    mcp.max_concurrent: 4
  mcp.instances:
    mx:
      mcp.runtime_directory: "/run/switchpost/mx"`, 1)

	g := mustCompile(t, valid)

	svc := g.View("mcp").MCPService
	if svc.Limits.PerPrincipal != 2 || svc.Limits.Timeout.Std().Seconds() != 15 || svc.OAuth.PrincipalClaim != "sub" || svc.Instances["mx"].QueueUID != -1 {
		t.Fatalf("defaults: %+v", svc)
	}

	if g.View("receive").MCPService.Listen != "" {
		t.Fatal("the receive view sees the endpoint")
	}

	if got := (MCPOAuth{}).EffectiveScopes(); len(got) != 1 || got[0] != DefaultMCPScope {
		t.Fatalf("default scopes %v", got)
	}

	const at = "mcp.service/"

	for name, tc := range map[string]struct {
		old, new string
		code     Code
		path     string
	}{
		"no address":                  {`  mcp.listen: "127.0.0.1:9097"` + "\n", "", CodeRequired, at + "mcp.listen"},
		"taken address":               {`"127.0.0.1:9469"`, `"127.0.0.1:9097"`, CodeConflict, at + "mcp.metrics_listen"},
		"neither TLS nor a proxy":     {`  mcp.trusted_proxies: ["127.0.0.1/32"]` + "\n", "", CodeRequired, at + "mcp.trusted_proxies"},
		"unknown listener profile":    {`  mcp.metrics_listen`, "  mcp.tls_profile_ref: other\n  mcp.metrics_listen", CodeUnknownReference, at + "mcp.tls_profile_ref"},
		"listener without a key":      {`  mcp.metrics_listen`, "  mcp.tls_profile_ref: client\n  mcp.metrics_listen", CodeConflict, at + "mcp.tls_profile_ref"},
		"host with a path":            {`"mail.example.test"]`, `"mail.example.test/x"]`, CodeInvalidValue, at + "mcp.allowed_hosts/0"},
		"origin with a path":          {`"https://app.example.test"`, `"https://app.example.test/x"`, CodeInvalidValue, at + "mcp.allowed_origins/0"},
		"resource with a query":       {`/switchpost/mcp"`, `/switchpost/mcp?a=1"`, CodeInvalidValue, at + "mcp.oauth/mcp.resource"},
		"resource is the metadata":    {`/switchpost/mcp"`, `/.well-known/oauth-protected-resource"`, CodeInvalidValue, at + "mcp.oauth/mcp.resource"},
		"resource with two slashes":   {`/switchpost/mcp"`, `/switchpost//mcp"`, CodeInvalidValue, at + "mcp.oauth/mcp.resource"},
		"resource of slashes":         {`/switchpost/mcp"`, `//"`, CodeInvalidValue, at + "mcp.oauth/mcp.resource"},
		"optional client certificate": {`mcp.service:`, "  asks:\n    tls.client_auth: request\n    tls.certificates:\n      - tls.chain: \"${file:" + secret + "}\"\n        tls.private_key: \"${file:" + secret + "}\"\nmcp.service:\n  mcp.tls_profile_ref: asks", CodeValueNotImplemented, at + "mcp.tls_profile_ref"},
		"resource with dots":          {`/switchpost/mcp"`, `/switchpost/../mcp"`, CodeInvalidValue, at + "mcp.oauth/mcp.resource"},
		"resource with a wildcard":    {`/switchpost/mcp"`, `/{x}"`, CodeInvalidValue, at + "mcp.oauth/mcp.resource"},
		"plain introspection":         {`"https://login.example.test/introspect"`, `"http://login.example.test/introspect"`, CodeInvalidValue, at + "mcp.oauth/mcp.introspection_url"},
		"no issuer":                   {`    mcp.issuer: "https://login.example.test"` + "\n", "", CodeRequired, at + "mcp.oauth/mcp.issuer"},
		"no secret":                   {`    mcp.client_secret: "${file:` + secret + `}"` + "\n", "", CodeRequired, at + "mcp.oauth/mcp.client_secret"},
		"no clients":                  {`    mcp.clients: ["cli"]` + "\n", "", CodeRequired, at + "mcp.oauth/mcp.clients"},
		"empty client":                {`["cli"]`, `["cli", ""]`, CodeInvalidValue, at + "mcp.oauth/mcp.clients/1"},
		"two scopes in one":           {`["mail:read"]`, `["mail:read admin"]`, CodeInvalidValue, at + "mcp.oauth/mcp.scopes/0"},
		"unknown issuer profile":      {`mcp.tls_profile_ref: client`, `mcp.tls_profile_ref: other`, CodeUnknownReference, at + "mcp.oauth/mcp.tls_profile_ref"},
		"person and group":            {`    - mcp.group: "ops"`, "    - mcp.identity: \"anna\"\n      mcp.group: \"ops\"", CodeConflict, at + "mcp.principals/0"},
		"neither person nor group":    {`    - mcp.group: "ops"`, `    - mcp.group: ""`, CodeConflict, at + "mcp.principals/0"},
		"unknown granted instance":    {`mcp.instances: [mx]`, `mcp.instances: [mx, other]`, CodeUnknownReference, at + "mcp.principals/0/mcp.instances/1"},
		"more per person than all":    {`mcp.max_concurrent: 4`, `mcp.max_concurrent: 1`, CodeConflict, at + "mcp.limits/mcp.max_concurrent_per_principal"},
		"other directory than core":   {`    core.hostname: "mx.example.test"`, "    core.hostname: \"mx.example.test\"\n    core.runtime_directory: \"/run/switchpost/other\"", "", ""},
	} {
		if !strings.Contains(valid, tc.old) {
			t.Fatalf("%s: fixture lacks %q", name, tc.old)
		}

		_, diags := compileString(strings.Replace(valid, tc.old, tc.new, 1))
		if tc.code == "" {
			// The fixture's own instance has another name, so nothing contradicts.
			if len(diags) > 0 {
				t.Errorf("%s: %v", name, diags)
			}

			continue
		}

		if !hasDiag(diags, tc.code, tc.path) {
			t.Errorf("%s: %v", name, diags)
		}
	}

	same := strings.NewReplacer("    mx:\n", "    \"mx.Kunde.example\":\n", "[mx]", `["mx.Kunde.example"]`,
		`    core.hostname: "mx.example.test"`, "    core.hostname: \"mx.example.test\"\n    core.runtime_directory: \"/run/switchpost/other\"").Replace(valid)
	if _, diags := compileString(same); !hasDiag(diags, CodeConflict, at+"mcp.instances/mx.Kunde.example/mcp.runtime_directory") {
		t.Errorf("another directory than the instance's own: %v", diags)
	}
}
