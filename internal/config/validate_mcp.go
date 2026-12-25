package config

import (
	"net/url"
	"path"
	"reflect"
	"slices"
	"strings"
)

// mcpPathChars may stand in the path of mcp.resource, which becomes a route of
// the listener.
const mcpPathChars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~/"

// validateMCP checks the MCP endpoint (M19): nobody reaches it without TLS, no
// token is accepted without its issuer, client and person, and every
// instance is known.
func validateMCP(c *Config, fail func(Code, Path, string, ...Source)) {
	svc, sp := c.MCPService, Path{"mcp.service"}
	if svc.Listen == "" {
		idle := MCPService{OAuth: svc.OAuth, Limits: svc.Limits}
		if !reflect.DeepEqual(svc, idle) || svc.OAuth.Resource != "" {
			fail(CodeRequired, sp.Child("mcp.listen"), "the endpoint's listen address")
		}

		return
	}

	validateMCPTransport(c, svc, sp, fail)
	validateMCPOAuth(c, svc.OAuth, sp.Child("mcp.oauth"), fail)
	validateMCPPrincipals(svc, sp.Child("mcp.principals"), fail)

	if svc.Limits.PerPrincipal > svc.Limits.Concurrent {
		fail(CodeConflict, sp.Child("mcp.limits").Child("mcp.max_concurrent_per_principal"), "at most mcp.max_concurrent")
	}

	if len(svc.Instances) == 0 {
		fail(CodeRequired, sp.Child("mcp.instances"), "at least one instance to ask")
	}

	for _, name := range sortedKeys(svc.Instances) {
		// An instance of this file has its sockets where it says.
		in, ok := c.Instances[name]
		if ok && in.RuntimeDirectory != "" && in.RuntimeDirectory != svc.Instances[name].RuntimeDirectory {
			fail(CodeConflict, sp.Child("mcp.instances").Child(name).Child("mcp.runtime_directory"), "core.runtime_directory of the instance of this name")
		}
	}
}

// validateMCPTransport requires that TLS protects the tokens on the way: at the
// listener or at a proxy in front of it.
func validateMCPTransport(c *Config, svc MCPService, sp Path, fail func(Code, Path, string, ...Source)) {
	at := sp.Child("mcp.tls_profile_ref")

	switch p, ok := c.TLS[string(svc.TLSProfile)]; {
	case svc.TLSProfile == "":
		if len(svc.TrustedProxies) == 0 {
			fail(CodeRequired, sp.Child("mcp.trusted_proxies"), "the proxies that end TLS, or mcp.tls_profile_ref for a listener with TLS")
		}
	case !ok:
		fail(CodeUnknownReference, at, "the name of a tls.profiles entry")
	case len(p.Certificates) == 0:
		fail(CodeConflict, at, "a profile with a server certificate")
	case p.ClientCRLFile != "" || !slices.Contains([]string{"none", "require_and_verify"}, p.ClientAuth):
		fail(CodeValueNotImplemented, at, "a profile with tls.client_auth none or require_and_verify and no tls.client_crl_file; only SMTP listeners do more")
	}

	for i, h := range svc.AllowedHosts {
		if h == "" || strings.ContainsAny(h, "/ @,") {
			fail(CodeInvalidValue, sp.Child("mcp.allowed_hosts").Index(i), "a host or host:port")
		}
	}

	for i, o := range svc.AllowedOrigins {
		if u, err := url.Parse(o); err != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery {
			fail(CodeInvalidValue, sp.Child("mcp.allowed_origins").Index(i), "an origin such as https://app.example.org, without a path")
		}
	}
}

// mcpRoute reports whether the path can be a route beside the metadata, which
// stands under /.well-known (RFC 8615).
func mcpRoute(p string) bool {
	if p == "" || p == "/" {
		return true
	}

	return strings.Trim(p, mcpPathChars) == "" && !strings.Contains(p, "//") && path.Clean(p) == strings.TrimSuffix(p, "/") && !strings.HasPrefix(p+"/", "/.well-known/")
}

func validateMCPOAuth(c *Config, o MCPOAuth, op Path, fail func(Code, Path, string, ...Source)) {
	for _, r := range []struct {
		key, expected string
		missing       bool
	}{
		{"mcp.resource", "the public URL of the endpoint", o.Resource == ""},
		{"mcp.issuer", "the issuer of the tokens", o.Issuer == ""},
		{"mcp.clients", "the OAuth clients whose tokens are accepted", len(o.Clients) == 0},
		{"mcp.introspection_url", "the issuer's token introspection endpoint", o.IntrospectionURL == ""},
		{"mcp.client_id", "the client that owns the resource at the issuer", o.ClientID == ""},
		{"mcp.client_secret", "the secret of mcp.client_id", !o.ClientSecret.IsSet()},
	} {
		if r.missing {
			fail(CodeRequired, op.Child(r.key), r.expected)
		}
	}

	if u, err := url.Parse(o.Resource); err == nil && (u.RawQuery != "" || u.ForceQuery || u.RawPath != "" || !mcpRoute(u.Path)) {
		fail(CodeInvalidValue, op.Child("mcp.resource"), "a URL without a query, with a path of letters, digits and -._~/ in its shortest form and outside /.well-known")
	}

	validateMCPAdmitted(o, op, fail)

	if _, ok := c.TLS[string(o.TLSProfile)]; o.TLSProfile != "" && !ok {
		fail(CodeUnknownReference, op.Child("mcp.tls_profile_ref"), "the name of a tls.profiles entry")
	}
}

// validateMCPAdmitted checks the scopes and clients a token is compared with.
func validateMCPAdmitted(o MCPOAuth, op Path, fail func(Code, Path, string, ...Source)) {
	for i, s := range o.Scopes {
		// RFC 6749 §3.3 scope-token.
		if s == "" || strings.ContainsFunc(s, func(r rune) bool { return r < 0x21 || r > 0x7e || r == '"' || r == '\\' }) {
			fail(CodeInvalidValue, op.Child("mcp.scopes").Index(i), "a scope: printable ASCII without spaces, quotes or backslashes")
		}
	}

	if i := slices.Index(o.Clients, ""); i >= 0 {
		fail(CodeInvalidValue, op.Child("mcp.clients").Index(i), "a client ID")
	}
}

func validateMCPPrincipals(svc MCPService, pp Path, fail func(Code, Path, string, ...Source)) {
	if len(svc.Principals) == 0 {
		fail(CodeRequired, pp, "at least one person or group")
	}

	for i, p := range svc.Principals {
		if (p.Identity == "") == (p.Group == "") {
			fail(CodeConflict, pp.Index(i), "exactly one of mcp.identity and mcp.group")
		}

		for j, in := range p.Instances {
			if _, ok := svc.Instances[in]; !ok {
				fail(CodeUnknownReference, pp.Index(i).Child("mcp.instances").Index(j), "the name of an mcp.instances entry of mcp.service")
			}
		}
	}
}
