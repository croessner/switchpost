package config

import (
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
)

// The checks of the internal gRPC handoff (M8.1, ARCHITECTURE "Relay hosts
// for gRPC and SMTP", "Service authentication on the internal gRPC relay
// host").

// validateRouteGRPC checks a route's transport-specific fields: a grpc route
// has a relay host, a complete login of one method and nothing of SMTP; any
// other route has none of it.
func validateRouteGRPC(c *Config, r Route, p Path, fail func(Code, Path, string, ...Source)) {
	if r.Transport != "grpc" {
		if setsGRPC(r) {
			fail(CodeConflict, p, "grpc.* settings with routing.transport: grpc only")
		}

		return
	}

	if host, port, err := net.SplitHostPort(r.GRPCEndpoint); err != nil || host == "" || port == "" {
		fail(CodeRequired, p.Child("grpc.endpoint"), "the relay host's host:port")
	}

	if !relayName(r.GRPCDestination) {
		fail(CodeRequired, p.Child("grpc.destination_instance"), "the name of the instance behind the endpoint: letters, digits, '.', '_', ':' and '-'")
	}

	if r.FinalDelivery {
		fail(CodeConflict, p.Child("smtp.final_delivery"), "false: a handoff to another instance is no final delivery")
	}

	if setsSMTP(r) {
		fail(CodeConflict, p, "no smtp.* TLS, login, source binding, EHLO name or destination limit on a grpc route: TLS and the service login are part of the handoff, and it uses no external RCPT budget")
	}

	validateGRPCProfile(c, r.GRPCTLSProfile, p.Child("grpc.tls_profile_ref"), false, fail)
	validateGRPCAuth(c, r.GRPCAuth, p.Child("grpc.auth"), fail)
}

func setsGRPC(r Route) bool {
	return r.GRPCEndpoint != "" || r.GRPCDestination != "" || r.GRPCTLSProfile != "" || r.GRPCAuth.Method != "" || r.GRPCAuth.ServiceID != "" || r.GRPCAuth.Secret.IsSet() || r.GRPCKeepalive.Interval != 0 || changesGRPC(r)
}

var defaultRoute = defaultsOf[Route]()

// defaultsOf is a T of which nothing was configured.
func defaultsOf[T any]() func() T {
	return sync.OnceValue(func() T {
		var v T

		sp := buildSpec(reflect.TypeFor[T]())
		(&decoder{}).decodeStruct(sp, nil, reflect.ValueOf(&v).Elem(), nil, nil)

		return v
	})
}

// changesGRPC reports a bound other than its default, which every route has.
func changesGRPC(r Route) bool {
	d := defaultRoute()

	if r.GRPCTimeout == 0 {
		return false // a built-in route, which nobody configured
	}

	return r.GRPCTimeout != d.GRPCTimeout || r.GRPCIdle != d.GRPCIdle || r.GRPCWindow != d.GRPCWindow || r.GRPCMaxCalls != d.GRPCMaxCalls || r.GRPCKeepalive != d.GRPCKeepalive
}

func setsSMTP(r Route) bool {
	return r.TLSPolicy != "" || r.TLSProfile != "" || r.Auth.Set() || r.BindIPv4 != "" || r.BindIPv6 != "" || r.EHLOName != "" || r.DestinationLimitMap != "" || r.DefaultDestinationLimit != ""
}

// relayName is an identifier the handoff contract carries.
func relayName(s string) bool {
	return s != "" && len(s) <= 128 && !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("._:-", r)
	})
}

func validateGRPCProfile(c *Config, ref Ref, p Path, cert bool, fail func(Code, Path, string, ...Source)) {
	if ref == "" {
		if cert {
			fail(CodeRequired, p, "the tls.profiles entry with the certificate")
		}

		return
	}

	t, ok := c.TLS[string(ref)]

	switch {
	case !ok:
		fail(CodeUnknownReference, p, "the name of a tls.profiles entry")
	case cert && len(t.Certificates) == 0:
		fail(CodeConflict, p, "a TLS profile with tls.certificates")
	}
}

// validateGRPCAuth requires the fields of the chosen method and refuses
// those of another: there is no fallback between methods.
func validateGRPCAuth(c *Config, a GRPCAuth, p Path, fail func(Code, Path, string, ...Source)) {
	if a.Method == "" {
		fail(CodeRequired, p.Child("grpc.method"), "the service login: shared_secret, mtls or oauth2")

		return
	}

	if !relayName(a.ServiceID) {
		fail(CodeRequired, p.Child("grpc.service_id"), "the service's name at the relay host")
	}

	if (a.Method == "shared_secret") != a.Secret.IsSet() {
		fail(CodeConflict, p.Child("grpc.secret"), "the key exactly with grpc.method: shared_secret")
	}

	if a.Method == "mtls" || a.TLSProfile != "" {
		if a.Method != "mtls" {
			fail(CodeConflict, p.Child("grpc.tls_profile_ref"), "a client certificate with grpc.method: mtls only")
		}

		validateGRPCProfile(c, a.TLSProfile, p.Child("grpc.tls_profile_ref"), true, fail)
	}

	validateGRPCGrant(a, p, fail)
	validateGRPCProfile(c, a.TokenTLSProfile, p.Child("grpc.token_tls_profile_ref"), false, fail)
}

func validateGRPCGrant(a GRPCAuth, p Path, fail func(Code, Path, string, ...Source)) {
	complete := a.TokenURL != "" && a.ClientID != "" && a.ClientSecret.IsSet()
	some := a.TokenURL != "" || a.ClientID != "" || a.ClientSecret.IsSet() || len(a.Scopes) > 0 || a.TokenTLSProfile != ""

	switch {
	case a.Method != "oauth2" && some:
		fail(CodeConflict, p, "the client credentials grant with grpc.method: oauth2 only")
	case a.Method == "oauth2" && !complete:
		fail(CodeRequired, p, "grpc.token_url, grpc.client_id and grpc.client_secret for grpc.method: oauth2")
	}
}

// validateGRPCRelay checks the receiving side of an instance.
func validateGRPCRelay(c *Config, in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	validatePerService(in, ip, fail)

	// Reserved also without the listener: a relay rule for it trusts the
	// service login that only a handoff has.
	if _, taken := in.Listeners[GRPCListener]; taken {
		fail(CodeConflict, ip.Child("smtpd.listeners").Child(GRPCListener), "another name: rules name the relay listener "+GRPCListener)
	}

	r, p := in.GRPCRelay, ip.Child("grpc.relay")

	if r.Listen == "" {
		if len(r.Services) > 0 || r.TLSProfile != "" || len(r.Methods) > 0 {
			fail(CodeRequired, p.Child("grpc.listen"), "the listener's address and port")
		}

		return
	}

	validateGRPCProfile(c, r.TLSProfile, p.Child("grpc.tls_profile_ref"), true, fail)

	if len(r.Methods) == 0 {
		fail(CodeRequired, p.Child("grpc.allowed_methods"), "the login methods the listener accepts")
	}

	if len(r.Services) == 0 {
		fail(CodeRequired, p.Child("grpc.services"), "at least one source service")
	}

	accounts := map[string]string{}

	for _, name := range sortedKeys(r.Services) {
		s, sp := r.Services[name], p.Child("grpc.services").Child(name)

		validateGRPCRights(name, s, r, sp, fail)

		for i, a := range s.SMTPAccounts {
			if other, ok := accounts[a]; ok {
				fail(CodeConflict, sp.Child("grpc.smtp_accounts").Index(i), "an account of one service; "+other+" has it too")
			}

			accounts[a] = name
		}

		validateGRPCService(c, s, sp, fail)
	}

	if slices.Contains(r.Methods, "mtls") && c.TLS[string(r.TLSProfile)].ClientCAFile == "" {
		fail(CodeConflict, p.Child("grpc.tls_profile_ref"), "a TLS profile with tls.client_ca_file for the method mtls")
	}

	validateGRPCNames(r, p, fail)
}

// validateGRPCRights checks a service's name, methods and what it may do.
func validateGRPCRights(name string, s GRPCService, r GRPCRelay, sp Path, fail func(Code, Path, string, ...Source)) {
	if !relayName(name) || len(name) > 64 {
		fail(CodeInvalidValue, sp, "a service name of 1 to 64 letters, digits, '.', '_', ':' and '-'")
	}

	for i, m := range s.Methods {
		if !slices.Contains(r.Methods, m) {
			fail(CodeConflict, sp.Child("grpc.allowed_methods").Index(i), "a method the listener accepts")
		}
	}

	if slices.Contains(s.Permissions, "submit") && len(s.SourceInstances) == 0 {
		fail(CodeRequired, sp.Child("grpc.source_instances"), "the source instances whose jobs the service may hand over")
	}

	for i, q := range s.SourceInstances {
		if !relayName(q) {
			fail(CodeInvalidValue, sp.Child("grpc.source_instances").Index(i), "an instance name")
		}
	}
}

// validateGRPCService checks the credentials each permitted method needs.
func validateGRPCService(c *Config, s GRPCService, p Path, fail func(Code, Path, string, ...Source)) {
	if slices.Contains(s.Methods, "shared_secret") != s.Secret.IsSet() {
		fail(CodeConflict, p.Child("grpc.secret"), "the key exactly with the method shared_secret")
	}

	validateGRPCRotation(s, p, fail)

	if slices.Contains(s.Methods, "mtls") != (len(s.DNSSANs)+len(s.IPSANs) > 0) {
		fail(CodeConflict, p.Child("grpc.dns_sans"), "grpc.dns_sans or grpc.ip_sans exactly with the method mtls")
	}

	some := s.Issuer != "" || s.Audience != "" || s.Subject != "" || s.Scope != ""
	complete := s.Issuer != "" && s.Audience != "" && s.Subject != ""

	if oauth := slices.Contains(s.Methods, "oauth2"); oauth && !complete || !oauth && some {
		fail(CodeConflict, p.Child("grpc.issuer"), "grpc.issuer, grpc.audience and grpc.subject exactly with the method oauth2")
	}

	validateGRPCProfile(c, s.IssuerTLSProfile, p.Child("grpc.issuer_tls_profile_ref"), false, fail)
}

// validateGRPCRotation: the previous key of a rotation has an end.
func validateGRPCRotation(s GRPCService, p Path, fail func(Code, Path, string, ...Source)) {
	if s.PreviousSecret.IsSet() != (s.PreviousUntil != "") || s.PreviousSecret.IsSet() && !s.Secret.IsSet() {
		fail(CodeConflict, p.Child("grpc.previous_secret"), "the previous key beside grpc.secret and with grpc.previous_secret_valid_until")
	}

	if s.PreviousUntil != "" {
		if t, err := time.Parse(time.RFC3339, s.PreviousUntil); err != nil || !strings.HasSuffix(s.PreviousUntil, "Z") || t.IsZero() {
			fail(CodeInvalidValue, p.Child("grpc.previous_secret_valid_until"), "an absolute UTC time such as 2027-01-15T12:00:00Z")
		}
	}
}

// validateGRPCNames refuses a certificate name two services share.
func validateGRPCNames(r GRPCRelay, p Path, fail func(Code, Path, string, ...Source)) {
	seen := map[string]string{}

	for _, name := range sortedKeys(r.Services) {
		for _, san := range slices.Concat(r.Services[name].DNSSANs, r.Services[name].IPSANs) {
			k := strings.ToLower(san)
			if other, ok := seen[k]; ok {
				fail(CodeConflict, p.Child("grpc.services").Child(name), "a certificate name of one service only; "+other+" has "+san+" too")
			}

			seen[k] = name
		}
	}
}

func validatePerService(in Instance, ip Path, fail func(Code, Path, string, ...Source)) {
	q := in.PerService
	if q.MaxMessages+q.MaxRecipients+q.MaxBytes == 0 {
		return
	}

	if in.GRPCRelay.Listen == "" {
		fail(CodeConflict, ip.Child("routing.per_service"), "a quota per service with grpc.relay, whose services it counts")
	}
}

// GRPCListener is the name rules use for the relay listener in
// smtpd.listener_in_ref.
const GRPCListener = "grpc"
