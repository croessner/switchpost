package config

import (
	"net/netip"
	"net/url"
	"regexp"
)

// dkim2Tenant is the daemon's tenant pattern (SigningContext).
var dkim2Tenant = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

// dotAtom is an RFC 5321 dot-string local part.
var dotAtom = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$")

// validateDKIM2 checks dkim2.daemon (M3.5 WP-7c2, WP-7c3): an enabled daemon
// needs a loopback endpoint, a tenant and an operation, and signing
// needs its capability.
func validateDKIM2(c *Config, fail func(Code, Path, string, ...Source)) {
	// Capability files by route across every instance.
	used := map[string]string{}

	for _, name := range sortedKeys(c.Instances) {
		d := c.Instances[name].DKIM2
		p := Path{"core.instances", name, "dkim2.daemon"}

		if !d.Enabled {
			continue
		}

		if !validDKIM2Endpoint(d.Endpoint) {
			fail(CodeInvalidValue, p.Child("dkim2.endpoint"), "http://<loopback IP>:<port> without a path: the daemon's loopback listener")
		}

		if !dkim2Tenant.MatchString(d.Tenant) {
			fail(CodeInvalidValue, p.Child("dkim2.tenant"), "a daemon tenant: lower case letters, digits, '.', '_' or '-', at most 128")
		}

		if d.WorkingSetBytes < signCharge*d.MessageBytes {
			fail(CodeConflict, p.Child("dkim2.working_set_bytes"), "at least four times dkim2.message_bytes: one copy of the largest message must fit")
		}

		validateDKIM2Operations(d, p, used, fail)
	}
}

// validateDKIM2Operations checks that an enabled daemon has an operation
// and each operation its own capability file. used maps each capability
// file named so far, in any instance, to its route's key: instances may
// share one route's file, never one file for two routes, so a role never
// reads another role's capability.
func validateDKIM2Operations(d DKIM2Daemon, p Path, used map[string]string, fail func(Code, Path, string, ...Source)) {
	if !d.Sign && !d.Verify && !d.SignReports && !d.Forward {
		fail(CodeConflict, p.Child("dkim2.sign"), "dkim2.sign, dkim2.verify, dkim2.sign_reports or dkim2.forward: an enabled daemon without an operation does nothing")
	}

	if d.Forward && !dotAtom.MatchString(d.ForwardReturn) {
		fail(CodeInvalidValue, p.Child("dkim2.forward_return"), "the local part of the forwarder-owned reverse-path, a dot-atom such as forward-bounces")
	}

	// One file per route: a leaked value must not open another
	// route (dkim2d "HTTP Security Boundary").
	if !d.Forward && d.BatchReviseCapability.FilePath() != "" {
		fail(CodeConflict, p.Child("dkim2.batch_revise_capability"), "dkim2.forward: batch revision revises forwarded copies")
	}

	// The batch capability is optional: without it fan-outs leave
	// unrevised (M3.5 WP-7c4c).
	batch := d.BatchReviseCapability.FilePath()

	for _, c := range []struct {
		on         bool
		key, route string
		file       string
	}{
		{d.Sign, "dkim2.sign_capability", "sign", d.SignCapability.FilePath()},
		{d.Verify, "dkim2.process_capability", "process", d.ProcessCapability.FilePath()},
		{d.SignReports, "dkim2.dsn_capability", "SwitchPost DSN", d.DSNCapability.FilePath()},
		{d.Forward, "dkim2.revise_capability", "revise", d.ReviseCapability.FilePath()},
		{d.Forward && batch != "", "dkim2.batch_revise_capability", "batch revise", batch},
	} {
		switch other, ok := used[c.file]; {
		case !c.on:
		case c.file == "":
			fail(CodeRequired, p.Child(c.key), "the protected file of the "+c.route+" route's 32-byte capability")
		case ok && other != c.key:
			fail(CodeConflict, p.Child(c.key), "another file than "+other)
		default:
			used[c.file] = c.key
		}
	}
}

// warnSigningLimit warns when the daemon's limit is below the message
// limit: a larger submission is accepted and fails with dkim2.too_large
// on its first attempt, after the client got 250; a
// larger incoming message is refused unverified (M3.5 WP-7c3).
func warnSigningLimit(d *decoder, in Instance, ip Path, at func(Path) Source) {
	if !in.DKIM2.Enabled || (!in.DKIM2.Sign && !in.DKIM2.Verify && !in.DKIM2.Forward) || in.DKIM2.MessageBytes >= in.Limits.MaxMessageBytes {
		return
	}

	p := ip.Child("dkim2.daemon").Child("dkim2.message_bytes")
	d.diags = append(d.diags, Diagnostic{
		Level: LevelWarning, Code: CodeSigningLimit, Path: p,
		Expected: "at least smtpd.limits.smtpd.max_message_bytes, or mail between the two is refused: a submission bounces, an incoming message gets 552 5.3.4", Source: at(p),
	})
}

// signCharge is what deliver holds per signed octet: the copy, its
// base64 JSON request and the signed result (deliver.signCharge).
const signCharge = 4

// validDKIM2Endpoint accepts http://<loopback literal>:<port>.
func validDKIM2Endpoint(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return false
	}

	ap, err := netip.ParseAddrPort(u.Host)

	return err == nil && ap.Addr().IsLoopback() && ap.Addr().Zone() == "" && !ap.Addr().Is4In6() && ap.Port() != 0
}
