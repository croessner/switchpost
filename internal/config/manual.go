package config

import (
	"fmt"
	"io"
	"strings"

	"github.com/croessner/switchpost/internal/roff"
)

// manualExample is a small complete configuration; a test compiles it.
const manualExample = `core.postmaster: postmaster@example.org

tls.profiles:
  mx:
    tls.certificates:
      - tls.chain: "${file:/etc/switchpost/tls/chain.pem}"
        tls.private_key: "${file:/etc/switchpost/tls/key.pem}"

routing.routes:
  mailbox:
    routing.transport: lmtp
    smtp.next_hop: "unix:/run/mailbox/lmtp.sock"
    smtp.final_delivery: true

core.instances:
  mx:
    core.hostname: mx.example.org
    smtpd.listeners:
      inbound:
        smtpd.protocol: smtp
        smtpd.addresses: ["192.0.2.25"]
        smtpd.port: 25
        smtpd.tls_mode: starttls
        smtpd.tls_profile_ref: mx
    smtpd.inbound_domains:
      - smtpd.domain: example.org
        smtpd.route_ref: mailbox
    cleanup.staging:
      cleanup.directory: /var/spool/switchpost/staging
    queue.store:
      queue.type: file
      queue.directory: /var/spool/switchpost/queue
`

// manualIntro is the part of the page that is no field: it takes the version and then
// the example. docs/configuration.md has the details.
const manualIntro = `.\" Generated from the configuration schema; do not edit.
.TH SWITCHPOST.YAML 5 "" "SwitchPost %s" "SwitchPost"
.SH NAME
switchpost.yaml \- SwitchPost configuration file
.SH SYNOPSIS
.I /etc/switchpost/switchpost.yaml
.SH DESCRIPTION
Every SwitchPost program reads the same configuration and keeps the part its role needs. A program starts, and a reload takes effect, only when the whole configuration is valid. The option
.B \-\-config
names another file.
.PP
To check a file, and to see the values in effect with their origin:
.PP
.nf
switchpost\-receive config check
switchpost\-queue config show \-\-provenance
.fi
.SH FILE FORMAT
The file is one YAML document in UTF\-8. Anchors, aliases, merge keys, tags and duplicate keys are refused, and so is every field this page does not name.
.TP
.B Keys
A key is a module and a field joined by a dot, such as \fBsmtpd.port\fR. The nested form \fBsmtpd: {port: 25}\fR means the same; one mapping uses one form per module. Names the operator chooses, such as those of instances and routes, are taken as they are.
.TP
.B Values
Booleans are \fBtrue\fR or \fBfalse\fR. Durations are written like \fB30s\fR or \fB1h30m\fR. Quote a string that YAML would read as another type.
.TP
.B Protected values
Passwords and keys stay in files of their own. Such a field takes only \fB"${file:/absolute/path}"\fR.
.SH EXAMPLE
.nf
%s.fi
.SH INCLUDES, ENVIRONMENTS AND PATCHES
These keys stand at the top level of a file and steer how it is read.
.TP
.B core.includes
Files to read before this one, as the lists \fBcore.required\fR and \fBcore.optional\fR; \fBcore.env\fR holds the same two lists for each environment. Relative paths start in the directory of the file. Mappings merge key by key, and a later scalar or list replaces the earlier one.
.TP
.B core.env_ref
The environment whose files are read; allowed in the main file only.
.TP
.B core.patch
Changes to the merged files, in order. Each entry has \fBcore.op\fR (\fBadd\fR, \fBreplace\fR or \fBremove\fR), \fBcore.path\fR (a list with one segment per key, name or list index) and, except for \fBremove\fR, \fBcore.value\fR.
.SH FIELDS
Each heading is the path of a mapping, \fB<name>\fR stands for a name the operator chooses and \fB[]\fR for an entry of a list. A change takes effect at the next message, attempt or session, or needs a restart. The roles named are those that see the field. In a pager, a slash and the name of a field lead to it.
`

const manualEnd = `.SH ENVIRONMENT
.TP
.B SWITCHPOST_ENV
The environment when the main file has no \fBcore.env_ref\fR.
.TP
.B SWITCHPOST_LOGGING_FORMAT, SWITCHPOST_LOGGING_LEVEL
Replace \fBlogging.format\fR and \fBlogging.level\fR; the options \fB\-\-log\-format\fR and \fB\-\-log\-level\fR replace both.
.SH FILES
.TP
.I /etc/switchpost/switchpost.yaml
The main configuration file.
.SH SEE ALSO
.BR switchpost\-cleanup (8),
.BR switchpost\-deliver (8),
.BR switchpost\-jmap (8),
.BR switchpost\-lookup (8),
.BR switchpost\-mcp (8),
.BR switchpost\-queue (8),
.BR switchpost\-receive (8),
.BR switchpost\-tlsrpt (8)
.PP
docs/configuration.md explains the fields, and docs/switchpost.full.yaml shows them together.
`

// WriteManual writes the manual page switchpost.yaml(5) of the given version. Its
// fields come from the same walk as those of WriteReference.
func WriteManual(w io.Writer, version string) error {
	var b strings.Builder

	fmt.Fprintf(&b, manualIntro, roff.Escape(version), roff.Escape(manualExample))

	walkReference(rootSpec(), nil, func(path []string, fields []referenceField) {
		title := "Top level"
		if len(path) > 0 {
			title = strings.ReplaceAll(roff.Escape(strings.Join(path, " → ")), "→", "\\(->")
		}

		fmt.Fprintf(&b, ".SS %s\n", title)

		for _, f := range fields {
			def := ""

			switch {
			case f.required:
				def = " Required."
			case f.def != "":
				def = " Default: " + f.def + "."
			}

			value := strings.ReplaceAll(f.value, "`", "")
			facts := "Value: " + value + "." + def + " Change: " + f.change + ". Roles: " + f.roles + "."
			fmt.Fprintf(&b, ".TP\n.B %s\n%s\n.br\n%s\n", roff.Escape(f.key), roff.Escape(f.text), roff.Escape(facts))
		}
	})

	b.WriteString(manualEnd)

	_, err := io.WriteString(w, b.String())

	return err
}
