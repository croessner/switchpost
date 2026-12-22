package deliver

import (
	"crypto/tls"
	"net"
	"strconv"
	"strings"

	"github.com/croessner/switchpost/internal/ipc/queuewire"
	"github.com/croessner/switchpost/smtp"
)

// evidence describes the peer of a session for the attempt's record (M12.3):
// which host and address, what DNS and the policies said about it, and what
// the TLS session proved. It names no recipient and carries no peer text but
// the host name and the policy ID.
func (a *run) evidence(route Route, t *target, conn net.Conn, ct *smtp.ClientTLS, res smtp.Result) string {
	var b strings.Builder

	add := func(key, value string) {
		if value == "" {
			return
		}

		// A value never breaks the pairs apart.
		value = strings.Map(func(r rune) rune {
			if r <= ' ' || r > '~' || r == '=' {
				return '?'
			}

			return r
		}, value)

		if b.Len()+len(key)+len(value)+2 > queuewire.MaxEvidence {
			return
		}

		if b.Len() > 0 {
			b.WriteByte(' ')
		}

		b.WriteString(key + "=" + value)
	}

	if t != nil {
		add("host", t.host)
		add("addr", t.addr.String())
		add("mx", t.mxStatus)
		add("addr_dnssec", t.dane.status.String())

		if n := len(t.dane.tlsa); n > 0 {
			add("tlsa", strconv.Itoa(len(t.dane.records))+"/"+strconv.Itoa(n))
		}

		if p := t.dane.sts; p != nil {
			add("sts", p.Mode+":"+p.ID)
		}
	} else {
		add("host", hopHost(route.NextHop))

		if conn != nil && conn.RemoteAddr() != nil && conn.RemoteAddr().Network() == "tcp" {
			add("addr", hostOf(conn.RemoteAddr().String()))
		}
	}

	add("policy", route.TLSName)

	switch {
	case res.TLS != nil:
		add("tls", strings.TrimPrefix(tls.VersionName(res.TLS.Version), "TLS "))
		add("auth", provenBy(t, ct))
	case ct != nil:
		add("tls", "none")
	}

	return b.String()
}

// prove records the last session's evidence with the results it decided.
func (a *run) prove(sendIdx []int, results []queuewire.Result) {
	for _, k := range sendIdx {
		results[k].Evidence = a.proof
	}
}

// provenBy names what identified the peer of a session that passed its
// handshake.
func provenBy(t *target, ct *smtp.ClientTLS) string {
	switch {
	case ct == nil || ct.Config == nil:
		return "none"
	case t != nil && len(t.dane.records) > 0:
		return "dane"
	case !ct.Config.InsecureSkipVerify && ct.Config.VerifyConnection != nil:
		return "pkix+pins"
	case !ct.Config.InsecureSkipVerify:
		return "pkix"
	case ct.Config.VerifyConnection != nil:
		return "pins"
	}

	return "none"
}

func hostOf(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}

	return h
}
