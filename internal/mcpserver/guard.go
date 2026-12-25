//go:build unix

package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

type clientKeyType struct{}

// clientIP is the address the guard found the request to come from.
func clientIP(ctx context.Context) netip.Addr {
	a, _ := ctx.Value(clientKeyType{}).(netip.Addr)

	return a
}

// guard admits only requests that came over TLS, to an expected host, and not
// from a foreign web page. It never sends CORS fields: web pages are no
// clients of this endpoint unless mcp.allowed_origins names them.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client, reason := s.origin(r)
		r = r.WithContext(context.WithValue(r.Context(), clientKeyType{}, client))

		if reason != "" {
			s.refuse(w, r, refusal{status: http.StatusForbidden, result: resultRejected, reason: reason})

			return
		}

		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodDelete:
		default:
			s.refuse(w, r, refusal{status: http.StatusMethodNotAllowed, result: resultRejected, reason: "method_not_allowed"})

			return
		}

		next.ServeHTTP(w, r)
	})
}

// origin returns the client's address, or why the request is refused.
func (s *Server) origin(r *http.Request) (client netip.Addr, reason string) {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return client, "remote_address"
	}

	client = remote.Addr().Unmap()
	hosts := []string{r.Host}

	switch {
	case s.trusted(client):
		hop, ok := s.forwardedClient(r.Header.Values("X-Forwarded-For"))
		if !ok {
			return client, "forwarded_for"
		}

		client = hop

		if !strings.EqualFold(last(r.Header.Values("X-Forwarded-Proto")), "https") {
			return client, "not_https"
		}

		if h := last(r.Header.Values("X-Forwarded-Host")); h != "" {
			hosts = append(hosts, h)
		}
	case r.TLS == nil:
		return client, "untrusted_transport"
	}

	// The proxy may pass on X-Forwarded-Host as the client wrote it, so it never
	// stands in for Host.
	for _, host := range hosts {
		if !slices.ContainsFunc(s.hosts, func(h string) bool { return strings.EqualFold(h, host) }) {
			return client, "host_not_allowed"
		}
	}

	if o := r.Header.Values("Origin"); len(o) > 1 || len(o) == 1 && !slices.Contains(s.service.AllowedOrigins, o[0]) {
		return client, "origin_not_allowed"
	}

	return client, ""
}

func (s *Server) trusted(a netip.Addr) bool {
	return slices.ContainsFunc(s.proxies, func(p netip.Prefix) bool { return p.Contains(a) })
}

// forwardedClient is the right-most hop that is no trusted proxy: what stands
// left of it, the client itself may have written. A chain without such a
// hop, or with an unreadable one before it, has no client.
func (s *Server) forwardedClient(values []string) (netip.Addr, bool) {
	for _, hop := range slices.Backward(strings.Split(strings.Join(values, ","), ",")) {
		hop = strings.TrimSpace(hop)

		a, err := netip.ParseAddr(hop)
		if err != nil {
			ap, err := netip.ParseAddrPort(hop)
			if err != nil {
				return netip.Addr{}, false
			}

			a = ap.Addr()
		}

		if a = a.Unmap(); !s.trusted(a) {
			return a, true
		}
	}

	return netip.Addr{}, false
}

// last is the value the nearest proxy wrote.
func last(values []string) string {
	list := strings.Split(strings.Join(values, ","), ",")

	return strings.TrimSpace(list[len(list)-1])
}

// refusal is an answer without a tool call.
type refusal struct {
	status         int
	result, reason string
	person         string
}

// refuse answers and records a refused request.
func (s *Server) refuse(w http.ResponseWriter, r *http.Request, f refusal) {
	s.record(r.Context(), access{result: f.result, status: f.status, reason: f.reason, person: f.person})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(f.status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": f.reason})
}
