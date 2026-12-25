//go:build unix

package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/croessner/switchpost/internal/config"
)

var (
	errInvalidToken = errors.New("invalid token")
	errNoScope      = errors.New("insufficient scope")
	errNotGranted   = errors.New("not granted")
)

// person is what a verified token establishes.
type person struct {
	client, subject string
	scopes          []string
	expires         time.Time
	// all grants every instance, otherwise instances those named.
	all       bool
	instances map[string]bool
}

// name identifies the person in the log and at the gate.
func (p person) name() string {
	if p.client == "" {
		return ""
	}

	return p.client + "#" + p.subject
}

func (p person) sees(instance string) bool { return p.all || p.instances[instance] }

type personKey struct{}

// extraPerson and extraContext carry the person and the request's context
// through the SDK to a tool.
const (
	extraPerson  = "switchpost.person"
	extraContext = "switchpost.context"
)

// authenticate admits a request with a valid bearer token of an entitled
// person and hands the verified facts to the SDK. No other request reaches
// it.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client := clientIP(r.Context())

		if s.failures.blocked(client) {
			w.Header().Set("Retry-After", "60")
			s.refuse(w, r, refusal{status: http.StatusTooManyRequests, result: resultRateLimited, reason: "too_many_invalid_tokens"})

			return
		}

		token, ok := bearer(r)
		if !ok {
			s.challenge(w, r, refusal{status: http.StatusUnauthorized, result: resultUnauthorized, reason: "missing_token"}, "")

			return
		}

		done, ok := s.asking.acquire(r.Context(), clientKey(client).String())
		if !ok {
			s.busy(w, r, "")

			return
		}

		p, err := func() (person, error) {
			defer done()

			return s.verify(r.Context(), token)
		}()
		if err != nil {
			s.refuseToken(w, r, p, err)

			return
		}

		release, ok := s.gate.acquire(r.Context(), p.name())
		if !ok {
			s.busy(w, r, p.name())

			return
		}

		defer release()

		if f := s.inspect(r); f != nil {
			f.person = p.name()
			s.refuse(w, r, *f)

			return
		}

		out := &outcome{ResponseWriter: w}
		r = r.WithContext(context.WithValue(r.Context(), outcomeKey{}, out))

		info := &auth.TokenInfo{
			Scopes: p.scopes, Expiration: p.expires, UserID: p.name(),
			Extra: map[string]any{extraPerson: p, extraContext: r.Context()},
		}

		next.ServeHTTP(out, r.WithContext(context.WithValue(r.Context(), personKey{}, info)))

		if out.status >= http.StatusBadRequest && !out.recorded.Load() {
			s.record(r.Context(), access{result: resultRejected, status: out.status, reason: "protocol", person: p.name()})
		}
	})
}

func (s *Server) busy(w http.ResponseWriter, r *http.Request, person string) {
	w.Header().Set("Retry-After", "1")
	s.refuse(w, r, refusal{status: http.StatusTooManyRequests, result: resultBusy, reason: "too_many_requests", person: person})
}

func (s *Server) refuseToken(w http.ResponseWriter, r *http.Request, p person, err error) {
	switch {
	case errors.Is(err, errIssuer):
		// The cause never names the token.
		s.log.Warn("mcp token introspection failed", "error", err)
		w.Header().Set("Retry-After", "5")
		s.refuse(w, r, refusal{status: http.StatusServiceUnavailable, result: resultError, reason: "issuer_unavailable"})
	case errors.Is(err, errNoScope):
		s.challenge(w, r, refusal{status: http.StatusForbidden, result: resultForbidden, reason: "insufficient_scope", person: p.name()}, "insufficient_scope")
	case errors.Is(err, errNotGranted):
		s.refuse(w, r, refusal{status: http.StatusForbidden, result: resultForbidden, reason: "not_granted", person: p.name()})
	default:
		s.failures.add(clientIP(r.Context()))
		s.challenge(w, r, refusal{status: http.StatusUnauthorized, result: resultUnauthorized, reason: "invalid_token"}, "invalid_token")
	}
}

// challenge refuses with the RFC 6750 challenge that leads to the resource
// metadata (RFC 9728 §5.1).
func (s *Server) challenge(w http.ResponseWriter, r *http.Request, f refusal, code string) {
	c := fmt.Sprintf("Bearer resource_metadata=%q", s.metadataURL)
	if code != "" {
		c += fmt.Sprintf(", error=%q", code)
	}

	w.Header().Set("WWW-Authenticate", c+fmt.Sprintf(", scope=%q", strings.Join(s.service.OAuth.EffectiveScopes(), " ")))
	s.refuse(w, r, f)
}

// sdkBridge gives the SDK the person verified before. A request without one is
// refused.
func sdkBridge(next http.Handler) http.Handler {
	return auth.RequireBearerToken(func(_ context.Context, _ string, r *http.Request) (*auth.TokenInfo, error) {
		info, ok := r.Context().Value(personKey{}).(*auth.TokenInfo)
		if !ok {
			return nil, auth.ErrInvalidToken
		}

		return info, nil
	}, nil)(next)
}

// bearer returns the token of the one Authorization field (RFC 6750 §2.1).
func bearer(r *http.Request) (string, bool) {
	v := r.Header.Values("Authorization")
	if len(v) != 1 {
		return "", false
	}

	scheme, token, ok := strings.Cut(v[0], " ")

	return token, ok && strings.EqualFold(scheme, "Bearer") && token != "" && !strings.ContainsAny(token, " \t")
}

// verify accepts an active access token that the configured issuer gave a user
// of an admitted client for this resource alone, with one of the scopes, if
// mcp.principals grants the person an instance. The issuer answers for
// signature and revocation; the claims are checked here again, so that a
// mistake there does not widen what is accepted.
func (s *Server) verify(ctx context.Context, token string) (person, error) {
	claims, err := s.tokens.Load().introspect(ctx, token)
	if err != nil {
		return person{}, err
	}

	o := s.service.OAuth
	p := person{client: issuedTo(claims), subject: text(claims["sub"])}

	var ok bool

	p.expires, ok = expiry(claims["exp"])

	if !ok || !p.expires.After(s.now()) || p.subject == "" || p.subject == p.client || text(claims["iss"]) != o.Issuer ||
		!slices.Contains(o.Clients, p.client) || !isAudience(claims["aud"], p.client, o.Resource) {
		return person{}, errInvalidToken
	}

	granted := strings.Fields(text(claims["scope"]))

	for _, scope := range o.EffectiveScopes() {
		if slices.Contains(granted, scope) {
			p.scopes = append(p.scopes, scope)
		}
	}

	if len(p.scopes) == 0 {
		return p, errNoScope
	}

	if !p.grant(s.service.Principals, text(claims[o.PrincipalClaim]), texts(claims[o.GroupsClaim])) {
		return p, errNotGranted
	}

	return p, nil
}

// grant adds up the instances of every entry that names the person.
func (p *person) grant(list []config.MCPPrincipal, identity string, groups []string) bool {
	p.instances = map[string]bool{}

	for _, e := range list {
		named := e.Identity != "" && e.Identity == identity || e.Group != "" && slices.Contains(groups, e.Group)
		if !named {
			continue
		}

		if len(e.Instances) == 0 {
			p.all = true
		}

		for _, in := range e.Instances {
			p.instances[in] = true
		}
	}

	return p.all || len(p.instances) > 0
}

// issuedTo is the client a user's token was issued to, azp. A token with
// client_id alone is a client's own at Nauthilus, and two different names are
// no answer; neither has a client here.
func issuedTo(claims map[string]any) string {
	azp := text(claims["azp"])
	if id, ok := claims["client_id"]; ok && text(id) != azp {
		return ""
	}

	return azp
}

// isAudience reports whether raw names the client and the resource and nothing
// else.
func isAudience(raw any, client, resource string) bool {
	if list, ok := raw.([]any); ok && len(list) != len(texts(raw)) {
		return false
	}

	aud := texts(raw)

	return slices.Contains(aud, client) && slices.Contains(aud, resource) &&
		!slices.ContainsFunc(aud, func(a string) bool { return a != client && a != resource })
}

func expiry(raw any) (time.Time, bool) {
	n, ok := raw.(json.Number)
	if !ok {
		return time.Time{}, false
	}

	f, err := n.Float64()

	return time.Unix(int64(f), 0), err == nil
}

func text(raw any) string {
	v, _ := raw.(string)

	return v
}

// texts reads a claim that is a string or a list of strings.
func texts(raw any) []string {
	if v, ok := raw.(string); ok {
		return []string{v}
	}

	list, _ := raw.([]any)
	out := make([]string, 0, len(list))

	for _, e := range list {
		if v, ok := e.(string); ok {
			out = append(out, v)
		}
	}

	return out
}

// metadata serves the protected resource metadata (RFC 9728 §3).
func (s *Server) metadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.refuse(w, r, refusal{status: http.StatusMethodNotAllowed, result: resultRejected, reason: "method_not_allowed"})

		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "max-age=60")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"resource":                 s.service.OAuth.Resource,
		"authorization_servers":    []string{s.service.OAuth.Issuer},
		"scopes_supported":         s.service.OAuth.EffectiveScopes(),
		"bearer_methods_supported": []string{"header"},
		"resource_name":            title,
	})
}
