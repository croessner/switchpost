// Package relay is the internal handoff between SwitchPost instances with
// separate queues (M8.1, ARCHITECTURE "Optional internal handoff over gRPC
// and Protobuf"): the contract of relayv1 with its service authentication,
// the receiving server and the sending client. SMTP stays the default; a
// route or listener without gRPC settings never loads any of it.
package relay

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

// Authentication methods of a service.
const (
	MethodSecret = "shared_secret"
	MethodMTLS   = "mtls"
	MethodOAuth2 = "oauth2"
)

// Permissions of a service; neither implies the other.
const (
	PermSubmit = "submit"
	PermHealth = "health"
)

// Metadata keys of the application-level login. A credential travels only
// inside TLS and never reaches a log, error or trace.
const (
	metaService = "switchpost-service"
	metaSecret  = "switchpost-secret" //nolint:gosec // a metadata key, not a credential
	metaBearer  = "authorization"
)

// SecretLen is the required length of a shared secret in octets.
const (
	MinSecret = 32
	MaxSecret = 512
)

// Service is one registered source service.
type Service struct {
	ID          string
	Methods     []string
	Permissions []string
	// Secret is the current key, Previous the one a rotation still admits
	// before PreviousUntil.
	Secret, Previous []byte
	PreviousUntil    time.Time
	// DNSSANs and IPSANs of a verified client certificate name the service.
	DNSSANs []string
	IPSANs  []net.IP
	// Token verifies the service's access tokens (oauth2).
	Token TokenVerifier
	// Queues are the source queues whose jobs the service may hand over,
	// Domains the recipient domains it may address; empty admits every
	// domain the receiver's own rules admit.
	Queues, Domains []string
	// OwnJobs keeps the native submissions of the service apart from those of
	// all others, so that the same job ID is another job.
	OwnJobs bool
}

// TokenVerifier checks an access token's signature, times, issuer, audience
// and subject.
type TokenVerifier interface {
	Verify(ctx context.Context, token string) error
}

// Allows reports a permission.
func (s *Service) Allows(perm string) bool { return slices.Contains(s.Permissions, perm) }

// SendsFrom reports whether the service may hand over jobs of a queue.
func (s *Service) SendsFrom(queue string) bool { return slices.Contains(s.Queues, queue) }

// SendsTo reports whether the service may address a domain.
func (s *Service) SendsTo(domain string) bool {
	return len(s.Domains) == 0 || slices.ContainsFunc(s.Domains, func(d string) bool { return strings.EqualFold(d, domain) })
}

// Registry authenticates each RPC anew against the services of one
// configuration generation.
type Registry struct {
	Methods  []string
	Services map[string]*Service
	// ClientCAs are the roots a client certificate must chain to now.
	ClientCAs *x509.CertPool
	Now       func() time.Time
}

// ErrUnauthenticated is the only answer to a failed login; the cause is for
// the local log.
var ErrUnauthenticated = errors.New("relay: service not authenticated")

func denied(cause string) error { return errors.Join(ErrUnauthenticated, errors.New(cause)) }

// Authenticate names the service of one RPC. Exactly one method's
// credentials must be present, and it must be permitted on the listener and
// for the service.
func (r *Registry) Authenticate(ctx context.Context) (*Service, error) {
	md, _ := metadata.FromIncomingContext(ctx)

	id, err := single(md, metaService)
	if err != nil {
		return nil, err
	}

	secret, err := single(md, metaSecret)
	if err != nil {
		return nil, err
	}

	bearer, err := single(md, metaBearer)
	if err != nil {
		return nil, err
	}

	switch {
	case secret != "" && bearer != "":
		return nil, denied("two credentials")
	case secret != "":
		return r.bySecret(id, secret)
	case bearer != "":
		return r.byToken(ctx, id, bearer)
	default:
		return r.byCertificate(ctx, id)
	}
}

// single is a metadata value that may appear once.
func single(md metadata.MD, key string) (string, error) {
	switch v := md.Get(key); len(v) {
	case 0:
		return "", nil
	case 1:
		return v[0], nil
	default:
		return "", denied("repeated " + key)
	}
}

// method returns the registered service when it and the listener permit m.
func (r *Registry) method(id, m string) (*Service, error) {
	s := r.Services[id]

	switch {
	case s == nil:
		return nil, denied("unknown service")
	case !slices.Contains(r.Methods, m) || !slices.Contains(s.Methods, m):
		return nil, denied("method not permitted")
	}

	return s, nil
}

func (r *Registry) bySecret(id, secret string) (*Service, error) {
	s, err := r.method(id, MethodSecret)
	if err != nil {
		return nil, err
	}

	// Both keys are always compared, whatever the first comparison says.
	given := []byte(secret)
	ok := equal(given, s.Secret)

	if len(s.Previous) > 0 {
		old := equal(given, s.Previous)
		if !r.Now().Before(s.PreviousUntil) {
			old = 0
		}

		ok |= old
	}

	if ok != 1 {
		return nil, denied("wrong secret")
	}

	return s, nil
}

// equal is 1 for equal keys, in time that depends on the lengths only.
func equal(a, b []byte) int {
	if len(a) != len(b) || len(b) < MinSecret {
		return 0
	}

	return subtle.ConstantTimeCompare(a, b)
}

func (r *Registry) byToken(ctx context.Context, id, header string) (*Service, error) {
	s, err := r.method(id, MethodOAuth2)
	if err != nil {
		return nil, err
	}

	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || s.Token == nil {
		return nil, denied("malformed bearer credential")
	}

	if err := s.Token.Verify(ctx, token); err != nil {
		return nil, errors.Join(ErrUnauthenticated, err)
	}

	return s, nil
}

// byCertificate maps the names of the verified leaf to exactly one service.
// A service ID the client states must be that one.
func (r *Registry) byCertificate(ctx context.Context, id string) (*Service, error) {
	leaf, err := r.verified(ctx)
	if err != nil {
		return nil, err
	}

	var found *Service

	for _, s := range r.Services {
		if !names(s, leaf) {
			continue
		}

		if found != nil {
			return nil, denied("certificate names two services")
		}

		found = s
	}

	if found == nil {
		return nil, denied("certificate names no service")
	}

	if id != "" && id != found.ID {
		return nil, denied("service ID differs from the certificate's")
	}

	return r.method(found.ID, MethodMTLS)
}

func names(s *Service, leaf *x509.Certificate) bool {
	return slices.ContainsFunc(leaf.DNSNames, func(n string) bool {
		return slices.ContainsFunc(s.DNSSANs, func(d string) bool { return strings.EqualFold(n, d) })
	}) || slices.ContainsFunc(leaf.IPAddresses, func(a net.IP) bool { return slices.ContainsFunc(s.IPSANs, a.Equal) })
}

// verified is the client certificate of the connection, verified for client
// authentication as of now: a reused connection outlives its handshake, the
// certificate's validity and the client CA it was admitted with.
func (r *Registry) verified(ctx context.Context) (*x509.Certificate, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil, denied("no credential")
	}

	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.PeerCertificates) == 0 || r.ClientCAs == nil {
		return nil, denied("no credential")
	}

	o := x509.VerifyOptions{Roots: r.ClientCAs, Intermediates: x509.NewCertPool(), CurrentTime: r.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	for _, c := range info.State.PeerCertificates[1:] {
		o.Intermediates.AddCert(c)
	}

	leaf := info.State.PeerCertificates[0]
	if _, err := leaf.Verify(o); err != nil {
		return nil, denied("client certificate not valid")
	}

	return leaf, nil
}
