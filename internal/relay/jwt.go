package relay

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// JWTConfig binds a service to the access tokens of one issuer (RFC 9068).
type JWTConfig struct {
	Issuer, Audience, Subject string
	// Scope, when set, must be among the token's scopes.
	Scope string
	HTTP  *http.Client
	Now   func() time.Time
}

// JWTVerifier verifies access tokens against the issuer's published keys.
// Known keys keep verifying while the issuer is unreachable, for keysFor at
// most; after that no token is accepted.
type JWTVerifier struct {
	cfg JWTConfig

	// reading holds the one that reads the key set.
	reading chan struct{}

	mu      sync.Mutex // guards the fields below, never held for I/O
	keys    map[string]crypto.PublicKey
	fetched time.Time
	tried   time.Time
}

// Bounds of the key set: how long keys are used without a new read, how
// soon a token with an unknown key may cause another one, the clock
// difference allowed to a token's times and the size of an answer.
const (
	keysFresh  = time.Hour
	keysFor    = 24 * time.Hour
	keysRetry  = 30 * time.Second
	clockSkew  = 30 * time.Second
	maxKeyDoc  = 256 << 10
	maxToken   = 16 << 10
	minRSABits = 2048
)

// NewJWTVerifier returns a verifier; it reads the issuer's keys with the
// first token.
func NewJWTVerifier(c JWTConfig) *JWTVerifier {
	return &JWTVerifier{cfg: c, reading: make(chan struct{}, 1)}
}

var errToken = errors.New("relay: access token not valid")

type jwtHeader struct {
	Alg  string `json:"alg"`
	Kid  string `json:"kid"`
	Typ  string `json:"typ"`
	Crit any    `json:"crit"`
}

type jwtClaims struct {
	Iss string   `json:"iss"`
	Sub string   `json:"sub"`
	Aud audience `json:"aud"`
	Exp *float64 `json:"exp"`
	Nbf *float64 `json:"nbf"`
	Iat *float64 `json:"iat"`
	Jti string   `json:"jti"`
	// Client is the OAuth client the token was issued to.
	Client string `json:"client_id"`
	Scope  string `json:"scope"`
}

// audience is a string or a list of strings (RFC 7519 §4.1.3).
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = audience{one}

		return nil
	}

	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}

	*a = many

	return nil
}

// Verify implements TokenVerifier.
func (v *JWTVerifier) Verify(ctx context.Context, token string) error {
	parts := strings.Split(token, ".")
	if len(token) > maxToken || len(parts) != 3 {
		return errToken
	}

	var (
		h jwtHeader
		c jwtClaims
	)

	if segment(parts[0], &h) != nil || segment(parts[1], &c) != nil || h.Crit != nil {
		return errToken
	}

	// Another kind of token of the same issuer is no access token (RFC 9068
	// §4).
	if t := strings.ToLower(h.Typ); t != "at+jwt" && t != "application/at+jwt" {
		return fmt.Errorf("%w: not of the type at+jwt", errToken)
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return errToken
	}

	key, err := v.key(ctx, h.Kid)
	if err != nil {
		return err
	}

	if !signed(h.Alg, key, []byte(parts[0]+"."+parts[1]), sig) {
		return errToken
	}

	return v.claims(c)
}

// claims checks a verified token's times and binding.
func (v *JWTVerifier) claims(c jwtClaims) error {
	now := float64(v.cfg.Now().UnixMilli()) / 1000
	skew := clockSkew.Seconds()

	switch {
	case c.Exp == nil || now >= *c.Exp, c.Nbf != nil && now+skew < *c.Nbf:
		return fmt.Errorf("%w: outside its validity", errToken)
	case c.Iat == nil || *c.Iat > now+skew || c.Jti == "" || c.Client == "":
		return fmt.Errorf("%w: lacks a claim every access token has", errToken)
	case c.Iss != v.cfg.Issuer, !slices.Contains(c.Aud, v.cfg.Audience), c.Sub != v.cfg.Subject:
		return fmt.Errorf("%w: issued for another service", errToken)
	case v.cfg.Scope != "" && !slices.Contains(strings.Fields(c.Scope), v.cfg.Scope):
		return fmt.Errorf("%w: lacks the scope", errToken)
	}

	return nil
}

func segment(s string, into any) error {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return err
	}

	return json.Unmarshal(b, into)
}

// signed checks a signature with the one algorithm the key type allows for
// alg; "none" and symmetric algorithms never verify.
func signed(alg string, key crypto.PublicKey, input, sig []byte) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		s := sha256.Sum256(input)

		switch alg {
		case "RS256":
			return rsa.VerifyPKCS1v15(k, crypto.SHA256, s[:], sig) == nil
		case "PS256":
			return rsa.VerifyPSS(k, crypto.SHA256, s[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
	case *ecdsa.PublicKey:
		var sum []byte

		switch {
		case alg == "ES256" && k.Curve == elliptic.P256():
			s := sha256.Sum256(input)
			sum = s[:]
		case alg == "ES384" && k.Curve == elliptic.P384():
			s := sha512.Sum384(input)
			sum = s[:]
		default:
			return false
		}

		n := (k.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*n {
			return false
		}

		return ecdsa.Verify(k, sum, new(big.Int).SetBytes(sig[:n]), new(big.Int).SetBytes(sig[n:]))
	case ed25519.PublicKey:
		return alg == "EdDSA" && ed25519.Verify(k, input, sig)
	}

	return false
}

// key returns the issuer's key kid, reading the key set when it is stale or
// lacks the key, at most once per keysRetry. A token whose key is known
// never waits for that read.
func (v *JWTVerifier) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	k, read := v.known(kid)
	if !read {
		return usable(k)
	}

	if k != nil {
		select {
		case v.reading <- struct{}{}:
		default:
			return k, nil // another call reads
		}
	} else {
		select {
		case v.reading <- struct{}{}:
		case <-ctx.Done():
			return nil, fmt.Errorf("relay: issuer keys unavailable: %w", ctx.Err())
		}
	}

	defer func() { <-v.reading }()

	// The call before may have read it meanwhile.
	if k, read = v.known(kid); !read {
		return usable(k)
	}

	v.mu.Lock()
	v.tried = v.cfg.Now()
	v.mu.Unlock()

	keys, err := v.fetch(ctx)
	if err != nil {
		if k != nil {
			return k, nil
		}

		return nil, fmt.Errorf("relay: issuer keys unavailable: %w", err)
	}

	v.mu.Lock()
	v.keys, v.fetched = keys, v.cfg.Now()
	v.mu.Unlock()

	return usable(keys[kid])
}

func usable(k crypto.PublicKey) (crypto.PublicKey, error) {
	if k == nil {
		return nil, fmt.Errorf("%w: no current key", errToken)
	}

	return k, nil
}

// known returns the key while it may be used, and whether the key set should
// be read now.
func (v *JWTVerifier) known(kid string) (k crypto.PublicKey, read bool) {
	v.mu.Lock()
	defer v.mu.Unlock()

	now := v.cfg.Now()
	if now.Sub(v.fetched) <= keysFor {
		k = v.keys[kid]
	}

	return k, (k == nil || now.Sub(v.fetched) > keysFresh) && now.Sub(v.tried) > keysRetry
}

// fetch reads the discovery document and the key set it names, which must
// be served over https.
func (v *JWTVerifier) fetch(ctx context.Context) (map[string]crypto.PublicKey, error) {
	var meta struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}

	if err := v.get(ctx, strings.TrimSuffix(v.cfg.Issuer, "/")+"/.well-known/openid-configuration", &meta); err != nil {
		return nil, err
	}

	if u, err := url.Parse(meta.JWKSURI); err != nil || u.Scheme != "https" || meta.Issuer != v.cfg.Issuer {
		return nil, errors.New("discovery document of another issuer or without an https key set")
	}

	var set struct {
		Keys []jwk `json:"keys"`
	}

	if err := v.get(ctx, meta.JWKSURI, &set); err != nil {
		return nil, err
	}

	out := map[string]crypto.PublicKey{}

	for _, k := range set.Keys {
		if key := k.public(); key != nil && (k.Use == "" || k.Use == "sig") {
			out[k.Kid] = key
		}
	}

	if len(out) == 0 {
		return nil, errors.New("key set without a usable key")
	}

	return out, nil
}

func (v *JWTVerifier) get(ctx context.Context, u string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}

	resp, err := v.cfg.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}

	return json.NewDecoder(io.LimitReader(resp.Body, maxKeyDoc)).Decode(into)
}

// jwk is one key of a key set (RFC 7517).
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// public is the key, nil for one this build does not use.
func (k jwk) public() crypto.PublicKey {
	switch k.Kty {
	case "RSA":
		n, e := decodeInt(k.N), decodeInt(k.E)
		if n == nil || e == nil || n.BitLen() < minRSABits || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return nil
		}

		return &rsa.PublicKey{N: n, E: int(e.Int64())}
	case "EC":
		return k.ec()
	case "OKP":
		if x, err := base64.RawURLEncoding.DecodeString(k.X); err == nil && k.Crv == "Ed25519" && len(x) == ed25519.PublicKeySize {
			return ed25519.PublicKey(x)
		}
	}

	return nil
}

func (k jwk) ec() crypto.PublicKey {
	curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384()}[k.Crv]
	if curve == nil {
		return nil
	}

	n := (curve.Params().BitSize + 7) / 8
	x, errX := base64.RawURLEncoding.DecodeString(k.X)
	y, errY := base64.RawURLEncoding.DecodeString(k.Y)

	if errX != nil || errY != nil || len(x) != n || len(y) != n {
		return nil
	}

	pub, err := ecdsa.ParseUncompressedPublicKey(curve, slices.Concat([]byte{4}, x, y))
	if err != nil {
		return nil
	}

	return pub
}

func decodeInt(s string) *big.Int {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil
	}

	return new(big.Int).SetBytes(b)
}
