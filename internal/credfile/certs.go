package credfile

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/croessner/switchpost/internal/config"
)

// defaultCheckInterval applies to a profile built without the loader.
const defaultCheckInterval = 5 * time.Minute

// Certificates are the chains of one TLS profile, the default ones and
// those selected by SNI (tls.sni). The first handshake after
// tls.check_interval looks at the files; after a change all of them are read
// as one set, which replaces the current one only when it is whole, so chain
// and key of different renewals never serve together (docs/reload-lua.md
// "Certificate rotation"). A refused set is logged and tried again at the
// next check.
type Certificates struct {
	profile config.TLSProfile
	every   time.Duration
	now     func() time.Time
	log     *slog.Logger // nil: the default logger
	cur     atomic.Pointer[certSet]

	mu      sync.Mutex // one check at a time; handshakes never wait for it
	checked time.Time
	failed  bool
}

// certSet is one consistent state of a profile's files.
type certSet struct {
	files []os.FileInfo
	// damaged: a chain or key file holds a PEM block that does not decode.
	damaged bool
	def     []*tls.Certificate
	sni     map[string][]*tls.Certificate
}

// LoadCertificates reads every chain and key of a profile.
func LoadCertificates(p config.TLSProfile) (*Certificates, error) {
	c := &Certificates{profile: p, every: p.Reload.CheckInterval.Std(), now: time.Now}
	if c.every <= 0 {
		c.every = defaultCheckInterval
	}

	set, err := readSet(p)
	if err != nil {
		return nil, err
	}

	c.cur.Store(set)
	c.checked = c.now()

	return c, nil
}

// paths are the profile's files in a fixed order.
func paths(p config.TLSProfile) []string {
	var out []string

	add := func(cs []config.TLSCertificate) {
		for _, c := range cs {
			out = append(out, c.Chain.FilePath(), c.PrivateKey.FilePath())
		}
	}

	add(p.Certificates)

	for _, name := range sortedNames(p) {
		add(p.SNI[name].Certificates)
	}

	return out
}

func sortedNames(p config.TLSProfile) []string {
	names := make([]string, 0, len(p.SNI))
	for n := range p.SNI {
		names = append(names, n)
	}

	slices.Sort(names)

	return names
}

// stat follows symbolic links, so a switched link shows as another file.
func stat(p config.TLSProfile) ([]os.FileInfo, error) {
	list := paths(p)
	out := make([]os.FileInfo, len(list))

	for i, f := range list {
		fi, err := os.Stat(f)
		if err != nil {
			return nil, errors.New("a certificate or key file cannot be read")
		}

		out[i] = fi
	}

	return out, nil
}

func sameFiles(a, b []os.FileInfo) bool {
	return slices.EqualFunc(a, b, func(x, y os.FileInfo) bool {
		return os.SameFile(x, y) && x.ModTime().Equal(y.ModTime()) && x.Size() == y.Size()
	})
}

// readSet reads all files and refuses a set whose files changed meanwhile.
func readSet(p config.TLSProfile) (*certSet, error) {
	if len(p.Certificates) == 0 {
		return nil, errors.New("no certificate")
	}

	before, before2 := stat(p)
	set := &certSet{files: before, sni: map[string][]*tls.Certificate{}}

	var err error
	if set.def, err = set.readPairs(p.Certificates, ""); err != nil {
		return nil, err
	}

	for _, name := range sortedNames(p) {
		if set.sni[strings.ToLower(name)], err = set.readPairs(p.SNI[name].Certificates, "tls.sni "+name+" "); err != nil {
			return nil, err
		}
	}

	after, err := stat(p)
	if err = errors.Join(before2, err); err != nil {
		return nil, err
	}

	if !sameFiles(before, after) {
		return nil, errors.New("the files changed while they were read")
	}

	return set, nil
}

func (s *certSet) readPairs(cs []config.TLSCertificate, at string) ([]*tls.Certificate, error) {
	out := make([]*tls.Certificate, 0, len(cs))

	for i, c := range cs {
		chain, err := ReadPEM(c.Chain.FilePath())
		if err != nil {
			return nil, fmt.Errorf("%scertificate %d chain: %w", at, i, err)
		}

		key, err := ReadPEM(c.PrivateKey.FilePath())
		if err != nil {
			return nil, fmt.Errorf("%scertificate %d key: %w", at, i, err)
		}

		pair, err := tls.X509KeyPair(chain, key)
		if err != nil {
			return nil, fmt.Errorf("%scertificate %d: chain and key do not form a key pair", at, i)
		}

		s.damaged = s.damaged || !wholePEM(chain)

		out = append(out, &pair)
	}

	return out, nil
}

// wholePEM reports whether every block a file begins also decodes. The pair
// only proves its leaf: tls.X509KeyPair skips a cut-off intermediate.
func wholePEM(data []byte) bool {
	blocks := 0

	for rest := data; ; blocks++ {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return blocks == bytes.Count(data, []byte("-----BEGIN "))
		}
	}
}

// Sound tells what is wrong with the certificates in use: one is outside
// its validity period, or a file holds a damaged block.
func (c *Certificates) Sound() error { return c.cur.Load().valid(c.now()) }

// Check looks at the files when the interval is over. Get does it too, but
// a resumed TLS 1.3 session selects no certificate.
func (c *Certificates) Check() { c.current() }

// All returns every certificate in use, the default ones first.
func (c *Certificates) All() []*tls.Certificate {
	set := c.cur.Load()
	out := slices.Clone(set.def)

	for _, name := range sortedNames(c.profile) {
		out = append(out, set.sni[strings.ToLower(name)]...)
	}

	return out
}

// current returns the set for a handshake and looks at the files when the
// interval is over. Only one handshake does; the others go on with the
// current set.
func (c *Certificates) current() *certSet {
	if c.mu.TryLock() {
		if now := c.now(); now.Sub(c.checked) >= c.every {
			c.checked = now
			c.check(now)
		}

		c.mu.Unlock()
	}

	return c.cur.Load()
}

func (c *Certificates) check(now time.Time) {
	old := c.cur.Load()

	files, err := stat(c.profile)
	if err == nil && sameFiles(files, old.files) {
		c.failed = false

		return
	}

	var set *certSet
	if err == nil {
		if set, err = readSet(c.profile); err == nil {
			err = set.valid(now)
		}
	}

	log := c.log
	if log == nil {
		log = slog.Default()
	}

	if err != nil {
		// Once until a check succeeds, not at every one.
		if !c.failed {
			log.Error("changed certificate files refused, the previous certificates stay", "error", err)
		}

		c.failed = true

		return
	}

	c.failed = false
	c.cur.Store(set)
	log.Info("certificate files read again", "certificates", len(c.All()), "not_after", set.def[0].Leaf.NotAfter.UTC().Format(time.RFC3339))
}

// valid refuses a renewal outside its validity period; the first load at
// start only warns, because there is nothing to keep instead.
func (s *certSet) valid(now time.Time) error {
	if s.damaged {
		return errors.New("a certificate file holds a damaged block")
	}

	all := slices.Clone(s.def)
	for _, cs := range s.sni {
		all = append(all, cs...)
	}

	for _, c := range all {
		if now.Before(c.Leaf.NotBefore) || now.After(c.Leaf.NotAfter) {
			return errors.New("a certificate is outside its validity period")
		}
	}

	return nil
}

// Get selects the chain for a client (tls.Config.GetCertificate): the list
// of its SNI name, or the default one without or with an unknown name, and
// in it the first the client supports. SNI selects nothing else.
func (c *Certificates) Get(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	set := c.current()

	list := set.def
	if named := set.sni[strings.ToLower(strings.TrimSuffix(h.ServerName, "."))]; len(named) > 0 {
		list = named
	}

	// A certificate that carries the name first, then any the client can
	// use: a mail server is often reached by a name of its domain.
	unnamed := *h
	unnamed.ServerName = ""

	for _, hello := range []*tls.ClientHelloInfo{h, &unnamed} {
		for _, cert := range list {
			if hello.SupportsCertificate(cert) == nil {
				return cert, nil
			}
		}
	}

	return list[0], nil
}

// GetClient answers a server's certificate request with the profile's first
// certificate, or with none when the server cannot use it.
func (c *Certificates) GetClient(r *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	if cert := c.current().def[0]; r.SupportsCertificate(cert) == nil {
		return cert, nil
	}

	return &tls.Certificate{}, nil
}
