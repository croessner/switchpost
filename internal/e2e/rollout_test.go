//go:build e2e && unix

package e2e

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/croessner/switchpost/internal/testpki"
)

// rolloutNode starts an instance that a remote operator may configure.
func rolloutNode(t *testing.T, ca *testpki.CA) (*env, string) {
	t.Helper()

	listen := fmt.Sprintf("127.0.0.1:%d", freePort(t))

	e := startConfig(t, "1m", func(cfg, dir string) string {
		chain, key := ca.Server(t, "127.0.0.1").Write(t, dir)

		caFile := filepath.Join(dir, "admin-ca.pem")
		if err := os.WriteFile(caFile, ca.PEM, 0o600); err != nil {
			t.Fatal(err)
		}

		return cfg + fmt.Sprintf(`tls.profiles:
  admin-server:
    tls.certificates:
      - tls.chain: "${file:%s}"
        tls.private_key: "${file:%s}"
    tls.client_auth: require_and_verify
    tls.client_ca_file: %q
admin.roles:
  ops:
    admin.permissions: [inspect, simulate, activate]
    admin.principals: ["ops.example.test"]
  local:
    admin.permissions: [inspect, activate]
    admin.users: ["%d"]
admin.remote:
  mx1:
    admin.listen: %q
    admin.tls_profile_ref: admin-server
    admin.permissions: [inspect, activate]
`, chain, key, caFile, os.Getuid(), listen)
	})
	eventually(t, "remote listener ready", func() bool { return len(e.logLines("queue", "remote management listener ready")) == 1 })

	return e, listen
}

// signer is the operator's host.
type signer struct {
	t                      *testing.T
	tool, key, pub, bundle string
	nodes                  []*env
	base                   []string
	apply                  []string
}

func (s *signer) run(args ...string) string {
	s.t.Helper()

	out, err := exec.Command(s.tool, args...).CombinedOutput()
	if err != nil {
		s.t.Fatalf("%v: %v\n%s", args, err, out)
	}

	return strings.TrimSpace(string(out))
}

func (s *signer) text(i int, parallel string) string {
	return mustReplace(s.base[i], "smtp.max_parallel: 4", "smtp.max_parallel: "+parallel)
}

// sign gives every node a configuration and a manifest for all of them.
func (s *signer) sign(parallel string) {
	s.t.Helper()

	args := []string{"sign", "--key", s.key}

	for i, e := range s.nodes {
		e.writeConfig(s.t, s.text(i, parallel))
		args = append(args, "--config", e.config)
	}

	s.run(append(args, s.bundle)...)

	raw, err := os.ReadFile(s.bundle)
	if err != nil {
		s.t.Fatal(err)
	}

	for _, e := range s.nodes {
		if err := os.WriteFile(filepath.Join(e.dir, "manifest.json"), raw, 0o600); err != nil {
			s.t.Fatal(err)
		}
	}
}

func newSigner(t *testing.T, ca *testpki.CA, addrs []string, nodes ...*env) *signer {
	t.Helper()

	dir := t.TempDir()
	s := &signer{t: t, tool: filepath.Join(dir, "switchpost-rollout"), key: filepath.Join(dir, "signing.pem"), bundle: filepath.Join(dir, "manifest.json"), nodes: nodes}

	if out, err := exec.Command("go", "build", "-o", s.tool, "github.com/croessner/switchpost/cmd/switchpost-rollout").CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}

	s.pub = s.run("keygen", s.key)

	chain, key := ca.Client(t, "ops.example.test").Write(t, dir)
	caFile := filepath.Join(dir, "ca.pem")

	if err := os.WriteFile(caFile, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	s.apply = []string{"apply", "--reason", "rollout test", "--ca", caFile, "--cert", chain, "--key", key, "--manifest", s.bundle, "--trust", s.pub}

	for i, e := range nodes {
		s.apply = append(s.apply, "--node", "mx1@"+addrs[i])

		raw, err := os.ReadFile(e.config)
		if err != nil {
			t.Fatal(err)
		}

		s.base = append(s.base, string(raw)+fmt.Sprintf("admin.manifest:\n  admin.manifest_file: manifest.json\n  admin.manifest_keys: [%q]\n", s.pub))
	}

	return s
}

// TestRollout (M16.3): a signed configuration reaches every role of two nodes through
// their remote listeners; what somebody changed after the signature is refused; and
// when a role of the second node dies during a rollout, both nodes end with the
// configuration they had.
func TestRollout(t *testing.T) {
	ca := testpki.NewCA(t, "admin CA")
	a, aAddr := rolloutNode(t, ca)
	b, bAddr := rolloutNode(t, ca)
	s := newSigner(t, ca, []string{aAddr, bAddr}, a, b)
	bin := build(t)

	s.sign("3")
	s.run(append(s.apply, "--settle", "100ms")...)

	first, second := &desk{t: t, bin: bin, config: a.config}, &desk{t: t, bin: bin, config: b.config}
	one, two := first.revision(), second.revision()

	// Nobody signed this one.
	b.writeConfig(t, s.text(1, "9"))

	if out, err := exec.Command(s.tool, s.apply...).CombinedOutput(); err == nil || !strings.Contains(string(out), "manifest") {
		t.Errorf("a changed configuration: %v\n%s", err, out)
	}

	s.sign("2")

	said, err := s.interrupted("mx1@"+aAddr+" receive publish", func() { b.kill("cleanup") })
	if err == nil || !strings.Contains(said, "rollback at cleanup of") || strings.Count(said, "rollback at ") != 1 || !strings.Contains(said, "receive rollback") {
		t.Errorf("a node without cleanup: %v\n%s", err, said)
	}

	if got := first.revision(); got != one {
		t.Errorf("the first node runs %s, had %s\n%s", got, one, said)
	}

	for _, r := range []string{"deliver", "queue", "receive"} {
		if got := fmt.Sprint(second.must(r, "status")["revision"]); got != two {
			t.Errorf("%s of the second node runs %s, had %s", r, got, two)
		}
	}
}

// interrupted applies and calls f when a line with at appears.
func (s *signer) interrupted(at string, f func()) (string, error) {
	s.t.Helper()

	cmd := exec.Command(s.tool, append(s.apply, "--settle", "2s")...)

	out, err := cmd.StdoutPipe()
	if err != nil {
		s.t.Fatal(err)
	}

	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		s.t.Fatal(err)
	}

	var said strings.Builder

	for sc := bufio.NewScanner(io.TeeReader(out, &said)); sc.Scan(); {
		if strings.Contains(sc.Text(), at) {
			f()
		}
	}

	return said.String(), cmd.Wait()
}
