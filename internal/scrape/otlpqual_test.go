//go:build otlpqual

package scrape

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/testpki"
)

// TestOTLPQual (M4.5 WP-4d, make otlp-qual) exports a role registry
// through the configured path (Export with otel.* settings, the client
// TLS profile and a bearer token file) to a real OTLP receiver: the
// pinned Prometheus image with its OTLP receiver behind HTTPS, published
// on 127.0.0.1 only. It then queries the received series: the counter,
// the build gauge and the resource attributes.
func TestOTLPQual(t *testing.T) {
	image := os.Getenv("PROMETHEUS_IMAGE")
	if image == "" {
		t.Fatal("PROMETHEUS_IMAGE is not set; run make otlp-qual")
	}

	srvDir, cliDir, caFile, tokFile, ca := qualFiles(t)

	name := "switchpost-otlpqual-" + strings.ToLower(time.Now().Format("150405.000000"))
	name = strings.ReplaceAll(name, ".", "")

	run := func(args ...string) string {
		t.Helper()

		out, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %v: %v\n%s", args, err, out)
		}

		return strings.TrimSpace(string(out))
	}

	run("run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::9090", "-v", srvDir+":/cfg:ro", image,
		"--config.file=/etc/prometheus/prometheus.yml", "--web.enable-otlp-receiver", "--web.config.file=/cfg/web.yml")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })

	addr := strings.Split(run("port", name, "9090/tcp"), "\n")[0]
	base := "https://" + addr

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), MinVersion: tls.VersionTLS12}}, Timeout: 5 * time.Second}

	query := func(q string) []map[string]any { return qualQuery(client, base, q) }
	eventually := func(what string, cond func() bool) {
		t.Helper()
		qualEventually(t, what, cond)
	}
	eventually("receiver ready", func() bool {
		resp, err := client.Get(base + "/-/ready")
		if err != nil {
			return false
		}

		resp.Body.Close()

		return resp.StatusCode == http.StatusOK
	})

	// A TLS proxy in front of the receiver verifies the bearer token,
	// which the receiver itself cannot.
	var accepted, refused atomic.Int32

	target, _ := url.Parse(base)
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.Transport = client.Transport
	proxy := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic-qual-token" {
			refused.Add(1)
			http.Error(w, "unauthorized", http.StatusUnauthorized)

			return
		}

		accepted.Add(1)
		rp.ServeHTTP(w, r)
	}))
	proxy.TLS = &tls.Config{Certificates: []tls.Certificate{ca.Server(t, "127.0.0.1").Cert}, MinVersion: tls.VersionTLS12}
	proxy.StartTLS()
	t.Cleanup(proxy.Close)

	wrongTok := filepath.Join(cliDir, "wrong")
	if err := os.WriteFile(wrongTok, []byte("not-the-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	c := config.Config{
		OTelMetrics: true, OTelServiceName: "switchpost", OTelInterval: config.Duration(time.Second),
		OTelEndpoint:    proxy.URL + "/api/v1/otlp/v1/metrics",
		OTelResource:    map[string]string{"deployment.environment.name": "qual"},
		OTelTLS:         config.OTelTLS{TLSProfile: "otlp"},
		OTelCredentials: config.SecretFile(tokFile),
	}

	reg := NewRegistry("deliver", config.Config{})
	reg.Counter("switchpost_delivery_attempts_total", "Delivery attempts.", "route").Add(7, "relay")
	h := reg.Histogram("switchpost_qual_seconds", "A synthetic histogram.", []float64{0.1, 1})
	h.Observe(0.05)
	h.Observe(0.5)
	h.Observe(5)

	ctx, cancel := context.WithCancel(context.Background())
	profiles := map[string]config.TLSProfile{"otlp": {CAFile: caFile}}
	done := Export(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), c, profiles, "deliver", "mx1", reg)
	// A second process of the same configuration exports beside it; its
	// own service.instance.id keeps the series apart.
	done2 := Export(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), c, profiles, "queue", "mx1", NewRegistry("queue", config.Config{}))

	// A third process with the wrong token is refused by the proxy.
	wrong := c
	wrong.OTelCredentials = config.SecretFile(wrongTok)
	done3 := Export(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)), wrong, profiles, "cleanup", "mx1", NewRegistry("cleanup", config.Config{}))

	defer func() { cancel(); <-done; <-done2; <-done3 }()

	eventually("counter received", func() bool {
		r := query(`switchpost_delivery_attempts_total{route="relay"}`)

		return len(r) == 1 && r[0]["value"].([]any)[1] == "7"
	})

	eventually("histogram received", func() bool {
		b := query(`switchpost_qual_seconds_bucket{le="1"}`)
		n := query(`switchpost_qual_seconds_count`)

		return len(b) == 1 && b[0]["value"].([]any)[1] == "2" && len(n) == 1 && n[0]["value"].([]any)[1] == "3"
	})

	if r := query(`switchpost_build_info{role="deliver"}`); len(r) != 1 {
		t.Fatalf("build info: %v", r)
	}

	eventually("resource attributes", func() bool {
		r := query(`target_info{deployment_environment_name="qual",switchpost_role="deliver",switchpost_instance="mx1"}`)

		return len(r) == 1
	})

	// An export reports the outcome of the ones before it; each process
	// has its own series.
	eventually("export counters", func() bool {
		return len(query(`switchpost_otlp_exports_total{result="ok"} > 0`)) == 2
	})

	if r := query(`switchpost_build_info{role="cleanup"}`); len(r) != 0 || refused.Load() == 0 || accepted.Load() == 0 {
		t.Fatalf("token check: cleanup series %v, refused %d, accepted %d", r, refused.Load(), accepted.Load())
	}
}

// qualQuery runs an instant query at the receiver; nil on any failure.
func qualQuery(client *http.Client, base, q string) []map[string]any {
	resp, err := client.Get(base + "/api/v1/query?query=" + url.QueryEscape(q))
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	var r struct {
		Data struct {
			Result []map[string]any `json:"result"`
		} `json:"data"`
	}

	b, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(b, &r)

	return r.Data.Result
}

// qualEventually waits up to a minute for cond.
func qualEventually(t *testing.T, what string, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(60 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: timed out", what)
		}

		time.Sleep(500 * time.Millisecond)
	}
}

// qualFiles writes the receiver's TLS files and web config to a directory
// the container reads and the client's CA and token to another.
func qualFiles(t *testing.T) (srvDir, cliDir, caFile, tokFile string, ca *testpki.CA) {
	t.Helper()

	// The receiver's files are read by the container's user.
	srvDir, cliDir = t.TempDir(), t.TempDir()
	if err := os.Chmod(srvDir, 0o755); err != nil {
		t.Fatal(err)
	}

	ca = testpki.NewCA(t, "otlp qual CA")
	chain, key := ca.Server(t, "127.0.0.1").Write(t, srvDir)

	for _, f := range []string{chain, key} {
		if err := os.Chmod(f, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	web := "tls_server_config:\n  cert_file: /cfg/chain.pem\n  key_file: /cfg/key.pem\n"
	if err := os.WriteFile(filepath.Join(srvDir, "web.yml"), []byte(web), 0o644); err != nil {
		t.Fatal(err)
	}

	caFile, tokFile = filepath.Join(cliDir, "ca.pem"), filepath.Join(cliDir, "token")
	if err := os.WriteFile(caFile, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(tokFile, []byte("synthetic-qual-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	return srvDir, cliDir, caFile, tokFile, ca
}
