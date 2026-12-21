package metrics

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/testpki"
)

func serveTest(t *testing.T, c ServeConfig, regs ...*Registry) (string, func() error) {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)

	go func() { done <- ServeListener(ctx, l, c, regs...) }()

	var (
		once    sync.Once
		stopErr error
	)

	stop := func() error {
		once.Do(func() {
			cancel()

			select {
			case stopErr = <-done:
			case <-time.After(5 * time.Second):
				t.Error("the listener did not stop")
			}
		})

		return stopErr
	}

	t.Cleanup(func() { _ = stop() })

	return l.Addr().String(), stop
}

// TestServe (M4.5 WP-4): the scrape path answers GET and HEAD with every
// registry's text, other paths and methods do not, and a stop ends the
// listener cleanly.
func TestServe(t *testing.T) {
	a, b := New(0), New(0)
	a.Counter("switchpost_a_total", "A.").Inc()
	b.Gauge("switchpost_b", "B.", "role").Set(2, "queue")

	addr, stop := serveTest(t, ServeConfig{Path: "/metrics", Timeout: time.Second}, a, b)

	res, err := http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}

	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()

	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != ContentType ||
		!strings.Contains(string(body), "switchpost_a_total 1\n") || !strings.Contains(string(body), `switchpost_b{role="queue"} 2`) {
		t.Fatalf("scrape: %d %q\n%s", res.StatusCode, res.Header.Get("Content-Type"), body)
	}

	for _, c := range []struct {
		method, path string
		want         int
	}{
		{http.MethodHead, "/metrics", http.StatusOK},
		{http.MethodPost, "/metrics", http.StatusMethodNotAllowed},
		{http.MethodGet, "/", http.StatusNotFound},
		{http.MethodGet, "/metrics/x", http.StatusNotFound},
	} {
		req, _ := http.NewRequest(c.method, "http://"+addr+c.path, nil)

		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}

		_ = res.Body.Close()

		if res.StatusCode != c.want {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, res.StatusCode, c.want)
		}
	}

	if err := stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
}

// TestServeTLS: with a TLS configuration that requires client
// certificates, a scraper without one is refused and one with a verified
// certificate is answered.
func TestServeTLS(t *testing.T) {
	ca := testpki.NewCA(t, "scrape CA")
	srv := ca.Server(t, "127.0.0.1")
	client := ca.Client(t, "prometheus")

	reg := New(0)
	reg.Counter("switchpost_a_total", "A.").Inc()

	addr, _ := serveTest(t, ServeConfig{Timeout: time.Second, TLS: &tls.Config{
		Certificates: []tls.Certificate{srv.Cert}, ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12,
	}}, reg)

	get := func(certs ...tls.Certificate) (*http.Response, error) {
		c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), Certificates: certs, MinVersion: tls.VersionTLS12}}}

		return c.Get("https://" + addr + "/metrics")
	}

	if res, err := get(); err == nil {
		_ = res.Body.Close()

		t.Fatal("a scraper without a client certificate was answered")
	}

	res, err := get(client.Cert)
	if err != nil {
		t.Fatal(err)
	}

	_ = res.Body.Close()

	if res.StatusCode != http.StatusOK {
		t.Fatalf("verified scraper: %d", res.StatusCode)
	}
}

// TestServeListenFailure: an address in use is the listener's error.
func TestServeListenFailure(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	if err := Serve(t.Context(), ServeConfig{Listen: l.Addr().String(), Timeout: time.Second}, New(0)); err == nil {
		t.Fatal("a second listener on the same address")
	}
}

// TestServeStopsWithEverySlotHeld:
// idle peers holding every connection slot delay a stop by at most the
// scrape timeout.
func TestServeStopsWithEverySlotHeld(t *testing.T) {
	addr, stop := serveTest(t, ServeConfig{Timeout: time.Second}, New(0))

	for range MaxScrapeConns + 4 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}

		defer c.Close()
	}

	time.Sleep(100 * time.Millisecond)

	start := time.Now()

	if err := stop(); err != nil {
		t.Fatal(err)
	}

	if d := time.Since(start); d > 2500*time.Millisecond {
		t.Fatalf("stop took %v", d)
	}
}
