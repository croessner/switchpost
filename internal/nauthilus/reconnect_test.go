package nauthilus

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/nauthilus/nauthilustest"
)

// TestPasswordReconnect: after a real outage (the server gone, the
// connection broken) a login succeeds within a few seconds of the
// service's return, not after grpc's two-minute backoff.
func TestPasswordReconnect(t *testing.T) {
	srv := nauthilustest.Start(t, "switchpost", "service-secret", map[string]nauthilustest.Identity{
		"anna@example.test": {Password: "user-secret", Account: "u-anna"},
	})

	p, err := NewPassword(PasswordConfig{
		Endpoint: srv.Addr, BasicUser: "switchpost", BasicPassword: "service-secret",
		TLS: &tls.Config{RootCAs: srv.CA.Pool(), ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12},
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = p.Close() })

	if v := check(p, 5*time.Second); v.Result != OK || v.Account != "u-anna" {
		t.Fatalf("before the outage: %+v", v)
	}

	srv.Stop()

	// Several failed checks drive the connection into backoff.
	for range 12 {
		if v := check(p, 500*time.Millisecond); v.Result != Unavailable {
			t.Fatalf("during the outage: %+v", v)
		}

		time.Sleep(time.Second)
	}

	srv.Restart(t)

	back := time.Now()

	for {
		v := check(p, time.Second)
		if v.Result == OK {
			break
		}

		if time.Since(back) > 2*maxReconnectDelay+2*time.Second {
			t.Fatalf("no login %v after the service returned: %+v", time.Since(back), v)
		}

		time.Sleep(200 * time.Millisecond)
	}
}
