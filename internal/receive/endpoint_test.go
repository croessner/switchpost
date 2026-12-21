package receive

import (
	"context"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
	"github.com/croessner/switchpost/internal/lookupconn"
	"github.com/croessner/switchpost/internal/receive/milter"
	"github.com/croessner/switchpost/internal/receive/policysvc"
)

// TestDialGuard: a TCP connection to an unauthenticated endpoint goes to
// loopback, and with network private also to a private address; Unix
// sockets are not checked.
func TestDialGuard(t *testing.T) {
	for _, tc := range []struct {
		network, nw, address string
		ok                   bool
	}{
		{"", "tcp4", "127.0.0.1:1", true},
		{"loopback", "tcp6", "[::1]:1", true},
		{"loopback", "tcp4", "10.0.0.5:1", false},
		{config.NetworkPrivate, "tcp4", "10.0.0.5:1", true},
		{config.NetworkPrivate, "tcp6", "[fd12::5]:1", true},
		{config.NetworkPrivate, "tcp4", "192.0.2.1:1", false},
		{config.NetworkPrivate, "tcp4", "0.0.0.0:1", false},
		{"", "unix", "/run/x.sock", true},
	} {
		if err := dialGuard(tc.network)(tc.nw, tc.address, nil); (err == nil) != tc.ok {
			t.Errorf("%s %s %s: %v", tc.network, tc.nw, tc.address, err)
		}
	}
}

// TestEndpointGuardWired: Socketmap, policy and Milter clients refuse a
// connection the guard refuses before anything is sent. The unspecified
// address reaches a local listener but is neither loopback nor private.
func TestEndpointGuardWired(t *testing.T) {
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = ln.Close() }()

	accepted := make(chan struct{}, 4)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}

			accepted <- struct{}{}

			_ = c.Close()
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	addr := net.JoinHostPort("0.0.0.0", port)
	guard := dialGuard(config.NetworkPrivate)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sm := lookup.NewSocketmap(lookup.SocketmapConfig{Network: "tcp", Address: addr, Control: guard, MaxQuery: 100, MaxReply: 100, MaxDigits: 5, ConnectTimeout: time.Second})
	defer sm.Close()

	if r := sm.Lookup(ctx, "m", "k"); r.Kind == lookup.Hit || !strings.Contains(r.Detail, "outside the allowed network") {
		t.Errorf("socketmap: %+v", r)
	}

	pc := policysvc.New(policysvc.Config{Network: "tcp", Address: addr, Control: guard, Timeout: time.Second, ConnectTimeout: time.Second, MaxReply: 100})
	defer pc.Close()

	if _, err := pc.Query(ctx, nil); err == nil || !strings.Contains(err.Error(), "outside the allowed network") {
		t.Errorf("policy: %v", err)
	}

	if _, err := milter.Open(ctx, milter.Config{Network: "tcp", Address: addr, Control: guard, ConnectTimeout: time.Second}); err == nil ||
		!strings.Contains(err.Error(), "outside the allowed network") {
		t.Errorf("milter: %v", err)
	}

	select {
	case <-accepted:
		t.Fatal("a refused endpoint was connected")
	default:
	}
}

// TestEndpointGuardConfigured: receive gives every Socketmap, policy and
// Milter client the guard of its configured network.
func TestEndpointGuardConfigured(t *testing.T) {
	ic := instance(t.TempDir())
	ic.MilterFilters = map[string]config.MilterFilter{"f": {Endpoint: "opendkim:8891", Network: config.NetworkPrivate}}

	checks := map[string]func(string, string, syscall.RawConn) error{
		"socketmap": lookupconn.SocketmapConfig(config.LookupConnection{Type: "socketmap", Endpoint: "pfxhttp:23450", Network: config.NetworkPrivate}).Control,
		"milter":    compileMilters(ic)["f"].cfg.Control,
		"policy":    policyConfig(config.PolicyService{Endpoint: "policy:9000", Network: config.NetworkPrivate}).Control,
	}

	for name, ctl := range checks {
		if ctl == nil || ctl("tcp4", "192.0.2.1:1", nil) == nil || ctl("tcp4", "10.0.0.5:1", nil) != nil {
			t.Errorf("%s: guard missing or not private", name)
		}
	}
}
