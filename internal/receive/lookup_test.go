package receive

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup/lookuptest"
	"github.com/croessner/switchpost/internal/lookup/lookupv1"
)

// socketmapPeer answers each "name key" request from replies, or closes
// the connection without a reply when the key is missing.
func socketmapPeer(t *testing.T, replies map[string]string) string {
	t.Helper()

	path := filepath.Join(shortDir(t), "maps.sock")

	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}

			go func() {
				defer func() { _ = c.Close() }()

				r := bufio.NewReader(c)

				for {
					var n int
					if _, err := fmt.Fscanf(r, "%d:", &n); err != nil {
						return
					}

					b := make([]byte, n+1)
					if _, err := io.ReadFull(r, b); err != nil {
						return
					}

					out, ok := replies[string(b[:n])]
					if !ok {
						return
					}

					if _, err := io.WriteString(c, out); err != nil {
						return
					}
				}
			}()
		}
	}()

	return path
}

func netstring(s string) string { return strconv.Itoa(len(s)) + ":" + s + "," }

// TestSenderLoginSocketmap: sender_login through a Socketmap map
// (M3.2 WP-1, docs/lookup.md): a listed account continues, a miss or an
// unlisted account rejects, an empty value, a malformed reply, an
// invalid element and an outage defer, and observation of an
// unavailable map logs and continues.
func TestSenderLoginSocketmap(t *testing.T) {
	path := socketmapPeer(t, map[string]string{
		"sender_logins sales@example.test":  netstring("OK u-anna,u ben"),
		"sender_logins anna@example.test":   netstring("OK u-anna"),
		"sender_logins nobody@example.test": netstring("NOTFOUND "),
		"sender_logins empty@example.test":  netstring("OK "),
		"sender_logins broken@example.test": "5:OK x;",
		"sender_logins ctl@example.test":    netstring("OK u-anna,\x01x"),
		"sender_logins temp@example.test":   netstring("TEMP backend"),
		"sender_logins perm@example.test":   netstring("PERM no such map"),
	})

	dynamic := func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"maps": {
			Type: "socketmap", Endpoint: "unix:" + path, MaxQueryBytes: 1000, MaxReplyBytes: 1000, MaxLengthDigits: 10,
			ConnectTimeout: config.Duration(1e9), WriteTimeout: config.Duration(1e9), ReadTimeout: config.Duration(1e9),
			LookupTimeout: config.Duration(2e9), IdleTimeout: config.Duration(10e9), MaxAge: config.Duration(100e9),
		}}
		ic.Maps = map[string]config.LookupMap{"logins": {Type: "static", ConnectionRef: "maps", Name: "sender_logins"}}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
	}

	r, logs := testRules(t, dynamic)
	sub := func(account string) sessionFacts {
		return sessionFacts{listener: "s587", ingress: "submission", account: account}
	}

	for sender, tc := range map[string]struct {
		account string
		code    int
	}{
		"Sales@Example.test":  {"u ben", 0},
		"anna@example.test":   {"u-anna", 0},
		"anna@example.test ":  {"u-ben", 553},
		"nobody@example.test": {"u-anna", 553},
		"empty@example.test":  {"u-anna", 451},
		"broken@example.test": {"u-anna", 451},
		"ctl@example.test":    {"u-anna", 451},
		"temp@example.test":   {"u-anna", 451},
		"perm@example.test":   {"u-anna", 451},
		"gone@example.test":   {"u-anna", 451},
	} {
		if rp := r.mail(context.Background(), sub(tc.account), strings.TrimSpace(sender), nil); rp.Code != tc.code {
			t.Errorf("%s as %s: %d, want %d", sender, tc.account, rp.Code, tc.code)
		}
	}

	for _, want := range []string{"kind=contract", "kind=unavailable", "level=ERROR", "kind=config"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %s: %s", want, logs)
		}
	}

	if strings.Contains(logs.String(), "example.test") || strings.Contains(logs.String(), "u-anna") {
		t.Fatalf("log shows a key or a value: %s", logs)
	}

	// Behind an earlier permit the check still runs, and its lookup
	// failure still defers.
	early, _ := testRules(t, func(ic *config.Instance) {
		dynamic(ic)
		ic.MailFromRules = append([]config.MailFromRule{{ID: "ours", Mode: "enforce", When: config.MailCondition{SenderDomains: []string{"example.test"}}, Action: "permit"}}, ic.MailFromRules...)
	})
	if rp := early.mail(context.Background(), sub("u-anna"), "temp@example.test", nil); rp.Code != 451 {
		t.Fatalf("failure behind a permit: %d", rp.Code)
	}

	if rp := early.mail(context.Background(), sub("u-anna"), "anna@example.test", nil); rp.Code != 0 {
		t.Fatalf("hit behind a permit: %d", rp.Code)
	}

	// Observed with the service gone: logged, the list continues.
	watched, wlogs := testRules(t, func(ic *config.Instance) {
		dynamic(ic)
		ic.Connections["maps"] = config.LookupConnection{Type: "socketmap", Endpoint: "unix:" + filepath.Join(shortDir(t), "gone.sock"),
			MaxQueryBytes: 1000, MaxReplyBytes: 1000, MaxLengthDigits: 10, LookupTimeout: config.Duration(1e9)}
		ic.MailFromRules[len(ic.MailFromRules)-1].Mode = "observe"
	})
	if rp := watched.mail(context.Background(), sub("u-anna"), "anna@example.test", nil); rp.Code != 0 || !strings.Contains(wlogs.String(), "intended=error") {
		t.Fatalf("observed outage: %d %s", rp.Code, wlogs)
	}
}

func socketmapConn(endpoint string) config.LookupConnection {
	return config.LookupConnection{
		Type: "socketmap", Endpoint: endpoint, MaxQueryBytes: 1000, MaxReplyBytes: 1000, MaxLengthDigits: 10,
		ConnectTimeout: config.Duration(1e9), WriteTimeout: config.Duration(1e9), ReadTimeout: config.Duration(1e9),
		LookupTimeout: config.Duration(2e9), IdleTimeout: config.Duration(10e9), MaxAge: config.Duration(100e9),
	}
}

// TestSenderLoginSocketmapSession runs sender_login through a Socketmap
// map in a real session: enforced, a listed sender passes and an outage
// defers MAIL; observed, the outage is logged and MAIL passes.
func TestSenderLoginSocketmapSession(t *testing.T) {
	path := socketmapPeer(t, map[string]string{"sender_logins anna@example.test": netstring("OK u-anna")})

	for _, mode := range []string{"enforce", "observe"} {
		addrs, ca, _, logs, _ := authPipelineStore(t, "none", func(ic *config.Instance) {
			ic.Connections = map[string]config.LookupConnection{"maps": socketmapConn("unix:" + path)}
			ic.Maps = map[string]config.LookupMap{"logins": {Type: "static", ConnectionRef: "maps", Name: "sender_logins"}}
			ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
			ic.MailFromDefault = "permit"
			ic.MailFromRules = []config.MailFromRule{{ID: "logins", Mode: mode, Use: "sender_login", MapRef: "logins", When: config.MailCondition{Ingress: []string{"submission"}}}}
		})

		c := dial(t, addrs["s587"])
		c.ehlo()
		c.startTLS(ca, nil)
		c.ehlo()
		expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235")
		expect(t, c.cmd("MAIL FROM:<anna@example.test>"), "250 ")
		expect(t, c.cmd("RSET"), "250 ")

		// The peer closes without a reply for an unknown key: an outage.
		if mode == "enforce" {
			expect(t, c.cmd("MAIL FROM:<gone@example.test>"), "451 4.7.1")

			continue
		}

		expect(t, c.cmd("MAIL FROM:<gone@example.test>"), "250 ")

		if !strings.Contains(logs.String(), "rule=logins") || !strings.Contains(logs.String(), "intended=error") || !strings.Contains(logs.String(), "lookup failed") {
			t.Fatalf("observed outage not logged:\n%s", logs)
		}
	}
}

// TestLookupSaturationSession: with one lookup slot and no waiting, a
// second session's MAIL defers while the first lookup is running; it is
// never a miss.
func TestLookupSaturationSession(t *testing.T) {
	release := make(chan struct{})
	path := slowPeer(t, release)

	addrs, ca, _, _, _ := authPipelineStore(t, "none", func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"maps": socketmapConn("unix:" + path)}
		ic.Maps = map[string]config.LookupMap{"logins": {Type: "static", ConnectionRef: "maps", Name: "sender_logins"}}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 1, 0, config.Duration(1e7)
		ic.MailFromDefault = "permit"
		ic.MailFromRules = []config.MailFromRule{{ID: "logins", Mode: "enforce", Use: "sender_login", MapRef: "logins", When: config.MailCondition{Ingress: []string{"submission"}}}}
	})

	login := func() *smtpClient {
		c := dial(t, addrs["s587"])
		c.ehlo()
		c.startTLS(ca, nil)
		c.ehlo()
		expect(t, c.cmd("AUTH PLAIN "+plain("anna@example.test", marker)), "235")

		return c
	}

	first, second := login(), login()
	done := make(chan string)

	go func() { done <- first.cmd("MAIL FROM:<anna@example.test>") }()

	time.Sleep(200 * time.Millisecond)
	expect(t, second.cmd("MAIL FROM:<anna@example.test>"), "451 4.7.1")
	close(release)
	expect(t, <-done, "250 ")
}

// slowPeer answers every request with the account u-anna once release
// is closed.
func slowPeer(t *testing.T, release chan struct{}) string {
	t.Helper()

	path := filepath.Join(shortDir(t), "slow.sock")

	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}

			go func() {
				defer func() { _ = c.Close() }()

				r := bufio.NewReader(c)

				var n int
				if _, err := fmt.Fscanf(r, "%d:", &n); err != nil {
					return
				}

				if _, err := io.ReadFull(r, make([]byte, n+1)); err != nil {
					return
				}

				<-release

				_, _ = io.WriteString(c, netstring("OK u-anna"))
			}()
		}
	}()

	return path
}

// TestSenderLoginGRPC: sender_login through MapService (an account list)
// and through SenderService (a verdict for the pair); an unavailable
// provider defers.
func TestSenderLoginGRPC(t *testing.T) {
	srv := lookuptest.Start(t, 1<<20)
	srv.Map = func(r *lookupv1.LookupRequest) (*lookupv1.LookupResponse, error) {
		if string(r.GetKey()) == "anna@example.test" {
			return &lookupv1.LookupResponse{Result: &lookupv1.LookupResponse_Value{Value: []byte("u-anna,u-dora")}}, nil
		}

		if string(r.GetKey()) == "down@example.test" {
			return nil, lookuptest.Unavailable()
		}

		return &lookupv1.LookupResponse{Result: &lookupv1.LookupResponse_Miss{Miss: &lookupv1.Miss{}}}, nil
	}
	srv.Sender = func(r *lookupv1.CheckSenderRequest) (*lookupv1.CheckSenderResponse, error) {
		switch {
		case r.GetEnvelopeSender() == "down@example.test":
			return nil, lookuptest.Unavailable()
		case r.GetAccountId() == "u-anna" && r.GetEnvelopeSender() == "anna@example.test":
			return &lookupv1.CheckSenderResponse{Result: lookupv1.CheckSenderResponse_ALLOWED}, nil
		case r.GetAccountId() == "u-ben":
			return &lookupv1.CheckSenderResponse{Result: lookupv1.CheckSenderResponse_DENIED}, nil
		default:
			return &lookupv1.CheckSenderResponse{Result: lookupv1.CheckSenderResponse_UNLISTED}, nil
		}
	}

	dir := t.TempDir()
	chain, key := srv.Client.Write(t, dir)
	caFile := filepath.Join(dir, "ca.pem")

	if err := os.WriteFile(caFile, srv.CA.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	sub := func(account string) sessionFacts {
		return sessionFacts{listener: "s587", ingress: "submission", account: account}
	}

	for _, service := range []string{"map", "sender"} {
		r, logs := testRules(t, func(ic *config.Instance) {
			ic.Connections = map[string]config.LookupConnection{"dir": {
				Type: "grpc", Endpoint: srv.Addr, MaxQueryBytes: 10000, MaxReplyBytes: 10000,
				ConnectTimeout: config.Duration(1e9), LookupTimeout: config.Duration(2e9),
				MTLS: config.LookupMTLS{ServerName: "127.0.0.1", CAFile: caFile, Chain: config.SecretFile(chain), PrivateKey: config.SecretFile(key)},
			}}
			ic.Maps = map[string]config.LookupMap{"logins": {Type: "static", ConnectionRef: "dir", Name: "sender_logins", Service: service}}
			ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
		})

		for _, tc := range []struct {
			account, sender string
			code            int
		}{
			{"u-anna", "anna@example.test", 0},
			{"u-anna", "Anna@Example.TEST", 0},
			{"u-ben", "anna@example.test", 553},
			{"u-cara", "anna@example.test", 553},
			{"u-anna", "nobody@example.test", 553},
			{"u-anna", "down@example.test", 451},
		} {
			if rp := r.mail(context.Background(), sub(tc.account), tc.sender, nil); rp.Code != tc.code {
				t.Errorf("%s: %s as %s: %d, want %d", service, tc.sender, tc.account, rp.Code, tc.code)
			}
		}

		if !strings.Contains(logs.String(), "kind=unavailable") {
			t.Errorf("%s: outage not logged: %s", service, logs)
		}
	}
}
