package receive

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/lookup"
)

// srsReturnPeer answers /v1/returns/validate: an address with "forged"
// in its local part is refused, one with "valid" issued, anything else
// finds the store down.
func srsReturnPeer(t *testing.T) string {
	t.Helper()

	sock := filepath.Join(shortDir(t), "srs.sock")

	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Recipient string }

		_ = json.NewDecoder(r.Body).Decode(&in)

		switch {
		case strings.Contains(in.Recipient, "forged"):
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "error", "code": "invalid_srs_token"})
		case strings.Contains(in.Recipient, "valid"):
			_ = json.NewEncoder(w).Encode(map[string]string{"recipient": "user@origin.test"})
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "error", "code": "store_unavailable"})
		}
	})}

	go func() { _ = srv.Serve(l) }()

	t.Cleanup(func() { _ = srv.Close() })

	return sock
}

// TestSRSReturnRecipients (M6.1): the SRS domain's recipients map on an
// srsmail connection accepts an issued return address, rejects a forged
// one as unknown and defers when srsmail cannot answer.
func TestSRSReturnRecipients(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sock := srsReturnPeer(t)

	r, logs := testRules(t, func(ic *config.Instance) {
		ic.Connections = map[string]config.LookupConnection{"srs": {Type: "srsmail", Endpoint: "unix:" + sock, Token: config.SecretFile(token),
			MaxReplyBytes: 4096, LookupTimeout: config.Duration(2 * time.Second)}}
		ic.Maps["returns"] = config.LookupMap{ConnectionRef: "srs", Name: lookup.SRSReturnMap, Service: "map"}
		ic.InboundDomains = []config.InboundDomain{{Domain: "srs.example.test", RecipientsMap: "returns"}}
		ic.LookupParallel, ic.LookupWaiting, ic.LookupWait = 4, 4, config.Duration(1e8)
		ic.RecipientDelimiter = "+"
	})

	for rcpt, want := range map[string]int{
		"SRS0=valid=AA=origin.test=user@srs.example.test":  0,
		"SRS0=forged=AA=origin.test=user@srs.example.test": 550,
		"SRS0=down=AA=origin.test=user@srs.example.test":   451,
	} {
		rp, _ := r.directory(context.Background(), rcpt)
		if rp.Code != want {
			t.Errorf("%s: %d, want %d", rcpt, rp.Code, want)
		}
	}

	// At RCPT only the null sender reaches a return address, and an
	// extension never falls back to an issued base address.
	valid := "SRS0=valid=AA=origin.test=user@srs.example.test"
	for _, c := range []struct {
		rcpt string
		null bool
		want int
	}{
		{valid, true, 0},
		{valid, false, 550},
		{"SRS0=valid=AA=origin.test=user+x@srs.example.test", true, 0},
		{"SRS0=valid=AA=origin.test=user+forged@srs.example.test", true, 550},
	} {
		if _, rp := r.recipient(context.Background(), sessionFacts{nullSender: c.null}, c.rcpt, true, ""); rp.Code != c.want {
			t.Errorf("%s null=%v: %d, want %d", c.rcpt, c.null, rp.Code, c.want)
		}
	}

	if strings.Contains(logs.String(), "origin.test") {
		t.Fatalf("log shows an address: %s", logs)
	}
}
