package role

import (
	"log/slog"
	"reflect"
	"testing"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/manage"
)

// TestGrants (M4.5 WP-2): roles limited to other instances grant nothing,
// permissions of several roles add up per user ID, and an unknown user
// name is skipped.
func TestGrants(t *testing.T) {
	roles := map[string]config.AdminRole{
		"ops":     {Permissions: []string{"queue_mutate", "inspect"}, Users: []string{"1001"}},
		"support": {Permissions: []string{"inspect"}, Users: []string{"1002", "1001"}, Instances: []string{"mx1"}},
		"other":   {Permissions: []string{"queue_mutate"}, Users: []string{"1002"}, Instances: []string{"mx2"}},
		"ghost":   {Permissions: []string{"inspect"}, Users: []string{"no-such-user-switchpost"}},
	}

	got := manage.Grants(roles, "mx1", slog.New(slog.DiscardHandler))
	want := map[uint32][]string{1001: {"inspect", "queue_mutate"}, 1002: {"inspect"}}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("grants %v, want %v", got, want)
	}
}

// TestPrincipals (M4.5 WP-2d): a remote name gets its roles' rights on
// the instance, capped by the listener; an empty cap is inspect only,
// and a name capped to nothing is known but granted nothing.
func TestPrincipals(t *testing.T) {
	roles := map[string]config.AdminRole{
		"ops":     {Permissions: []string{"queue_mutate", "inspect", "activate"}, Principals: []string{"ops.example.test"}},
		"deploy":  {Permissions: []string{"activate"}, Principals: []string{"ci.example.test"}},
		"other":   {Permissions: []string{"inspect"}, Principals: []string{"far.example.test"}, Instances: []string{"mx2"}},
		"local":   {Permissions: []string{"inspect"}, Users: []string{"1001"}},
		"support": {Permissions: []string{"inspect"}, Principals: []string{"ops.example.test"}, Instances: []string{"mx1"}},
	}

	got := manage.Principals(roles, "mx1", []string{"inspect", "queue_mutate"})
	want := map[string][]string{"ops.example.test": {"inspect", "queue_mutate"}, "ci.example.test": {}}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("principals %v, want %v", got, want)
	}

	if got := manage.Principals(roles, "mx1", nil); !reflect.DeepEqual(got["ops.example.test"], []string{"inspect"}) {
		t.Fatalf("default cap: %v", got)
	}
}

// TestForeignPaths: of the queue view, another instance's remote
// listener and TLS profiles its own listener does not use never hold
// back a reload (M4.5 WP-2d).
func TestForeignPaths(t *testing.T) {
	r := &reloader{o: Options{Instance: "mx1", AdminRemote: map[string]config.AdminRemote{"mx1": {TLSProfile: "admin"}}}}

	for path, want := range map[string]bool{
		"admin.remote/mx2/admin.listen":         true,
		"admin.remote/mx1/admin.listen":         false,
		"tls.profiles/smtp-out/tls.min_version": true,
		"tls.profiles/admin/tls.client_ca_file": false,
		"core.instances/mx1/core.soft_bounce":   false,
		"admin.roles/ops/admin.principals/0":    false,
	} {
		if got := r.foreign(path); got != want {
			t.Errorf("foreign(%s) = %v, want %v", path, got, want)
		}
	}

	// The scrape listener's profile is the queue's own; without a remote listener it still counts.
	sc := &reloader{o: Options{Instance: "mx1", ScrapeTLS: "scrape"}}

	for path, want := range map[string]bool{
		"tls.profiles/scrape/tls.client_ca_file": false,
		"tls.profiles/admin/tls.client_ca_file":  true,
		"tls.profiles/scraper/tls.min_version":   true,
	} {
		if got := sc.foreign(path); got != want {
			t.Errorf("scrape: foreign(%s) = %v, want %v", path, got, want)
		}
	}

	// Names the compiler quotes are matched whole.
	q := &reloader{o: Options{Instance: "mx 1", AdminRemote: map[string]config.AdminRemote{"mx 1": {TLSProfile: "adm/x"}}}}

	for path, want := range map[string]bool{
		config.Path{"tls.profiles", "adm/x", "tls.client_ca_file"}.String():    false,
		config.Path{"tls.profiles", "adm/y", "tls.client_ca_file"}.String():    true,
		config.Path{"tls.profiles", "adm", "tls.client_ca_file"}.String():      true,
		config.Path{"admin.remote", "mx 1", "admin.permissions", "0"}.String(): false,
		config.Path{"admin.remote", "mx 2", "admin.listen"}.String():           true,
	} {
		if got := q.foreign(path); got != want {
			t.Errorf("foreign(%s) = %v, want %v", path, got, want)
		}
	}

	if !(&reloader{o: Options{Instance: "mx1"}}).foreign("tls.profiles/admin/tls.min_version") {
		t.Error("without a remote listener every TLS profile is foreign")
	}
}
