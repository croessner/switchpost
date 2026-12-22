//go:build pgtest

package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/croessner/switchpost/internal/config"
	"github.com/croessner/switchpost/internal/pgpool"
	"github.com/croessner/switchpost/internal/tlsrpt"
)

func testConfig(t *testing.T) pgpool.Config {
	t.Helper()

	dir, port, err := config.PostgreSQLEndpoint(os.Getenv("SWITCHPOST_PG_SOCKET"))
	if err != nil {
		t.Fatal("SWITCHPOST_PG_SOCKET is not set: run contrib/pgtest/run.sh")
	}

	return pgpool.Config{Host: dir, Port: port, Database: "switchpost", User: "switchpost", ConnectTimeout: 2 * time.Second, StatementTimeout: 3 * time.Second, PoolSize: 8}
}

func openShared(t *testing.T, org string, clk *clock) *Shared {
	t.Helper()

	s, err := OpenShared(t.Context(), testConfig(t), org, 7*24*time.Hour, clk.now)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = s.Close() })

	return s
}

func orgName(t *testing.T) string {
	t.Helper()

	return strings.ToLower(t.Name()) + time.Now().Format("150405.000000")
}

func TestSharedContract(t *testing.T) {
	clk := &clock{t: day0.Add(time.Hour)}
	org := orgName(t)
	storeContract(t, openShared(t, org, clk), clk)

	s := openShared(t, org, clk)

	for _, table := range []string{"batch", "day", "part"} {
		var n int
		if err := s.pool.QueryRow(t.Context(), "SELECT count(*) FROM sp_tlsrpt_"+table+" WHERE org = $1", org).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d rows beyond the retention, %v", table, n, err)
		}
	}
}

// TestSharedServices (M12.4 exit evidence): services on one database accept
// repeated batches at the same time while others fix the days; every session
// is in the report or counted as late, and each policy domain and day gets
// one report.
func TestSharedServices(t *testing.T) {
	const (
		services = 4
		sources  = 6
		batches  = 10
		domains  = 5
	)

	clk := &clock{t: day0.Add(25*time.Hour + time.Minute)}
	org := orgName(t)

	ms := newMailServer(t, nil)
	key, _ := reportKey(t)
	txt := fakeTXT{}

	var svcs []*Service

	for range services {
		svcs = append(svcs, &Service{
			Orgs:     map[string]*Organization{org: {Name: org, Contact: "r@sender.example.org", RetryWindow: 24 * time.Hour, Journal: openShared(t, org, clk), DKIM: key}},
			Resolver: txt, FollowUp: time.Hour, Log: slog.New(slog.DiscardHandler), Now: clk.now, Submission: &Submission{Endpoint: ms.addr}, started: day0,
		})
	}

	for i := range domains {
		txt[fmt.Sprintf("_smtp._tls.d%d.test", i)] = []string{"v=TLSRPTv1;rua=mailto:r@d.test"}
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		late int64
	)

	for src := range sources {
		for seq := range batches {
			b := batch(fmt.Sprintf("mx%d", src), uint64(seq+1), 1)
			b.Policies = nil

			for i := range domains {
				p := tlsrpt.PolicyCount{Policy: sts, Success: 1}
				p.Policy.Domain = fmt.Sprintf("d%d.test", (i+src)%domains)
				b.Policies = append(b.Policies, p)
			}

			// Two services get the same batch at once.
			for k := range 2 {
				wg.Go(func() {
					res, n, err := svcs[(src+seq+k)%services].Orgs[org].Journal.Accept(b)
					if err != nil || res == Conflict {
						t.Errorf("%s: %s %v", b.ID, res, err)
					}

					mu.Lock()
					late += n
					mu.Unlock()
				})
			}
		}
	}

	for _, s := range svcs {
		wg.Go(func() {
			for range 5 {
				s.Step(context.Background())
			}
		})
	}

	wg.Wait()

	for _, s := range svcs {
		s.Step(t.Context())
	}

	if n := ms.count(); n != domains {
		t.Errorf("%d reports for %d domains", n, domains)
	}

	var reported int64
	if err := svcs[0].Orgs[org].Journal.(*Shared).pool.QueryRow(t.Context(), `SELECT sum((p->>'total-successful-session-count')::int)
		FROM sp_tlsrpt_day, jsonb_array_elements(policies) AS p WHERE org = $1`, org).Scan(&reported); err != nil || reported+late != sources*batches*domains {
		t.Errorf("%d reported and %d late sessions, want %d, %v", reported, late, sources*batches*domains, err)
	}
}

// TestSharedTakeover: a report whose service died goes to another one after
// the claim, and a database that is away stops neither.
func TestSharedTakeover(t *testing.T) {
	clk := &clock{t: day0.Add(time.Hour)}
	org := orgName(t)
	a, b := openShared(t, org, clk), openShared(t, org, clk)

	if _, _, err := a.Accept(batch("mx1", 1, 1)); err != nil {
		t.Fatal(err)
	}

	clk.set(day0.Add(26 * time.Hour))

	if err := a.Fix(time.Hour, func(string, string) string { return "id" }); err != nil {
		t.Fatal(err)
	}

	for i, tc := range []struct {
		s     *Shared
		after time.Duration
		want  int
	}{{a, 0, 1}, {b, 0, 0}, {b, claimTime - time.Second, 0}, {b, time.Second, 1}, {a, 0, 0}} {
		clk.set(clk.now().Add(tc.after))

		if ds, err := tc.s.Due(); err != nil || len(ds) != tc.want {
			t.Errorf("step %d: %d reports, %v, want %d", i, len(ds), err, tc.want)
		}
	}

	// The late service's outcome does not undo the other's.
	if err := b.Record("2026-12-18", "example.net", StatusDelivered, time.Time{}, []string{"x"}); err != nil {
		t.Fatal(err)
	}

	if err := a.Record("2026-12-18", "example.net", StatusPending, clk.now(), nil); err != nil {
		t.Fatal(err)
	}

	if ds, err := a.Due(); err != nil || len(ds) != 0 {
		t.Errorf("a delivered report is due again: %v %v", ds, err)
	}

	err := a.tx(func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT 'secret'::int")

		return err
	})
	if !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "secret") {
		t.Errorf("%v", err)
	}

	_ = a.Close()

	fatal := make(chan error, 1)
	svc := &Service{Orgs: map[string]*Organization{org: {Name: org, Journal: a}}, Log: slog.New(slog.DiscardHandler), Now: clk.now, Fatal: fatal, started: day0}
	svc.Step(t.Context())

	if svc.broken.Load() || len(fatal) != 0 {
		t.Error("an unusable database stopped the service")
	}
}
