package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/oneaction/oneaction/scanner/internal/feeds"
	"github.com/oneaction/oneaction/scanner/internal/store"
)

// End-to-end: real NVD + CISA KEV records (testdata copied from the live feeds)
// are synced into the database, then a scan of a site whose banners say
// Apache 2.4.49, nginx 1.20.0 and PHP 8.1.10 must report exactly the real CVEs.
func TestFeedSyncThenScanFindsRealCVEs(t *testing.T) {
	pool := setupDB(t)
	ctx := context.Background()

	nvdJSON, err := os.ReadFile("../feeds/testdata/nvd_page.json")
	must(t, err)
	kevJSON, err := os.ReadFile("../feeds/testdata/kev.json")
	must(t, err)
	var nvdQueries []string
	feedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nvd":
			nvdQueries = append(nvdQueries, r.URL.RawQuery)
			_, _ = w.Write(nvdJSON)
		case "/kev":
			_, _ = w.Write(kevJSON)
		default:
			http.NotFound(w, r)
		}
	}))
	defer feedSrv.Close()

	nvd := feeds.NewNVDClient(feedSrv.URL+"/nvd", "")
	nvd.Delay = 0
	syncer := &feeds.Syncer{
		Store: &feeds.Store{DB: pool}, NVD: nvd, KEVURL: feedSrv.URL + "/kev",
		HTTP: http.DefaultClient, Log: t.Logf, Now: time.Now,
	}
	must(t, syncer.Store.CheckSchema(ctx))
	n, err := syncer.SyncNVD(ctx)
	must(t, err)
	if n != 3 {
		t.Fatalf("synced %d CVEs", n)
	}
	_, err = syncer.SyncKEV(ctx)
	must(t, err)

	// Second run must be incremental (date-filtered).
	_, err = syncer.SyncNVD(ctx)
	must(t, err)
	if len(nvdQueries) != 2 || !contains(nvdQueries[1], "lastModStartDate") || contains(nvdQueries[0], "lastModStartDate") {
		t.Fatalf("queries: %v", nvdQueries)
	}

	// Seed an owner, a verified domain and a queued scan.
	scanID := seedScan(t, pool)
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Server", "Apache/2.4.49 (Unix)")
		w.Header().Add("Server", "nginx/1.20.0")
		w.Header().Set("X-Powered-By", "PHP/8.1.10")
	}))
	defer site.Close()
	r := &Runner{Store: store.New(pool), BaseURL: site.URL, AllowPrivate: true, CheckDelay: time.Millisecond}
	must(t, r.Run(ctx, scanID))

	rows, err := pool.Query(ctx, `
		SELECT f.cve_id, c.in_cisa_kev FROM findings f JOIN cves c ON c.id=f.cve_id
		WHERE f.scan_id=$1 ORDER BY f.cve_id`, scanID)
	must(t, err)
	got := map[string]bool{}
	for rows.Next() {
		var id string
		var kev bool
		must(t, rows.Scan(&id, &kev))
		got[id] = kev
	}
	want := map[string]bool{"CVE-2021-23017": false, "CVE-2021-41773": true, "CVE-2024-4577": true}
	if len(got) != len(want) {
		t.Fatalf("findings %v, want %v", got, want)
	}
	for id, kev := range want {
		if k, ok := got[id]; !ok || k != kev {
			t.Fatalf("finding %s: got present=%v kev=%v", id, ok, k)
		}
	}
}

func seedScan(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	ctx := context.Background()
	var uid, did, sid string
	must(t, pool.QueryRow(ctx, `INSERT INTO users(email,password_hash) VALUES ('e2e@example.com','x') RETURNING id`).Scan(&uid))
	must(t, pool.QueryRow(ctx, `INSERT INTO domains(owner_id,name,verification_method,verification_token,verified_at)
		VALUES ($1,'example.com','dns','tok',now()) RETURNING id`, uid).Scan(&did))
	must(t, pool.QueryRow(ctx, `INSERT INTO scans(domain_id) VALUES ($1) RETURNING id`, did).Scan(&sid))
	return sid
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
