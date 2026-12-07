package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/oneaction/oneaction/scanner/internal/store"
)

// Integration test: needs TEST_DATABASE_URL (the database is wiped).
// Schema comes from backend/migrations so both services share one source of truth.

func setupDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob("../../../backend/migrations/*.up.sql")
	if len(files) == 0 {
		t.Fatal("migrations not found")
	}
	sort.Strings(files)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, string(b)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	return pool
}

func seed(t *testing.T, pool *pgxpool.Pool, verified bool) (scanID string) {
	t.Helper()
	ctx := context.Background()
	var uid, did string
	must(t, pool.QueryRow(ctx, `INSERT INTO users(email,password_hash) VALUES ('o@example.com','x') RETURNING id`).Scan(&uid))
	verifiedAt := "NULL"
	if verified {
		verifiedAt = "now()"
	}
	must(t, pool.QueryRow(ctx, `INSERT INTO domains(owner_id,name,verification_method,verification_token,verified_at)
		VALUES ($1,'example.com','dns','tok',`+verifiedAt+`) RETURNING id`, uid).Scan(&did))
	must(t, pool.QueryRow(ctx, `INSERT INTO scans(domain_id) VALUES ($1) RETURNING id`, did).Scan(&scanID))

	_, err := pool.Exec(ctx, `
		INSERT INTO cves(id, summary, cvss_score, severity, in_cisa_kev) VALUES
		 ('CVE-2021-41773','Path traversal in Apache HTTP Server 2.4.49',7.5,'HIGH',true),
		 ('CVE-2099-0001','Fixed long ago',5.0,'MEDIUM',false),
		 ('CVE-2099-0002','PHP range',9.8,'CRITICAL',false);
		INSERT INTO cve_affected(cve_id,vendor,product,exact_version,version_start_including,version_end_excluding) VALUES
		 ('CVE-2021-41773','apache','http_server','2.4.49',NULL,NULL),
		 ('CVE-2099-0001','apache','http_server',NULL,'2.0','2.2.0'),
		 ('CVE-2099-0002','php','php',NULL,'7.0','7.4.30');`)
	must(t, err)
	return scanID
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func target() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.49 (Unix)")
		w.Header().Set("X-Powered-By", "PHP/7.4.3")
		_, _ = w.Write([]byte(`<html><head><script src="/js/jquery-1.12.4.min.js"></script></head><body>hello</body></html>`))
	}))
}

func TestScanFindsMatchingCVEs(t *testing.T) {
	pool := setupDB(t)
	scanID := seed(t, pool, true)
	srv := target()
	defer srv.Close()

	// A JS library CVE: jQuery < 3.5.0.
	_, err := pool.Exec(context.Background(), `INSERT INTO cves(id, summary, cvss_score, severity) VALUES ('CVE-2099-0100','jQuery XSS',6.1,'MEDIUM');
		INSERT INTO cve_affected(cve_id, vendor, product, version_end_excluding) VALUES ('CVE-2099-0100','jquery','jquery','3.5.0')`)
	must(t, err)

	r := &Runner{Store: store.New(pool), BaseURL: srv.URL, AllowPrivate: true, CheckDelay: time.Millisecond}
	must(t, r.Run(context.Background(), scanID))

	var status string
	must(t, pool.QueryRow(context.Background(), `SELECT status FROM scans WHERE id=$1`, scanID).Scan(&status))
	if status != "done" {
		t.Fatalf("status=%s", status)
	}
	rows, err := pool.Query(context.Background(), `SELECT cve_id FROM findings WHERE scan_id=$1 AND cve_id IS NOT NULL ORDER BY cve_id`, scanID)
	must(t, err)
	var got []string
	for rows.Next() {
		var id string
		must(t, rows.Scan(&id))
		got = append(got, id)
	}
	if len(got) != 3 || got[0] != "CVE-2021-41773" || got[1] != "CVE-2099-0002" || got[2] != "CVE-2099-0100" {
		t.Fatalf("findings=%v", got)
	}
	// Configuration checks are stored as findings without a CVE.
	var csp, fix string
	must(t, pool.QueryRow(context.Background(), `SELECT severity, evidence->>'fix' FROM findings
		WHERE scan_id=$1 AND evidence->>'check'='hdr.csp_missing'`, scanID).Scan(&csp, &fix))
	if csp != "medium" || fix == "" {
		t.Fatalf("csp issue: %s %q", csp, fix)
	}
	// Running the same scan twice must not be possible.
	if err := r.Run(context.Background(), scanID); err != store.ErrNotClaimable {
		t.Fatalf("second run: %v", err)
	}
}

func TestScanRefusesUnverifiedDomain(t *testing.T) {
	pool := setupDB(t)
	scanID := seed(t, pool, false)
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()

	r := &Runner{Store: store.New(pool), BaseURL: srv.URL, AllowPrivate: true}
	must(t, r.Run(context.Background(), scanID))
	var status string
	must(t, pool.QueryRow(context.Background(), `SELECT status FROM scans WHERE id=$1`, scanID).Scan(&status))
	if status != "refused" || hit {
		t.Fatalf("status=%s, target contacted=%v", status, hit)
	}
}

func TestScanRefusesPrivateTargetInProduction(t *testing.T) {
	pool := setupDB(t)
	scanID := seed(t, pool, true)
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()

	// AllowPrivate=false: the 127.0.0.1 test server must never be contacted.
	r := &Runner{Store: store.New(pool), BaseURL: srv.URL}
	_, _ = pool.Exec(context.Background(), `UPDATE domains SET name='localhost'`)
	must(t, r.Run(context.Background(), scanID))
	var status string
	must(t, pool.QueryRow(context.Background(), `SELECT status FROM scans WHERE id=$1`, scanID).Scan(&status))
	if status != "refused" || hit {
		t.Fatalf("status=%s, target contacted=%v", status, hit)
	}
}
