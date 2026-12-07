// Command cvesync keeps the cves / cve_affected tables up to date from
// NVD (CVE API 2.0) and the CISA Known Exploited Vulnerabilities catalog.
//
//	cvesync                 # one run, then exit (e.g. from cron)
//	cvesync -interval 2h    # run forever, every 2 hours
//
// Environment: DATABASE_URL, NVD_API_KEY (optional, ~10x faster), NVD_URL, KEV_URL.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/oneaction/oneaction/scanner/internal/envfile"
	"github.com/oneaction/oneaction/scanner/internal/feeds"
)

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	if p, err := envfile.Load(); err != nil {
		log.Fatalf("read .env: %v", err)
	} else if p != "" {
		log.Printf("loaded settings from %s", p)
	}
	interval := flag.Duration("interval", 0, "repeat every interval (0 = run once)")
	skipNVD := flag.Bool("skip-nvd", false, "skip the NVD sync")
	skipKEV := flag.Bool("skip-kev", false, "skip the CISA KEV sync")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, getenv("DATABASE_URL", "postgres://oneaction:oneaction@localhost:5432/oneaction?sslmode=disable"))
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer pool.Close()
	store := &feeds.Store{DB: pool}
	if err := store.CheckSchema(ctx); err != nil {
		log.Fatal(err)
	}

	nvd := feeds.NewNVDClient(os.Getenv("NVD_URL"), os.Getenv("NVD_API_KEY"))
	nvd.Log = log.Printf
	if nvd.APIKey == "" {
		log.Println("NVD_API_KEY not set: using the public rate limit (first full sync takes ~20 minutes)")
	}
	s := &feeds.Syncer{
		Store: store, NVD: nvd, KEVURL: os.Getenv("KEV_URL"),
		HTTP: &http.Client{Timeout: time.Minute}, Log: log.Printf, Now: time.Now,
	}

	for {
		runOnce(ctx, s, *skipNVD, *skipKEV)
		if *interval == 0 || ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(*interval):
		}
	}
}

func runOnce(ctx context.Context, s *feeds.Syncer, skipNVD, skipKEV bool) {
	start := time.Now()
	if !skipNVD {
		n, err := s.SyncNVD(ctx)
		if err != nil {
			log.Printf("nvd sync failed after %d CVEs: %v", n, err)
		} else {
			log.Printf("nvd sync ok: %d CVEs updated", n)
		}
	}
	if !skipKEV {
		n, err := s.SyncKEV(ctx)
		if err != nil {
			log.Printf("kev sync failed: %v", err)
		} else {
			log.Printf("kev sync ok: %d known-exploited CVEs flagged", n)
		}
	}
	if !skipNVD {
		if n, err := s.FillStubs(ctx, 50); err != nil {
			log.Printf("filling KEV-only CVEs failed: %v", err)
		} else if n > 0 {
			log.Printf("filled %d KEV-only CVEs from NVD", n)
		}
	}
	log.Printf("sync run finished in %v", time.Since(start).Round(time.Second))
}
