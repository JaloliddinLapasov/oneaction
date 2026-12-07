package feeds

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct{ DB *pgxpool.Pool }

var ErrSchemaMissing = errors.New("database schema not found: start the API once so it applies migrations")

func (s *Store) CheckSchema(ctx context.Context) error {
	var ok bool
	if err := s.DB.QueryRow(ctx, `SELECT to_regclass('public.feed_state') IS NOT NULL`).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrSchemaMissing
	}
	return nil
}

func (s *Store) Watermark(ctx context.Context, name string) (time.Time, error) {
	var t *time.Time
	err := s.DB.QueryRow(ctx, `SELECT synced_until FROM feed_state WHERE name=$1`, name).Scan(&t)
	if errors.Is(err, pgx.ErrNoRows) || t == nil {
		return time.Time{}, nil
	}
	return *t, err
}

func (s *Store) SetState(ctx context.Context, name string, until *time.Time, note string) error {
	_, err := s.DB.Exec(ctx, `
		INSERT INTO feed_state(name, synced_until, last_run_at, note) VALUES ($1,$2,now(),$3)
		ON CONFLICT (name) DO UPDATE SET synced_until=COALESCE(EXCLUDED.synced_until, feed_state.synced_until),
		                                 last_run_at=now(), note=EXCLUDED.note`, name, until, note)
	return err
}

// SaveRecords upserts one page of CVEs and replaces their affected ranges, in one transaction.
// Rejected CVEs keep their row (findings may reference them) but lose all ranges, so they never match.
func (s *Store) SaveRecords(ctx context.Context, recs []Record) error {
	if len(recs) == 0 {
		return nil
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	b := &pgx.Batch{}
	ids := make([]string, 0, len(recs))
	for _, r := range recs {
		ids = append(ids, r.ID)
		b.Queue(`
			INSERT INTO cves(id, summary, cvss_score, severity, cpe_matches, in_cisa_kev, kev_date_added, vuln_status, published_at, modified_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			ON CONFLICT (id) DO UPDATE SET
				summary=EXCLUDED.summary, cvss_score=EXCLUDED.cvss_score, severity=EXCLUDED.severity,
				cpe_matches=EXCLUDED.cpe_matches, vuln_status=EXCLUDED.vuln_status,
				published_at=EXCLUDED.published_at, modified_at=EXCLUDED.modified_at,
				in_cisa_kev = cves.in_cisa_kev OR EXCLUDED.in_cisa_kev,
				kev_date_added = COALESCE(cves.kev_date_added, EXCLUDED.kev_date_added)`,
			r.ID, r.Summary, r.CVSS, r.Severity, r.RawConfigs, r.KEVAdded != nil, r.KEVAdded, r.Status, r.Published, r.Modified)
	}
	b.Queue(`DELETE FROM cve_affected WHERE cve_id = ANY($1)`, ids)
	if err := tx.SendBatch(ctx, b).Close(); err != nil {
		return fmt.Errorf("upsert cves: %w", err)
	}

	var rows [][]any
	for _, r := range recs {
		if r.Rejected() {
			continue
		}
		for _, a := range r.Affected {
			rows = append(rows, []any{r.ID, a.Vendor, a.Product, nz(a.Exact), nz(a.StartIncluding), nz(a.StartExcluding), nz(a.EndIncluding), nz(a.EndExcluding)})
		}
	}
	if len(rows) > 0 {
		_, err := tx.CopyFrom(ctx, pgx.Identifier{"cve_affected"},
			[]string{"cve_id", "vendor", "product", "exact_version", "version_start_including", "version_start_excluding", "version_end_including", "version_end_excluding"},
			pgx.CopyFromRows(rows))
		if err != nil {
			return fmt.Errorf("copy cve_affected: %w", err)
		}
	}
	return tx.Commit(ctx)
}

// MarkKEV flags known-exploited CVEs. CVEs not yet in the table get a stub row
// that the next NVD sync fills in.
func (s *Store) MarkKEV(ctx context.Context, entries []KEVEntry) (int, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	b := &pgx.Batch{}
	for _, e := range entries {
		b.Queue(`
			INSERT INTO cves(id, severity, in_cisa_kev, kev_date_added) VALUES ($1,'UNKNOWN',true,$2)
			ON CONFLICT (id) DO UPDATE SET in_cisa_kev=true, kev_date_added=COALESCE(cves.kev_date_added, EXCLUDED.kev_date_added)`,
			e.CVEID, e.DateAdded)
	}
	if err := tx.SendBatch(ctx, b).Close(); err != nil {
		return 0, err
	}
	return len(entries), tx.Commit(ctx)
}

func nz(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Stubs lists CVEs that only exist because of KEV and still lack NVD details.
func (s *Store) Stubs(ctx context.Context, limit int) ([]string, error) {
	rows, err := s.DB.Query(ctx, `SELECT id FROM cves WHERE summary IS NULL ORDER BY kev_date_added DESC NULLS LAST LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
