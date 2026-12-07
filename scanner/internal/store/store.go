// Package store is the scanner's PostgreSQL access.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/oneaction/oneaction/scanner/internal/fingerprint"
	"github.com/oneaction/oneaction/scanner/internal/match"
)

var ErrNotClaimable = errors.New("scan not found or not in queued state")

type Store struct{ db *pgxpool.Pool }

func New(db *pgxpool.Pool) *Store { return &Store{db: db} }

type Target struct {
	ScanID     string
	DomainID   string
	Domain     string
	VerifiedAt *time.Time
}

// Claim atomically moves a queued scan to running, so two workers never run
// the same scan, and returns the domain as stored in the database.
func (s *Store) Claim(ctx context.Context, scanID string) (Target, error) {
	var t Target
	err := s.db.QueryRow(ctx, `
		UPDATE scans s SET status='running', started_at=now()
		FROM domains d
		WHERE s.id=$1 AND s.status='queued' AND d.id = s.domain_id
		RETURNING s.id, d.id, d.name, d.verified_at`, scanID).
		Scan(&t.ScanID, &t.DomainID, &t.Domain, &t.VerifiedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return t, ErrNotClaimable
	}
	return t, err
}

func (s *Store) Finish(ctx context.Context, scanID, status, msg string) error {
	var m *string
	if msg != "" {
		m = &msg
	}
	_, err := s.db.Exec(ctx, `UPDATE scans SET status=$2, error=$3, finished_at=now() WHERE id=$1`, scanID, status, m)
	return err
}

func (s *Store) InsertTechnology(ctx context.Context, scanID string, t fingerprint.Tech) (string, error) {
	var v *string
	if t.Version != "" {
		v = &t.Version
	}
	var id string
	err := s.db.QueryRow(ctx, `
		INSERT INTO technologies(scan_id, vendor, product, version, source)
		VALUES ($1,$2,$3,$4,$5) RETURNING id`, scanID, t.Vendor, t.Product, v, t.Source).Scan(&id)
	return id, err
}

func (s *Store) AffectedFor(ctx context.Context, vendor, product string) ([]match.Affected, error) {
	rows, err := s.db.Query(ctx, `
		SELECT a.cve_id, COALESCE(c.severity,'unknown'), c.cvss_score::float8, COALESCE(c.summary,''), c.in_cisa_kev,
		       COALESCE(a.exact_version,''), COALESCE(a.version_start_including,''), COALESCE(a.version_start_excluding,''),
		       COALESCE(a.version_end_including,''), COALESCE(a.version_end_excluding,'')
		FROM cve_affected a JOIN cves c ON c.id = a.cve_id
		WHERE a.vendor=$1 AND a.product=$2`, vendor, product)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []match.Affected
	for rows.Next() {
		var a match.Affected
		if err := rows.Scan(&a.CVEID, &a.Severity, &a.CVSS, &a.Summary, &a.InKEV,
			&a.Exact, &a.StartIncluding, &a.StartExcluding, &a.EndIncluding, &a.EndExcluding); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) InsertFinding(ctx context.Context, scanID, techID, cveID, title, severity string, evidence any) error {
	ev, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `
		INSERT INTO findings(scan_id, technology_id, cve_id, title, severity, evidence)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (scan_id, cve_id) WHERE cve_id IS NOT NULL DO NOTHING`,
		scanID, techID, cveID, title, severity, ev)
	return err
}

// InsertIssue stores a configuration-check finding (no CVE).
func (s *Store) InsertIssue(ctx context.Context, scanID, title, severity string, evidence any) error {
	ev, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `INSERT INTO findings(scan_id, title, severity, evidence) VALUES ($1,$2,$3,$4)`,
		scanID, title, severity, ev)
	return err
}
