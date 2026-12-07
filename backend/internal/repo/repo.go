// Package repo is the PostgreSQL data-access layer for the API.
package repo

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrDuplicate = errors.New("already exists")
)

type Repo struct{ db *pgxpool.Pool }

func New(db *pgxpool.Pool) *Repo { return &Repo{db: db} }

func mapErr(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrDuplicate
	}
	return err
}

// ---------- users ----------

type User struct {
	ID           string     `json:"id"`
	Email        string     `json:"email"`
	PasswordHash string     `json:"-"`
	Role         string     `json:"role"`
	DisabledAt   *time.Time `json:"disabled_at,omitempty"`
	CanScan      bool       `json:"can_scan"`
	CreatedAt    time.Time  `json:"created_at"`
}

func (u User) IsAdmin() bool  { return u.Role == "admin" }
func (u User) Disabled() bool { return u.DisabledAt != nil }

const userCols = `id, email, password_hash, role, disabled_at, can_scan, created_at`

func scanUser(row pgx.Row) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.PasswordHash, &u.Role, &u.DisabledAt, &u.CanScan, &u.CreatedAt)
	return u, mapErr(err)
}

func (r *Repo) CreateUser(ctx context.Context, email, hash string) (User, error) {
	return scanUser(r.db.QueryRow(ctx,
		`INSERT INTO users(email, password_hash) VALUES ($1,$2) RETURNING `+userCols, email, hash))
}

func (r *Repo) UserByEmail(ctx context.Context, email string) (User, error) {
	return scanUser(r.db.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE email=$1`, email))
}

func (r *Repo) UserByID(ctx context.Context, id string) (User, error) {
	return scanUser(r.db.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id=$1`, id))
}

// ---------- domains (always scoped by owner) ----------

type Domain struct {
	ID         string     `json:"id"`
	OwnerID    string     `json:"-"`
	Name       string     `json:"name"`
	Method     string     `json:"method"`
	Token      string     `json:"-"`
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

func (d Domain) Verified() bool { return d.VerifiedAt != nil }

const domainCols = `id, owner_id, name, verification_method, verification_token, verified_at, created_at`

func scanDomain(row pgx.Row) (Domain, error) {
	var d Domain
	err := row.Scan(&d.ID, &d.OwnerID, &d.Name, &d.Method, &d.Token, &d.VerifiedAt, &d.CreatedAt)
	return d, mapErr(err)
}

func (r *Repo) CreateDomain(ctx context.Context, ownerID, name, method, token string) (Domain, error) {
	return scanDomain(r.db.QueryRow(ctx,
		`INSERT INTO domains(owner_id, name, verification_method, verification_token)
		 VALUES ($1,$2,$3,$4) RETURNING `+domainCols, ownerID, name, method, token))
}

func (r *Repo) DomainForOwner(ctx context.Context, ownerID, id string) (Domain, error) {
	return scanDomain(r.db.QueryRow(ctx,
		`SELECT `+domainCols+` FROM domains WHERE id=$1 AND owner_id=$2`, id, ownerID))
}

func (r *Repo) ListDomains(ctx context.Context, ownerID string) ([]Domain, error) {
	rows, err := r.db.Query(ctx, `SELECT `+domainCols+` FROM domains WHERE owner_id=$1 ORDER BY created_at DESC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Domain{}
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// MarkDomainVerified records ownership and the method that proved it.
func (r *Repo) MarkDomainVerified(ctx context.Context, ownerID, id, method string) (Domain, error) {
	return scanDomain(r.db.QueryRow(ctx,
		`UPDATE domains SET verified_at=now(), verification_method=$3 WHERE id=$1 AND owner_id=$2 RETURNING `+domainCols,
		id, ownerID, method))
}

// ---------- scans ----------

type Scan struct {
	ID         string     `json:"id"`
	DomainID   string     `json:"domain_id"`
	Domain     string     `json:"domain"`
	Status     string     `json:"status"`
	Error      *string    `json:"error,omitempty"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

func (r *Repo) CreateScan(ctx context.Context, domainID string) (Scan, error) {
	var s Scan
	err := r.db.QueryRow(ctx,
		`INSERT INTO scans(domain_id) VALUES ($1) RETURNING id, domain_id, status, created_at`, domainID).
		Scan(&s.ID, &s.DomainID, &s.Status, &s.CreatedAt)
	return s, mapErr(err)
}

func (r *Repo) SetScanFailed(ctx context.Context, id, msg string) error {
	_, err := r.db.Exec(ctx, `UPDATE scans SET status='failed', error=$2, finished_at=now() WHERE id=$1`, id, msg)
	return err
}

func (r *Repo) ScanForOwner(ctx context.Context, ownerID, id string) (Scan, error) {
	var s Scan
	err := r.db.QueryRow(ctx, `
		SELECT s.id, s.domain_id, d.name, s.status, s.error, s.started_at, s.finished_at, s.created_at
		FROM scans s JOIN domains d ON d.id = s.domain_id
		WHERE s.id=$1 AND d.owner_id=$2`, id, ownerID).
		Scan(&s.ID, &s.DomainID, &s.Domain, &s.Status, &s.Error, &s.StartedAt, &s.FinishedAt, &s.CreatedAt)
	return s, mapErr(err)
}

func (r *Repo) ListScans(ctx context.Context, ownerID string) ([]Scan, error) {
	rows, err := r.db.Query(ctx, `
		SELECT s.id, s.domain_id, d.name, s.status, s.error, s.started_at, s.finished_at, s.created_at
		FROM scans s JOIN domains d ON d.id = s.domain_id
		WHERE d.owner_id=$1 ORDER BY s.created_at DESC LIMIT 100`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Scan{}
	for rows.Next() {
		var s Scan
		if err := rows.Scan(&s.ID, &s.DomainID, &s.Domain, &s.Status, &s.Error, &s.StartedAt, &s.FinishedAt, &s.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

type Technology struct {
	Vendor  string  `json:"vendor"`
	Product string  `json:"product"`
	Version *string `json:"version,omitempty"`
	Source  string  `json:"source"`
}

type Finding struct {
	ID        string          `json:"id"`
	CVEID     *string         `json:"cve_id,omitempty"`
	Title     string          `json:"title"`
	Severity  string          `json:"severity"`
	InKEV     bool            `json:"in_cisa_kev"`
	Evidence  json.RawMessage `json:"evidence"`
	CreatedAt time.Time       `json:"created_at"`
}

func (r *Repo) Technologies(ctx context.Context, scanID string) ([]Technology, error) {
	rows, err := r.db.Query(ctx, `SELECT vendor, product, version, source FROM technologies WHERE scan_id=$1 ORDER BY product`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Technology{}
	for rows.Next() {
		var t Technology
		if err := rows.Scan(&t.Vendor, &t.Product, &t.Version, &t.Source); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (r *Repo) Findings(ctx context.Context, scanID string) ([]Finding, error) {
	rows, err := r.db.Query(ctx, `
		SELECT f.id, f.cve_id, f.title, f.severity, COALESCE(c.in_cisa_kev,false), f.evidence, f.created_at
		FROM findings f LEFT JOIN cves c ON c.id = f.cve_id
		WHERE f.scan_id=$1
		ORDER BY COALESCE(c.in_cisa_kev,false) DESC, COALESCE(c.cvss_score,0) DESC`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Finding{}
	for rows.Next() {
		var f Finding
		if err := rows.Scan(&f.ID, &f.CVEID, &f.Title, &f.Severity, &f.InKEV, &f.Evidence, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
