package repo

import (
	"context"
	"encoding/json"
	"time"
)

// PromoteAdmins gives the admin role to every listed e-mail (from ADMIN_EMAILS).
func (r *Repo) PromoteAdmins(ctx context.Context, emails []string) error {
	if len(emails) == 0 {
		return nil
	}
	_, err := r.db.Exec(ctx, `UPDATE users SET role='admin' WHERE email = ANY($1) AND role <> 'admin'`, emails)
	return err
}

type AdminUser struct {
	User
	Plan             string     `json:"plan"`
	SubStatus        string     `json:"subscription_status"`
	SubSource        string     `json:"subscription_source"`
	CurrentPeriodEnd *time.Time `json:"current_period_end,omitempty"`
	HasStripe        bool       `json:"has_stripe_subscription"`
	Domains          int        `json:"domains"`
	ScansThisMonth   int        `json:"scans_this_month"`
}

func (r *Repo) AdminListUsers(ctx context.Context, q string, limit int) ([]AdminUser, error) {
	rows, err := r.db.Query(ctx, `
		SELECT u.id, u.email, u.password_hash, u.role, u.disabled_at, u.can_scan, u.created_at,
		       COALESCE(s.plan,'free'), COALESCE(s.status,'none'), COALESCE(s.source,'stripe'), s.current_period_end,
		       s.stripe_subscription_id IS NOT NULL,
		       (SELECT count(*) FROM domains d WHERE d.owner_id=u.id),
		       (SELECT count(*) FROM scans sc JOIN domains d ON d.id=sc.domain_id
		         WHERE d.owner_id=u.id AND sc.created_at >= date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')
		FROM users u LEFT JOIN subscriptions s ON s.user_id=u.id
		WHERE $1 = '' OR u.email ILIKE '%' || $1 || '%'
		ORDER BY u.created_at DESC LIMIT $2`, q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AdminUser{}
	for rows.Next() {
		var a AdminUser
		if err := rows.Scan(&a.ID, &a.Email, &a.PasswordHash, &a.Role, &a.DisabledAt, &a.CanScan, &a.CreatedAt,
			&a.Plan, &a.SubStatus, &a.SubSource, &a.CurrentPeriodEnd, &a.HasStripe, &a.Domains, &a.ScansThisMonth); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (r *Repo) SetUserRole(ctx context.Context, id, role string) error {
	_, err := r.db.Exec(ctx, `UPDATE users SET role=$2 WHERE id=$1`, id, role)
	return err
}

func (r *Repo) SetUserDisabled(ctx context.Context, id string, disabled bool) error {
	_, err := r.db.Exec(ctx, `UPDATE users SET disabled_at = CASE WHEN $2 THEN COALESCE(disabled_at, now()) ELSE NULL END WHERE id=$1`, id, disabled)
	return err
}

func (r *Repo) SetUserCanScan(ctx context.Context, id string, can bool) error {
	_, err := r.db.Exec(ctx, `UPDATE users SET can_scan=$2 WHERE id=$1`, id, can)
	return err
}

// SetManualPlan grants a plan by hand (e.g. invoice, partner, support case).
// A later Stripe webhook for the same user overrides it.
func (r *Repo) SetManualPlan(ctx context.Context, userID, plan string, until *time.Time) error {
	status := "active"
	if plan == "free" {
		status = "none"
	}
	_, err := r.db.Exec(ctx, `
		INSERT INTO subscriptions(user_id, plan, status, current_period_end, source, cancel_at_period_end)
		VALUES ($1,$2,$3,$4,'manual',false)
		ON CONFLICT (user_id) DO UPDATE SET plan=$2, status=$3, current_period_end=$4, source='manual',
		       cancel_at_period_end=false, updated_at=now()`, userID, plan, status, until)
	return err
}

func (r *Repo) MarkSubscriptionCanceled(ctx context.Context, userID string) error {
	_, err := r.db.Exec(ctx, `UPDATE subscriptions SET status='canceled', updated_at=now() WHERE user_id=$1`, userID)
	return err
}

type AuditEntry struct {
	ID          int64           `json:"id"`
	AdminEmail  string          `json:"admin_email"`
	Action      string          `json:"action"`
	TargetEmail *string         `json:"target_email,omitempty"`
	Details     json.RawMessage `json:"details"`
	CreatedAt   time.Time       `json:"created_at"`
}

func (r *Repo) Audit(ctx context.Context, admin User, action string, target *User, details any) error {
	b, _ := json.Marshal(details)
	var tid, temail *string
	if target != nil {
		tid, temail = &target.ID, &target.Email
	}
	_, err := r.db.Exec(ctx, `INSERT INTO admin_audit(admin_id, admin_email, action, target_user_id, target_email, details)
		VALUES ($1,$2,$3,$4,$5,$6)`, admin.ID, admin.Email, action, tid, temail, b)
	return err
}

func (r *Repo) AuditLog(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := r.db.Query(ctx, `SELECT id, admin_email, action, target_email, details, created_at
		FROM admin_audit ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var a AuditEntry
		if err := rows.Scan(&a.ID, &a.AdminEmail, &a.Action, &a.TargetEmail, &a.Details, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

type AdminStats struct {
	Users           int            `json:"users"`
	DisabledUsers   int            `json:"disabled_users"`
	Domains         int            `json:"domains"`
	VerifiedDomains int            `json:"verified_domains"`
	ScansThisMonth  int            `json:"scans_this_month"`
	PaidByPlan      map[string]int `json:"paid_by_plan"`
}

func (r *Repo) AdminStats(ctx context.Context) (AdminStats, error) {
	s := AdminStats{PaidByPlan: map[string]int{}}
	err := r.db.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM users), (SELECT count(*) FROM users WHERE disabled_at IS NOT NULL),
		(SELECT count(*) FROM domains), (SELECT count(*) FROM domains WHERE verified_at IS NOT NULL),
		(SELECT count(*) FROM scans WHERE created_at >= date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')`).
		Scan(&s.Users, &s.DisabledUsers, &s.Domains, &s.VerifiedDomains, &s.ScansThisMonth)
	if err != nil {
		return s, err
	}
	rows, err := r.db.Query(ctx, `SELECT plan, count(*) FROM subscriptions
		WHERE plan <> 'free' AND status IN ('active','trialing','past_due') GROUP BY plan`)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		var n int
		if err := rows.Scan(&p, &n); err != nil {
			return s, err
		}
		s.PaidByPlan[p] = n
	}
	return s, rows.Err()
}
