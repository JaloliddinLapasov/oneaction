package repo

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type Subscription struct {
	UserID               string     `json:"-"`
	StripeCustomerID     *string    `json:"-"`
	StripeSubscriptionID *string    `json:"-"`
	Plan                 string     `json:"plan"`
	Status               string     `json:"status"`
	CurrentPeriodEnd     *time.Time `json:"current_period_end,omitempty"`
	CancelAtPeriodEnd    bool       `json:"cancel_at_period_end"`
	Source               string     `json:"source"` // stripe | manual
}

// Subscription returns the user's billing row, or a Free placeholder.
func (r *Repo) Subscription(ctx context.Context, userID string) (Subscription, error) {
	s := Subscription{UserID: userID, Plan: "free", Status: "none", Source: "stripe"}
	err := r.db.QueryRow(ctx, `
		SELECT stripe_customer_id, stripe_subscription_id, plan, status, current_period_end, cancel_at_period_end, source
		FROM subscriptions WHERE user_id=$1`, userID).
		Scan(&s.StripeCustomerID, &s.StripeSubscriptionID, &s.Plan, &s.Status, &s.CurrentPeriodEnd, &s.CancelAtPeriodEnd, &s.Source)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, nil
	}
	return s, err
}

func (r *Repo) SetStripeCustomer(ctx context.Context, userID, customerID string) error {
	_, err := r.db.Exec(ctx, `
		INSERT INTO subscriptions(user_id, stripe_customer_id) VALUES ($1,$2)
		ON CONFLICT (user_id) DO UPDATE SET stripe_customer_id=EXCLUDED.stripe_customer_id, updated_at=now()`,
		userID, customerID)
	return err
}

// ApplySubscription updates the row that owns customerID. Returns ErrNotFound
// if no user has that Stripe customer (e.g. a customer created outside the app).
func (r *Repo) ApplySubscription(ctx context.Context, customerID, subscriptionID, plan, status string, periodEnd *time.Time, cancelAtPeriodEnd bool) error {
	tag, err := r.db.Exec(ctx, `
		UPDATE subscriptions SET stripe_subscription_id=$2, plan=$3, status=$4,
		       current_period_end=$5, cancel_at_period_end=$6, source='stripe', updated_at=now()
		WHERE stripe_customer_id=$1`, customerID, subscriptionID, plan, status, periodEnd, cancelAtPeriodEnd)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RecordStripeEvent returns false if the event was already processed.
func (r *Repo) RecordStripeEvent(ctx context.Context, id, typ string) (bool, error) {
	tag, err := r.db.Exec(ctx, `INSERT INTO stripe_events(id, type) VALUES ($1,$2) ON CONFLICT (id) DO NOTHING`, id, typ)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (r *Repo) ForgetStripeEvent(ctx context.Context, id string) error {
	_, err := r.db.Exec(ctx, `DELETE FROM stripe_events WHERE id=$1`, id)
	return err
}

type Usage struct {
	Domains        int `json:"domains"`
	ScansThisMonth int `json:"scans_this_month"`
}

func (r *Repo) Usage(ctx context.Context, userID string) (Usage, error) {
	var u Usage
	err := r.db.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM domains WHERE owner_id=$1),
		       (SELECT count(*) FROM scans s JOIN domains d ON d.id=s.domain_id
		         WHERE d.owner_id=$1 AND s.created_at >= date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
		           AND s.status <> 'refused')`, userID).Scan(&u.Domains, &u.ScansThisMonth)
	return u, err
}
