package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/stripe/stripe-go/v87"
	"github.com/stripe/stripe-go/v87/webhook"
)

var ErrDisabled = errors.New("billing is not configured")

// Provider is what the API needs from the payment processor. Tests use a fake.
type Provider interface {
	Enabled() bool
	CreateCustomer(ctx context.Context, userID, email string) (string, error)
	CheckoutURL(ctx context.Context, customerID, userID, priceID, successURL, cancelURL string) (string, error)
	PortalURL(ctx context.Context, customerID, returnURL string) (string, error)
	ParseWebhook(payload []byte, signature string) (Event, error)
	CancelSubscription(ctx context.Context, subscriptionID string) error
}

// Event is the subset of a Stripe webhook we act on.
type Event struct {
	ID           string
	Type         string
	Subscription *SubscriptionUpdate // set for customer.subscription.* events
}

type SubscriptionUpdate struct {
	ID                string
	CustomerID        string
	Status            string
	PriceID           string
	CurrentPeriodEnd  int64
	CancelAtPeriodEnd bool
}

type Stripe struct {
	client        *stripe.Client
	webhookSecret string
}

// NewStripe returns nil when no secret key is configured (billing disabled).
func NewStripe(secretKey, webhookSecret string) *Stripe {
	if secretKey == "" {
		return nil
	}
	return &Stripe{client: stripe.NewClient(secretKey), webhookSecret: webhookSecret}
}

func (s *Stripe) Enabled() bool { return s != nil }

func (s *Stripe) CreateCustomer(ctx context.Context, userID, email string) (string, error) {
	p := &stripe.CustomerCreateParams{Email: stripe.String(email)}
	p.AddMetadata("user_id", userID)
	c, err := s.client.V1Customers.Create(ctx, p)
	if err != nil {
		return "", err
	}
	return c.ID, nil
}

func (s *Stripe) CheckoutURL(ctx context.Context, customerID, userID, priceID, successURL, cancelURL string) (string, error) {
	sub := &stripe.CheckoutSessionCreateSubscriptionDataParams{}
	sub.AddMetadata("user_id", userID)
	sess, err := s.client.V1CheckoutSessions.Create(ctx, &stripe.CheckoutSessionCreateParams{
		Mode:              stripe.String(stripe.CheckoutSessionModeSubscription),
		Customer:          stripe.String(customerID),
		ClientReferenceID: stripe.String(userID),
		LineItems: []*stripe.CheckoutSessionCreateLineItemParams{
			{Price: stripe.String(priceID), Quantity: stripe.Int64(1)},
		},
		SubscriptionData:    sub,
		AllowPromotionCodes: stripe.Bool(true),
		SuccessURL:          stripe.String(successURL),
		CancelURL:           stripe.String(cancelURL),
	})
	if err != nil {
		return "", err
	}
	return sess.URL, nil
}

func (s *Stripe) PortalURL(ctx context.Context, customerID, returnURL string) (string, error) {
	sess, err := s.client.V1BillingPortalSessions.Create(ctx, &stripe.BillingPortalSessionCreateParams{
		Customer:  stripe.String(customerID),
		ReturnURL: stripe.String(returnURL),
	})
	if err != nil {
		return "", err
	}
	return sess.URL, nil
}

// CancelSubscription cancels immediately; Stripe then sends customer.subscription.deleted.
func (s *Stripe) CancelSubscription(ctx context.Context, subscriptionID string) error {
	_, err := s.client.V1Subscriptions.Cancel(ctx, subscriptionID, &stripe.SubscriptionCancelParams{})
	return err
}

func (s *Stripe) ParseWebhook(payload []byte, signature string) (Event, error) {
	if s.webhookSecret == "" {
		return Event{}, errors.New("STRIPE_WEBHOOK_SECRET not set")
	}
	ev, err := webhook.ConstructEventWithOptions(payload, signature, s.webhookSecret,
		webhook.ConstructEventOptions{IgnoreAPIVersionMismatch: true})
	if err != nil {
		return Event{}, err
	}
	return decodeEvent(ev.ID, string(ev.Type), ev.Data.Raw)
}

// decodeEvent reads only the fields we need, so newer Stripe API versions
// (which moved current_period_end onto subscription items) keep working.
func decodeEvent(id, typ string, raw json.RawMessage) (Event, error) {
	out := Event{ID: id, Type: typ}
	switch typ {
	case "customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted":
	default:
		return out, nil
	}
	var sub struct {
		ID                string          `json:"id"`
		Customer          json.RawMessage `json:"customer"`
		Status            string          `json:"status"`
		CancelAtPeriodEnd bool            `json:"cancel_at_period_end"`
		CurrentPeriodEnd  int64           `json:"current_period_end"`
		Items             struct {
			Data []struct {
				CurrentPeriodEnd int64 `json:"current_period_end"`
				Price            struct {
					ID string `json:"id"`
				} `json:"price"`
			} `json:"data"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &sub); err != nil {
		return out, fmt.Errorf("decode subscription: %w", err)
	}
	u := &SubscriptionUpdate{ID: sub.ID, Status: sub.Status, CancelAtPeriodEnd: sub.CancelAtPeriodEnd, CurrentPeriodEnd: sub.CurrentPeriodEnd}
	// customer is an id string, or an object when expanded
	if err := json.Unmarshal(sub.Customer, &u.CustomerID); err != nil {
		var obj struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(sub.Customer, &obj)
		u.CustomerID = obj.ID
	}
	if len(sub.Items.Data) > 0 {
		u.PriceID = sub.Items.Data[0].Price.ID
		if sub.Items.Data[0].CurrentPeriodEnd > 0 {
			u.CurrentPeriodEnd = sub.Items.Data[0].CurrentPeriodEnd
		}
	}
	out.Subscription = u
	return out, nil
}
