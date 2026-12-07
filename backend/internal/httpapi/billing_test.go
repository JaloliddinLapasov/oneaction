package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stripe/stripe-go/v87/webhook"

	"github.com/oneaction/oneaction/backend/internal/billing"
)

const whSecret = "whsec_test_secret"

// fakeStripe uses the real Stripe signature verification but no network.
type fakeStripe struct {
	real      *billing.Stripe
	customers int
	canceled  []string
}

func (f *fakeStripe) CancelSubscription(_ context.Context, id string) error {
	f.canceled = append(f.canceled, id)
	return nil
}

func (f *fakeStripe) Enabled() bool { return true }
func (f *fakeStripe) CreateCustomer(_ context.Context, userID, _ string) (string, error) {
	f.customers++
	return "cus_" + userID[:8], nil
}
func (f *fakeStripe) CheckoutURL(_ context.Context, cust, _, price, _, _ string) (string, error) {
	return "https://checkout.stripe.test/" + cust + "/" + price, nil
}
func (f *fakeStripe) PortalURL(_ context.Context, cust, _ string) (string, error) {
	return "https://billing.stripe.test/" + cust, nil
}
func (f *fakeStripe) ParseWebhook(p []byte, sig string) (billing.Event, error) {
	return f.real.ParseWebhook(p, sig)
}

func signedWebhook(t *testing.T, v *env, payload []byte) int {
	t.Helper()
	signed := webhook.GenerateTestSignedPayload(&webhook.UnsignedPayload{Payload: payload, Secret: whSecret})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/billing/webhook", bytes.NewReader(payload))
	req.Header.Set("Stripe-Signature", signed.Header)
	rec := httptest.NewRecorder()
	v.e.ServeHTTP(rec, req)
	return rec.Code
}

func subEvent(id, typ, customer, price, status string) []byte {
	b, _ := json.Marshal(map[string]any{
		"id": id, "object": "event", "type": typ, "api_version": "2099-01-01",
		"data": map[string]any{"object": map[string]any{
			"id": "sub_1", "object": "subscription", "customer": customer, "status": status,
			"cancel_at_period_end": false,
			"items": map[string]any{"data": []any{map[string]any{
				"current_period_end": time.Now().Add(30 * 24 * time.Hour).Unix(),
				"price":              map[string]any{"id": price},
			}}},
		}},
	})
	return b
}

func TestBillingLimitsAndWebhookUpgrade(t *testing.T) {
	v := setup(t, false)
	fs := &fakeStripe{real: billing.NewStripe("sk_test_dummy", whSecret)}
	v.e = New(Deps{
		Repo: v.repo, Tokens: v.tokens, Verifier: fakeVerifier{}, Queue: v.q,
		Catalog: billing.NewCatalog("price_pro", "price_biz"), Billing: fs, FrontendURL: "http://localhost:3000",
	})

	tok := v.register(t, "payer@example.com")

	// Free plan: 1 domain.
	if code, _ := v.do(t, http.MethodPost, "/api/v1/domains", tok, map[string]string{"name": "one.example"}); code != http.StatusCreated {
		t.Fatalf("first domain: %d", code)
	}
	code, body := v.do(t, http.MethodPost, "/api/v1/domains", tok, map[string]string{"name": "two.example"})
	if code != http.StatusPaymentRequired {
		t.Fatalf("second domain on free: want 402, got %d %v", code, body)
	}

	// Checkout creates a customer once and returns the Stripe URL.
	code, body = v.do(t, http.MethodPost, "/api/v1/billing/checkout", tok, map[string]string{"plan": "pro"})
	if code != http.StatusOK || body["url"] == "" {
		t.Fatalf("checkout: %d %v", code, body)
	}
	if code, _ := v.do(t, http.MethodPost, "/api/v1/billing/checkout", tok, map[string]string{"plan": "free"}); code != http.StatusBadRequest {
		t.Fatalf("free checkout: want 400, got %d", code)
	}
	_, me := v.do(t, http.MethodGet, "/api/v1/me", tok, nil)
	customer := "cus_" + me["id"].(string)[:8]

	// Bad signature is rejected and changes nothing.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/billing/webhook",
		bytes.NewReader(subEvent("evt_bad", "customer.subscription.created", customer, "price_pro", "active")))
	req.Header.Set("Stripe-Signature", "t=1,v1=deadbeef")
	rec := httptest.NewRecorder()
	v.e.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad signature: want 400, got %d", rec.Code)
	}

	// Valid webhook upgrades to Pro.
	if c := signedWebhook(t, v, subEvent("evt_1", "customer.subscription.created", customer, "price_pro", "active")); c != http.StatusOK {
		t.Fatalf("webhook: %d", c)
	}
	_, b := v.do(t, http.MethodGet, "/api/v1/billing", tok, nil)
	if b["plan"].(map[string]any)["id"] != "pro" {
		t.Fatalf("after upgrade: %v", b)
	}
	if code, _ := v.do(t, http.MethodPost, "/api/v1/domains", tok, map[string]string{"name": "two.example"}); code != http.StatusCreated {
		t.Fatalf("second domain on pro: %d", code)
	}
	// Already subscribed -> checkout refused, portal works.
	if code, _ := v.do(t, http.MethodPost, "/api/v1/billing/checkout", tok, map[string]string{"plan": "business"}); code != http.StatusConflict {
		t.Fatalf("double checkout: want 409, got %d", code)
	}
	if code, _ := v.do(t, http.MethodPost, "/api/v1/billing/portal", tok, nil); code != http.StatusOK {
		t.Fatalf("portal: %d", code)
	}

	// Replayed event is ignored; cancellation drops back to Free.
	if c := signedWebhook(t, v, subEvent("evt_1", "customer.subscription.created", customer, "price_pro", "active")); c != http.StatusOK {
		t.Fatalf("replay: %d", c)
	}
	if c := signedWebhook(t, v, subEvent("evt_2", "customer.subscription.deleted", customer, "price_pro", "canceled")); c != http.StatusOK {
		t.Fatalf("cancel: %d", c)
	}
	_, b = v.do(t, http.MethodGet, "/api/v1/billing", tok, nil)
	if b["plan"].(map[string]any)["id"] != "free" {
		t.Fatalf("after cancel: %v", b)
	}
	if fs.customers != 1 {
		t.Fatalf("customers created: %d", fs.customers)
	}
}

func TestScanMonthlyLimit(t *testing.T) {
	v := setup(t, false)
	tok := v.register(t, "scanner@example.com")
	_, body := v.do(t, http.MethodPost, "/api/v1/domains", tok, map[string]string{"name": "lim.example"})
	id := body["domain"].(map[string]any)["id"].(string)
	_, _ = v.pool.Exec(context.Background(), `UPDATE domains SET verified_at=now() WHERE id=$1`, id)
	for i := 0; i < 5; i++ {
		if code, _ := v.do(t, http.MethodPost, "/api/v1/scans", tok, map[string]string{"domain_id": id}); code != http.StatusAccepted {
			t.Fatalf("scan %d: %d", i, code)
		}
	}
	code, b := v.do(t, http.MethodPost, "/api/v1/scans", tok, map[string]string{"domain_id": id})
	if code != http.StatusPaymentRequired {
		t.Fatalf("6th scan on free: want 402, got %d %v", code, b)
	}
}

func TestCheckoutDisabledWithoutStripe(t *testing.T) {
	v := setup(t, false)
	tok := v.register(t, "nobill@example.com")
	if code, _ := v.do(t, http.MethodPost, "/api/v1/billing/checkout", tok, map[string]string{"plan": "pro"}); code != http.StatusServiceUnavailable {
		t.Fatalf("want 503, got %d", code)
	}
	code, _ := v.do(t, http.MethodGet, "/api/v1/billing/plans", "", nil)
	if code != http.StatusOK {
		t.Fatalf("plans: %d", code)
	}
}
