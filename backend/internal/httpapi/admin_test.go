package httpapi

import (
	"net/http"
	"testing"

	"github.com/oneaction/oneaction/backend/internal/billing"
)

func adminEnv(t *testing.T) (*env, *fakeStripe) {
	v := setup(t, false)
	fs := &fakeStripe{real: billing.NewStripe("sk_test_dummy", whSecret)}
	v.e = New(Deps{
		Repo: v.repo, Tokens: v.tokens, Verifier: fakeVerifier{}, Queue: v.q,
		Catalog: billing.NewCatalog("price_pro", "price_biz"), Billing: fs, FrontendURL: "http://localhost:3000",
		AdminEmails: []string{"boss@example.com"},
	})
	return v, fs
}

var adminRoutes = []struct{ method, path string }{
	{http.MethodGet, "/api/v1/admin/stats"},
	{http.MethodGet, "/api/v1/admin/users"},
	{http.MethodGet, "/api/v1/admin/audit"},
	{http.MethodPatch, "/api/v1/admin/users/00000000-0000-0000-0000-000000000000"},
	{http.MethodPost, "/api/v1/admin/users/00000000-0000-0000-0000-000000000000/plan"},
	{http.MethodPost, "/api/v1/admin/users/00000000-0000-0000-0000-000000000000/cancel-subscription"},
}

func TestAdminRoutesRejectNonAdmins(t *testing.T) {
	v, _ := adminEnv(t)
	user := v.register(t, "user@example.com")
	for _, r := range adminRoutes {
		if code, _ := v.do(t, r.method, r.path, "", map[string]any{}); code != http.StatusUnauthorized {
			t.Errorf("%s %s without token: want 401, got %d", r.method, r.path, code)
		}
		if code, _ := v.do(t, r.method, r.path, user, map[string]any{"role": "admin"}); code != http.StatusForbidden {
			t.Errorf("%s %s as normal user: want 403, got %d", r.method, r.path, code)
		}
	}
	// A normal user cannot promote themselves through any route.
	_, me := v.do(t, http.MethodGet, "/api/v1/me", user, nil)
	if me["role"] != "user" {
		t.Fatalf("role changed: %v", me)
	}
}

func TestAdminManagesUsersAndPlans(t *testing.T) {
	v, fs := adminEnv(t)
	boss := v.register(t, "boss@example.com") // in ADMIN_EMAILS -> admin on signup
	_, me := v.do(t, http.MethodGet, "/api/v1/me", boss, nil)
	if me["role"] != "admin" {
		t.Fatalf("env admin not promoted: %v", me)
	}
	alice := v.register(t, "alice@example.com")
	_, am := v.do(t, http.MethodGet, "/api/v1/me", alice, nil)
	aliceID := am["id"].(string)
	bossID := me["id"].(string)

	if code, _ := v.do(t, http.MethodGet, "/api/v1/admin/users?q=alice", boss, nil); code != http.StatusOK {
		t.Fatalf("list users: %d", code)
	}

	// Block scans for Alice.
	_, body := v.do(t, http.MethodPost, "/api/v1/domains", alice, map[string]string{"name": "alice.example"})
	did := body["domain"].(map[string]any)["id"].(string)
	_, _ = v.pool.Exec(t.Context(), `UPDATE domains SET verified_at=now() WHERE id=$1`, did)
	if code, _ := v.do(t, http.MethodPatch, "/api/v1/admin/users/"+aliceID, boss, map[string]any{"can_scan": false}); code != http.StatusOK {
		t.Fatalf("block scans: %d", code)
	}
	if code, _ := v.do(t, http.MethodPost, "/api/v1/scans", alice, map[string]string{"domain_id": did}); code != http.StatusForbidden {
		t.Fatalf("scan while blocked: want 403, got %d", code)
	}
	v.do(t, http.MethodPatch, "/api/v1/admin/users/"+aliceID, boss, map[string]any{"can_scan": true})
	if code, _ := v.do(t, http.MethodPost, "/api/v1/scans", alice, map[string]string{"domain_id": did}); code != http.StatusAccepted {
		t.Fatalf("scan after unblock: %d", code)
	}

	// Manual plan: Free allows 1 domain, Business allows more.
	if code, _ := v.do(t, http.MethodPost, "/api/v1/domains", alice, map[string]string{"name": "two.example"}); code != http.StatusPaymentRequired {
		t.Fatalf("second domain on free: %d", code)
	}
	if code, _ := v.do(t, http.MethodPost, "/api/v1/admin/users/"+aliceID+"/plan", boss, map[string]any{"plan": "business", "months": 1}); code != http.StatusNoContent {
		t.Fatalf("set plan: %d", code)
	}
	if code, _ := v.do(t, http.MethodPost, "/api/v1/domains", alice, map[string]string{"name": "two.example"}); code != http.StatusCreated {
		t.Fatalf("second domain on business: %d", code)
	}
	// Expired manual plan falls back to Free.
	_, _ = v.pool.Exec(t.Context(), `UPDATE subscriptions SET current_period_end=now()-interval '1 day' WHERE user_id=$1`, aliceID)
	_, b := v.do(t, http.MethodGet, "/api/v1/billing", alice, nil)
	if b["plan"].(map[string]any)["id"] != "free" {
		t.Fatalf("expired manual plan still active: %v", b["plan"])
	}
	_, _ = v.pool.Exec(t.Context(), `UPDATE subscriptions SET current_period_end=NULL WHERE user_id=$1`, aliceID)
	// Cancel (manual) -> free.
	if code, _ := v.do(t, http.MethodPost, "/api/v1/admin/users/"+aliceID+"/cancel-subscription", boss, nil); code != http.StatusNoContent {
		t.Fatalf("cancel manual: %d", code)
	}
	_, b = v.do(t, http.MethodGet, "/api/v1/billing", alice, nil)
	if b["plan"].(map[string]any)["id"] != "free" {
		t.Fatalf("after cancel: %v", b["plan"])
	}

	// Cancel a Stripe subscription goes through Stripe.
	_, _ = v.pool.Exec(t.Context(), `UPDATE subscriptions SET source='stripe', stripe_subscription_id='sub_123', plan='pro', status='active' WHERE user_id=$1`, aliceID)
	if code, _ := v.do(t, http.MethodPost, "/api/v1/admin/users/"+aliceID+"/plan", boss, map[string]any{"plan": "business"}); code != http.StatusConflict {
		t.Fatalf("manual plan over active stripe sub: want 409, got %d", code)
	}
	if code, _ := v.do(t, http.MethodPost, "/api/v1/admin/users/"+aliceID+"/cancel-subscription", boss, nil); code != http.StatusNoContent {
		t.Fatalf("cancel stripe: %d", code)
	}
	if len(fs.canceled) != 1 || fs.canceled[0] != "sub_123" {
		t.Fatalf("stripe cancel not called: %v", fs.canceled)
	}

	// Promote Alice to admin, then demote.
	if code, _ := v.do(t, http.MethodPatch, "/api/v1/admin/users/"+aliceID, boss, map[string]any{"role": "admin"}); code != http.StatusOK {
		t.Fatalf("promote: %d", code)
	}
	if code, _ := v.do(t, http.MethodGet, "/api/v1/admin/stats", alice, nil); code != http.StatusOK {
		t.Fatalf("promoted admin cannot open panel: %d", code)
	}
	// Alice (admin) cannot demote or disable the ADMIN_EMAILS boss.
	if code, _ := v.do(t, http.MethodPatch, "/api/v1/admin/users/"+bossID, alice, map[string]any{"role": "user"}); code != http.StatusConflict {
		t.Fatalf("demote env admin: want 409, got %d", code)
	}
	if code, _ := v.do(t, http.MethodPatch, "/api/v1/admin/users/"+bossID, alice, map[string]any{"disabled": true}); code != http.StatusConflict {
		t.Fatalf("disable env admin: want 409, got %d", code)
	}
	v.do(t, http.MethodPatch, "/api/v1/admin/users/"+aliceID, boss, map[string]any{"role": "user"})
	if code, _ := v.do(t, http.MethodGet, "/api/v1/admin/stats", alice, nil); code != http.StatusForbidden {
		t.Fatalf("demoted user still admin: %d", code)
	}

	// Disable Alice: existing token stops working and login is refused.
	if code, _ := v.do(t, http.MethodPatch, "/api/v1/admin/users/"+aliceID, boss, map[string]any{"disabled": true}); code != http.StatusOK {
		t.Fatalf("disable: %d", code)
	}
	if code, _ := v.do(t, http.MethodGet, "/api/v1/domains", alice, nil); code != http.StatusForbidden {
		t.Fatalf("disabled user's token: want 403, got %d", code)
	}
	if code, _ := v.do(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"email": "alice@example.com", "password": "correct horse battery"}); code != http.StatusForbidden {
		t.Fatalf("disabled login: want 403, got %d", code)
	}
	if code, _ := v.do(t, http.MethodPatch, "/api/v1/admin/users/"+bossID, boss, map[string]any{"disabled": true}); code != http.StatusConflict {
		t.Fatalf("self-disable: want 409, got %d", code)
	}
	v.do(t, http.MethodPatch, "/api/v1/admin/users/"+aliceID, boss, map[string]any{"disabled": false})
	if code, _ := v.do(t, http.MethodGet, "/api/v1/domains", alice, nil); code != http.StatusOK {
		t.Fatalf("re-enabled user: %d", code)
	}

	// Every change is in the audit log.
	code, _ := v.do(t, http.MethodGet, "/api/v1/admin/audit", boss, nil)
	var n int
	_ = v.pool.QueryRow(t.Context(), `SELECT count(*) FROM admin_audit`).Scan(&n)
	if code != http.StatusOK || n < 9 {
		t.Fatalf("audit: code %d, %d entries", code, n)
	}
}
