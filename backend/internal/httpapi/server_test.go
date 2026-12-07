package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"

	"github.com/oneaction/oneaction/backend/internal/auth"
	"github.com/oneaction/oneaction/backend/internal/database"
	"github.com/oneaction/oneaction/backend/internal/repo"
	"github.com/oneaction/oneaction/backend/internal/verification"
)

// Integration tests need a throwaway PostgreSQL database:
//   TEST_DATABASE_URL=postgres://oneaction:oneaction@localhost:5432/oneaction_test?sslmode=disable go test ./...
// They are skipped when the variable is not set. The database is wiped.

type fakeQueue struct {
	mu  sync.Mutex
	ids []string
}

func (q *fakeQueue) EnqueueScan(_ context.Context, id string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.ids = append(q.ids, id)
	return nil
}

type fakeVerifier struct{ ok bool }

func (f fakeVerifier) Check(context.Context, string, string) verification.Result {
	if f.ok {
		return verification.Result{Verified: true, Method: verification.MethodMeta,
			Checks: []verification.Check{{Method: verification.MethodMeta, Reason: verification.ReasonOK}}}
	}
	return verification.Result{Checks: []verification.Check{
		{Method: verification.MethodMeta, Reason: verification.ReasonMetaNotFound},
		{Method: verification.MethodFile, Reason: verification.ReasonFileNotFound, Status: 404},
		{Method: verification.MethodDNS, Reason: verification.ReasonDNSNotFound},
	}}
}

type env struct {
	e      *echo.Echo
	pool   *pgxpool.Pool
	q      *fakeQueue
	repo   *repo.Repo
	tokens *auth.Tokens
}

func setup(t *testing.T, verifierOK bool) *env {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := database.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	q := &fakeQueue{}
	r := repo.New(pool)
	tk := auth.NewTokens([]byte("test-secret-test-secret-test-secret!"), time.Hour)
	e := New(Deps{Repo: r, Tokens: tk, Verifier: fakeVerifier{ok: verifierOK}, Queue: q})
	return &env{e: e, pool: pool, q: q, repo: r, tokens: tk}
}

func (v *env) do(t *testing.T, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.1:1234"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	v.e.ServeHTTP(rec, req)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (v *env) register(t *testing.T, email string) string {
	code, body := v.do(t, http.MethodPost, "/api/v1/auth/register", "", map[string]string{"email": email, "password": "correct horse battery"})
	if code != http.StatusCreated {
		t.Fatalf("register: %d %v", code, body)
	}
	return body["token"].(string)
}

func TestHealth(t *testing.T) {
	e := New(Deps{Tokens: auth.NewTokens([]byte("x"), time.Hour)})
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d", rec.Code)
	}
}

func TestProtectedRoutesNeedToken(t *testing.T) {
	e := New(Deps{Tokens: auth.NewTokens([]byte("x"), time.Hour)})
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/domains", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", rec.Code)
	}
}

func TestRegisterLogin(t *testing.T) {
	v := setup(t, false)
	v.register(t, "a@example.com")

	if code, _ := v.do(t, http.MethodPost, "/api/v1/auth/register", "", map[string]string{"email": "a@example.com", "password": "another password"}); code != http.StatusConflict {
		t.Fatalf("duplicate register: want 409, got %d", code)
	}
	if code, _ := v.do(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"email": "a@example.com", "password": "wrong password!"}); code != http.StatusUnauthorized {
		t.Fatalf("bad password: want 401, got %d", code)
	}
	code, body := v.do(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{"email": "A@example.com", "password": "correct horse battery"})
	if code != http.StatusOK || body["token"] == "" {
		t.Fatalf("login: %d %v", code, body)
	}
	if code, _ := v.do(t, http.MethodGet, "/api/v1/me", body["token"].(string), nil); code != http.StatusOK {
		t.Fatalf("me: %d", code)
	}
}

func TestScanRequiresVerifiedOwnedDomain(t *testing.T) {
	v := setup(t, false)
	alice := v.register(t, "alice@example.com")
	bob := v.register(t, "bob@example.com")

	code, body := v.do(t, http.MethodPost, "/api/v1/domains", alice, map[string]string{"name": "example.com", "method": "dns"})
	if code != http.StatusCreated {
		t.Fatalf("create domain: %d %v", code, body)
	}
	domainID := body["domain"].(map[string]any)["id"].(string)

	// Unverified -> 403
	if code, _ := v.do(t, http.MethodPost, "/api/v1/scans", alice, map[string]string{"domain_id": domainID}); code != http.StatusForbidden {
		t.Fatalf("unverified scan: want 403, got %d", code)
	}
	// Verification fails (fake verifier says no) -> stays unverified
	code, body = v.do(t, http.MethodPost, "/api/v1/domains/"+domainID+"/verify", alice, nil)
	if code != http.StatusUnprocessableEntity || body["verified"] != false {
		t.Fatalf("verify: want 422, got %d", code)
	}
	// The failure explains each method so the UI can say what is wrong.
	checks, _ := body["checks"].([]any)
	if len(checks) != 3 || checks[2].(map[string]any)["reason"] != "dns_not_found" {
		t.Fatalf("verify checks: %v", body)
	}
	// Still refused after a failed check.
	if code, _ := v.do(t, http.MethodPost, "/api/v1/scans", alice, map[string]string{"domain_id": domainID}); code != http.StatusForbidden {
		t.Fatalf("scan after failed verify: want 403, got %d", code)
	}

	// Mark verified directly, as if DNS check succeeded.
	if _, err := v.pool.Exec(context.Background(), `UPDATE domains SET verified_at=now() WHERE id=$1`, domainID); err != nil {
		t.Fatal(err)
	}

	// Bob cannot scan or see Alice's domain.
	if code, _ := v.do(t, http.MethodPost, "/api/v1/scans", bob, map[string]string{"domain_id": domainID}); code != http.StatusNotFound {
		t.Fatalf("other user's domain: want 404, got %d", code)
	}

	code, body = v.do(t, http.MethodPost, "/api/v1/scans", alice, map[string]string{"domain_id": domainID})
	if code != http.StatusAccepted {
		t.Fatalf("verified scan: want 202, got %d %v", code, body)
	}
	if len(v.q.ids) != 1 || v.q.ids[0] != body["id"] {
		t.Fatalf("job not enqueued: %v", v.q.ids)
	}
	scanID := body["id"].(string)
	if code, _ := v.do(t, http.MethodGet, "/api/v1/scans/"+scanID, bob, nil); code != http.StatusNotFound {
		t.Fatalf("bob reading alice's scan: want 404, got %d", code)
	}
	if code, _ := v.do(t, http.MethodGet, "/api/v1/scans/"+scanID, alice, nil); code != http.StatusOK {
		t.Fatalf("get scan: %d", code)
	}
}

func TestVerifyEndpointMarksDomain(t *testing.T) {
	v := setup(t, true)
	tok := v.register(t, "carol@example.com")
	_, body := v.do(t, http.MethodPost, "/api/v1/domains", tok, map[string]string{"name": "https://www.Carol.example/home"})
	dom := body["domain"].(map[string]any)
	if dom["name"] != "carol.example" || dom["method"] != "meta" {
		t.Fatalf("pasted URL not normalized / default method: %v", dom)
	}
	if body["meta"].(map[string]any)["tag"] != `<meta name="oneaction-verify" content="`+body["token"].(string)+`" />` {
		t.Fatalf("meta tag: %v", body["meta"])
	}
	if body["dns"].(map[string]any)["host"] != "_oneaction-challenge" {
		t.Fatalf("dns host: %v", body["dns"])
	}
	id := dom["id"].(string)
	code, got := v.do(t, http.MethodGet, "/api/v1/domains/"+id, tok, nil)
	if code != http.StatusOK || got["dns"].(map[string]any)["name"] != "_oneaction-challenge.carol.example" {
		t.Fatalf("get domain: %d %v", code, got)
	}
	other := v.register(t, "mallory@example.com")
	if code, _ := v.do(t, http.MethodGet, "/api/v1/domains/"+id, other, nil); code != http.StatusNotFound {
		t.Fatalf("other user's domain detail: want 404, got %d", code)
	}
	code, body = v.do(t, http.MethodPost, "/api/v1/domains/"+id+"/verify", tok, nil)
	if code != http.StatusOK || body["verified"] != true {
		t.Fatalf("verify: %d %v", code, body)
	}
}
