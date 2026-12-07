package guard

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestIsPublic(t *testing.T) {
	for s, want := range map[string]bool{
		"8.8.8.8": true, "1.1.1.1": true, "2606:4700:4700::1111": true,
		"127.0.0.1": false, "10.1.2.3": false, "192.168.1.1": false, "172.16.0.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "::1": false, "fd00::1": false,
		"0.0.0.0": false, "::ffff:127.0.0.1": false,
	} {
		if got := IsPublic(netip.MustParseAddr(s)); got != want {
			t.Errorf("IsPublic(%s)=%v want %v", s, got, want)
		}
	}
}

func TestOwnership(t *testing.T) {
	if !errors.Is(CheckOwnership(nil), ErrNotVerified) {
		t.Fatal("nil verified_at must be refused")
	}
	now := time.Now()
	if CheckOwnership(&now) != nil {
		t.Fatal("verified domain refused")
	}
}

func TestClientRefusesLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := NewClient(ClientOptions{Domain: "127.0.0.1"})
	_, err := c.Get(srv.URL)
	if err == nil || !errors.Is(err, ErrPrivateTarget) {
		t.Fatalf("want ErrPrivateTarget, got %v", err)
	}
}

func TestPreflightRefusesLocalhost(t *testing.T) {
	if err := PreflightResolve(context.Background(), "localhost", false); !errors.Is(err, ErrPrivateTarget) {
		t.Fatalf("want ErrPrivateTarget, got %v", err)
	}
}

func TestInScope(t *testing.T) {
	if !InScope("www.example.com", "example.com") || !InScope("example.com.", "example.com") {
		t.Fatal("subdomain should be in scope")
	}
	if InScope("evil-example.com", "example.com") || InScope("example.com.evil.io", "example.com") {
		t.Fatal("look-alike must be out of scope")
	}
}
