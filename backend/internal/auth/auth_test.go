package auth

import (
	"testing"
	"time"
)

func TestPasswordRoundTrip(t *testing.T) {
	h, err := HashPassword("s3cret-password")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := CheckPassword("s3cret-password", h); !ok {
		t.Fatal("correct password rejected")
	}
	if ok, _ := CheckPassword("wrong", h); ok {
		t.Fatal("wrong password accepted")
	}
}

func TestTokens(t *testing.T) {
	tk := NewTokens([]byte("0123456789abcdef0123456789abcdef"), time.Hour)
	s, _, err := tk.Issue("user-1")
	if err != nil {
		t.Fatal(err)
	}
	if uid, err := tk.Parse(s); err != nil || uid != "user-1" {
		t.Fatalf("parse: %v %q", err, uid)
	}
	other := NewTokens([]byte("ffffffffffffffffffffffffffffffff"), time.Hour)
	if _, err := other.Parse(s); err == nil {
		t.Fatal("token signed with another key accepted")
	}
	expired := NewTokens([]byte("0123456789abcdef0123456789abcdef"), -time.Minute)
	s2, _, _ := expired.Issue("u")
	if _, err := tk.Parse(s2); err == nil {
		t.Fatal("expired token accepted")
	}
}
