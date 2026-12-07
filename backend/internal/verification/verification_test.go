package verification

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

const tok = "abc123"

type fakeTXT map[string][]string

func (f fakeTXT) LookupTXT(_ context.Context, name string) ([]string, error) {
	if r, ok := f[name]; ok {
		return r, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// verifierFor sends every HTTP request for any host to srv (plain HTTP, so
// the HTTPS attempt fails and the HTTP fallback is exercised).
func verifierFor(srv *httptest.Server, txt fakeTXT) *DefaultVerifier {
	addr := srv.Listener.Addr().String()
	tr := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	return &DefaultVerifier{Resolver: txt, Client: &http.Client{Transport: tr}}
}

func byMethod(r Result, m Method) Check {
	for _, c := range r.Checks {
		if c.Method == m {
			return c
		}
	}
	return Check{}
}

func TestMetaTag(t *testing.T) {
	for _, tc := range []struct{ page, want, found string }{
		{`<html><head><meta name="oneaction-verify" content="abc123"/></head></html>`, ReasonOK, ""},
		{`<html><head><META NAME="oneaction-verify" CONTENT=" abc123 "></head></html>`, ReasonOK, ""},
		{`<html><head><meta name="oneaction-verify" content="zzz"></head></html>`, ReasonMetaMismatch, "zzz"},
		{`<html><head><title>x</title></head></html>`, ReasonMetaNotFound, ""},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				_, _ = w.Write([]byte(tc.page))
				return
			}
			http.NotFound(w, r)
		}))
		res := verifierFor(srv, fakeTXT{}).Check(t.Context(), "example.com", tok)
		c := byMethod(res, MethodMeta)
		if c.Reason != tc.want || c.Found != tc.found {
			t.Errorf("page %q: got %+v", tc.page, c)
		}
		if res.Verified != (tc.want == ReasonOK) {
			t.Errorf("verified=%v for %q", res.Verified, tc.page)
		}
		srv.Close()
	}
}

func TestFile(t *testing.T) {
	cases := map[string]struct {
		path, body, want string
	}{
		"root":          {FilePath, tok + "\n", ReasonOK},
		"bom":           {FilePath, "\ufeff" + tok, ReasonOK},
		"well-known":    {WellKnownPath, tok, ReasonOK},
		"prefixed":      {FilePath, DNSValuePrefix + tok, ReasonOK},
		"wrong content": {FilePath, "old-token", ReasonFileMismatch},
		"missing":       {"/nothing", "", ReasonFileNotFound},
	}
	for name, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == tc.path {
				_, _ = w.Write([]byte(tc.body))
				return
			}
			http.NotFound(w, r)
		}))
		c := byMethod(verifierFor(srv, fakeTXT{}).Check(t.Context(), "example.com", tok), MethodFile)
		if c.Reason != tc.want {
			t.Errorf("%s: got %+v", name, c)
		}
		srv.Close()
	}
}

func TestRedirectOffsiteRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://evil.test/", http.StatusFound)
	}))
	defer srv.Close()
	c := byMethod(verifierFor(srv, fakeTXT{}).Check(t.Context(), "example.com", tok), MethodMeta)
	if c.Reason != ReasonRedirect {
		t.Fatalf("got %+v", c)
	}
}

func TestDNS(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	for name, tc := range map[string]struct {
		txt         fakeTXT
		want, found string
	}{
		"challenge":  {fakeTXT{"_oneaction-challenge.example.com": {"oneaction-verify=" + tok}}, ReasonOK, ""},
		"apex":       {fakeTXT{"example.com": {"v=spf1 -all", "oneaction-verify=" + tok}}, ReasonOK, ""},
		"bare token": {fakeTXT{"_oneaction-challenge.example.com": {tok}}, ReasonOK, ""},
		"mismatch":   {fakeTXT{"_oneaction-challenge.example.com": {"oneaction-verify=old"}}, ReasonDNSMismatch, "oneaction-verify=old"},
		"spf only":   {fakeTXT{"example.com": {"v=spf1 -all"}}, ReasonDNSNotFound, ""},
		"none":       {fakeTXT{}, ReasonDNSNotFound, ""},
	} {
		c := byMethod(verifierFor(srv, tc.txt).Check(t.Context(), "example.com", tok), MethodDNS)
		if c.Reason != tc.want || c.Found != tc.found {
			t.Errorf("%s: got %+v", name, c)
		}
	}
}

func TestPrivateAddressesRefused(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "192.168.0.1", "169.254.169.254", "::1", "100.64.0.1", "0.0.0.0", "::ffff:127.0.0.1"} {
		if !IsPrivate(netip.MustParseAddr(s)) {
			t.Errorf("%s should be private", s)
		}
	}
	if IsPrivate(netip.MustParseAddr("76.76.21.21")) {
		t.Error("public address flagged")
	}
	// The real verifier refuses to dial loopback even if DNS points there.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(tok)) }))
	defer srv.Close()
	v := NewDefaultVerifier()
	v.Resolver = fakeTXT{}
	c := byMethod(v.Check(t.Context(), "localhost", tok), MethodFile)
	if c.Reason != ReasonPrivateAddress && c.Reason != ReasonUnreachable {
		t.Fatalf("localhost: got %+v", c)
	}
	if c.OK() {
		t.Fatal("verified against loopback")
	}
}

func TestNormalizeDomain(t *testing.T) {
	for in, want := range map[string]string{
		"https://www.Example.com/":      "example.com",
		"http://example.com:8080/a?b=1": "example.com",
		"  shop.example.uz.  ":          "shop.example.uz",
		"www.yesnrg.uz":                 "yesnrg.uz",
		"example.com/path#x":            "example.com",
	} {
		if got := NormalizeDomain(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}
