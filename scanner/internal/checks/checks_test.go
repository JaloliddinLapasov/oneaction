package checks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

func ids(is []Issue) map[string]Issue {
	m := map[string]Issue{}
	for _, i := range is {
		m[i.Check] = i
	}
	return m
}

func keys(m map[string]Issue) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

func checker(srv *httptest.Server) *Checker {
	return &Checker{Client: srv.Client(), Domain: "example.com", HTTPSBase: srv.URL, HTTPBase: srv.URL,
		TLSAddr: srv.Listener.Addr().String(), AllowPrivate: true, Delay: time.Millisecond}
}

func TestInsecureSiteFindsEverything(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("X-Powered-By", "Next.js")
		switch r.URL.Path {
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "abc"})
			_, _ = w.Write([]byte(`<html><head><script src="/static/jquery-1.12.4.min.js"></script><script src="/js/app.js"></script><script src="https://cdn.other.example/x.js"></script></head></html>`))
		case "/js/app.js":
			_, _ = w.Write([]byte("/**\n * @license\n * Lodash lodash.com/license | Underscore.js 1.8.3\n * @license Lodash 4.17.15\n */"))
		case "/.git/HEAD":
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
		case "/.env":
			_, _ = w.Write([]byte("APP_KEY=x\nDB_PASSWORD=secret\n"))
		case "/backup.sql":
			_, _ = w.Write([]byte("-- MySQL dump 10.13\nCREATE TABLE users (id int);"))
		case "/uploads/":
			_, _ = w.Write([]byte("<html><head><title>Index of /uploads</title></head></html>"))
		case "/admin":
			_, _ = w.Write([]byte(`<form><input name=u><input type="password" name=p></form>`))
		case "/cdn.other.example/x.js":
			t.Error("fetched an off-site script")
		default:
			w.WriteHeader(500)
			_, _ = w.Write([]byte("Traceback (most recent call last):\n  File \"app.py\""))
		}
	}))
	defer srv.Close()
	c := checker(srv)
	issues, home, err := c.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := ids(issues)
	for _, want := range []string{
		"hdr.csp_missing", "hdr.hsts_missing", "hdr.xfo_missing", "hdr.xcto_missing", "hdr.referrer_missing", "hdr.permissions_missing",
		"cookie.no_secure", "cookie.no_httponly", "cookie.no_samesite",
		"disc.server_version", "disc.tech_headers", "disc.debug_error", "cors.reflect_credentials",
		"expo.git", "expo.env", "expo.backup", "expo.dir_listing", "expo.admin_login", "info.security_txt", "tls.no_redirect",
	} {
		if _, ok := got[want]; !ok {
			t.Errorf("missing %s; got %v", want, keys(got))
		}
	}
	if got["expo.env"].Severity != "critical" || got["cookie.no_httponly"].Detail != "sessionid" {
		t.Errorf("details: %+v %+v", got["expo.env"], got["cookie.no_httponly"])
	}
	for _, i := range issues {
		if i.Title == "" || i.Description == "" || i.Fix == "" || i.Severity == "" {
			t.Errorf("incomplete issue %+v", i)
		}
	}
	libs := map[string]string{}
	for _, l := range c.DetectLibraries(context.Background(), home, 8) {
		libs[l.Product] = l.Version
	}
	if libs["jquery"] != "1.12.4" || libs["lodash"] != "4.17.15" {
		t.Fatalf("libraries: %v", libs)
	}
	if c.requests > c.MaxRequests {
		t.Fatalf("budget exceeded: %d", c.requests)
	}
}

// A hardened single-page app that answers 200 with the same page for every
// path must not produce exposure false positives.
func TestHardenedCatchAllSiteIsQuiet(t *testing.T) {
	page := `<html><head><title>App</title></head><body><form><input type="password"></form></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Permissions-Policy", "camera=()")
		h.Set("Server", "Vercel")
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "x", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		_, _ = w.Write([]byte(page))
	}))
	defer srv.Close()
	issues, _, err := checker(srv).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range issues {
		switch i.Check {
		case "tls.no_redirect", "info.security_txt": // expected: same plain server for http and https
		default:
			t.Errorf("unexpected issue %s (%s)", i.Check, i.Detail)
		}
	}
}

func TestExpiredCertificate(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.com"},
		DNSNames: []string{"example.com"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS10}
	srv.StartTLS()
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	c := checker(srv)
	c.Client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec
	c.RootCAs = pool
	c.HTTPBase = "http://" + srv.Listener.Addr().String() // plain HTTP to a TLS port fails -> redirect check skipped
	issues, _, err := c.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := ids(issues)
	if i, ok := got["tls.cert_expired"]; !ok || !strings.HasPrefix(i.Detail, "expired ") {
		t.Fatalf("expired cert not reported: %v", keys(got))
	}
	if _, ok := got["tls.legacy_protocol"]; !ok {
		t.Logf("note: legacy TLS not negotiated in this Go build: %v", keys(got))
	}
}

func TestOffSiteURLsAreNeverFetched(t *testing.T) {
	c := &Checker{Client: http.DefaultClient, Domain: "example.com", HTTPSBase: "https://example.com", HTTPBase: "http://example.com", MaxRequests: 5}
	if _, err := c.get(context.Background(), "https://evil.example/", nil, 10); err == nil {
		t.Fatal("off-site fetch allowed")
	}
}
