// Package checks runs safe, non-destructive configuration checks against a
// VERIFIED domain: security headers, cookies, TLS, HTTP->HTTPS, CORS,
// exposed files and directory listings, information disclosure.
//
// Rules this package follows:
//   - Only ordinary GET requests (with a small Range where a file could be big)
//     and TLS handshakes. No payloads, no form posts, no login attempts.
//   - Every connection goes through the guard (public IPs only, redirects stay
//     on the verified domain). Off-domain URLs are never fetched.
//   - Requests are sequential with a delay, and capped per scan.
//   - A path only counts as "exposed" when its content proves it (e.g. a git
//     HEAD file really starts with "ref: "), so a catch-all 200 page does not
//     produce false alarms.
package checks

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/oneaction/oneaction/scanner/internal/guard"
)

// Issue is one finding of a configuration check.
type Issue struct {
	Check       string   // stable id, e.g. "hdr.csp_missing"; the UI translates by it
	Category    string   // headers | cookies | tls | cors | exposure | disclosure
	Severity    string   // critical | high | medium | low | info
	CVSS        *float64 // indicative CVSS v3 base score, when meaningful
	Title       string   // English
	Description string   // English
	Fix         string   // English
	URL         string
	Detail      string // what was observed (header value, cookie names, path…)
}

func score(f float64) *float64 { return &f }

// Checker holds what a run needs. Zero values are filled by Run.
type Checker struct {
	Client *http.Client // guarded client (guard.NewClient)
	Domain string
	// HTTPSBase/HTTPBase default to https://<domain> and http://<domain>.
	// Tests point them at httptest servers.
	HTTPSBase, HTTPBase string
	// TLSAddr is host:port for handshakes (default <domain>:443); RootCAs nil = system roots.
	TLSAddr      string
	RootCAs      *x509.CertPool
	AllowPrivate bool
	Delay        time.Duration // between requests (default 150ms)
	MaxRequests  int           // default 60
	Now          func() time.Time

	requests int
	issues   []Issue
}

var errBudget = errors.New("request budget exhausted")

// Page is a fetched response (body capped).
type Page struct {
	URL    string
	Status int
	Header http.Header
	Body   []byte
	Resp   *http.Response
}

// Run executes every check and returns the issues found and the home page.
// err is set only when the home page could not be loaded at all.
func (c *Checker) Run(ctx context.Context) ([]Issue, *Page, error) {
	if c.HTTPSBase == "" {
		c.HTTPSBase = "https://" + c.Domain
	}
	if c.HTTPBase == "" {
		c.HTTPBase = "http://" + c.Domain
	}
	if c.TLSAddr == "" {
		c.TLSAddr = net.JoinHostPort(c.Domain, "443")
	}
	if c.Delay == 0 {
		c.Delay = 150 * time.Millisecond
	}
	if c.MaxRequests == 0 {
		c.MaxRequests = 60
	}
	if c.Now == nil {
		c.Now = time.Now
	}

	// 1. HTTPS home page; fall back to HTTP if HTTPS is not served at all.
	home, err := c.get(ctx, c.HTTPSBase+"/", nil, 1<<20)
	httpsOK := err == nil
	if !httpsOK {
		c.add(Issue{Check: "tls.no_https", Category: "tls", Severity: "high", CVSS: score(7.4),
			Title:       "HTTPS is not available",
			Description: "The site could not be loaded over HTTPS, so traffic (including passwords and cookies) can be read or changed by anyone on the network path.",
			Fix:         "Install a TLS certificate (e.g. free from Let's Encrypt or your host) and serve the site over HTTPS.",
			URL:         c.HTTPSBase + "/", Detail: shortErr(err)})
		if errors.Is(err, guard.ErrPrivateTarget) || errors.Is(err, guard.ErrOffScope) {
			return nil, nil, err
		}
		var herr error
		home, herr = c.get(ctx, c.HTTPBase+"/", nil, 1<<20)
		if herr != nil {
			return nil, nil, herr
		}
	}

	if httpsOK {
		c.checkTLS(ctx)
		c.checkRedirect(ctx)
	}
	c.checkHeaders(home, httpsOK)
	c.checkCookies(home, httpsOK)
	c.checkDisclosureHeaders(home)
	base := c.HTTPSBase
	if !httpsOK {
		base = c.HTTPBase
	}
	c.checkCORS(ctx, base)
	baseline := c.checkErrorPage(ctx, base)
	c.checkListing(home)
	c.checkPaths(ctx, base, baseline)
	return c.issues, home, nil
}

func (c *Checker) add(i Issue) { c.issues = append(c.issues, i) }

// get performs one polite, guarded GET. Off-domain URLs are refused.
func (c *Checker) get(ctx context.Context, rawURL string, hdr http.Header, limit int64) (*Page, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if !c.inScope(u) {
		return nil, guard.ErrOffScope
	}
	if c.requests >= c.MaxRequests {
		return nil, errBudget
	}
	if c.requests > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(c.Delay):
		}
	}
	c.requests++
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
	return &Page{URL: resp.Request.URL.String(), Status: resp.StatusCode, Header: resp.Header, Body: body, Resp: resp}, nil
}

func (c *Checker) inScope(u *url.URL) bool {
	for _, b := range []string{c.HTTPSBase, c.HTTPBase} {
		if bu, err := url.Parse(b); err == nil && strings.EqualFold(bu.Host, u.Host) {
			return true
		}
	}
	return guard.InScope(u.Hostname(), c.Domain)
}

// FetchScript downloads a same-site script (for library version banners).
func (c *Checker) FetchScript(ctx context.Context, rawURL string) ([]byte, bool) {
	p, err := c.get(ctx, rawURL, http.Header{"Range": {"bytes=0-4095"}}, 4096)
	if err != nil || (p.Status != 200 && p.Status != 206) {
		return nil, false
	}
	return p.Body, true
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// ---------- TLS ----------

func (c *Checker) checkTLS(ctx context.Context) {
	dialer := guard.NewDialer(c.AllowPrivate)
	host := c.Domain
	conf := &tls.Config{ServerName: host, InsecureSkipVerify: true} //nolint:gosec // we verify manually below to report the exact problem
	conn, err := (&tls.Dialer{NetDialer: dialer, Config: conf}).DialContext(ctx, "tcp", c.TLSAddr)
	if err != nil {
		return // HTTPS worked through the client, so this is transient; skip
	}
	state := conn.(*tls.Conn).ConnectionState()
	conn.Close()
	if len(state.PeerCertificates) == 0 {
		return
	}
	leaf := state.PeerCertificates[0]
	now := c.Now()
	inter := x509.NewCertPool()
	for _, ic := range state.PeerCertificates[1:] {
		inter.AddCert(ic)
	}
	_, verr := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: c.RootCAs, Intermediates: inter, CurrentTime: now})
	exp := leaf.NotAfter.UTC().Format("2006-01-02")
	var hostErr x509.HostnameError
	var authErr x509.UnknownAuthorityError
	switch {
	case now.After(leaf.NotAfter):
		c.add(Issue{Check: "tls.cert_expired", Category: "tls", Severity: "high", CVSS: score(7.4),
			Title: "TLS certificate has expired", URL: c.HTTPSBase,
			Description: "Browsers show a security warning and visitors cannot safely tell your site from an impostor.",
			Fix:         "Renew the certificate and enable automatic renewal.", Detail: "expired " + exp})
	case errors.As(verr, &hostErr):
		c.add(Issue{Check: "tls.cert_hostname", Category: "tls", Severity: "high", CVSS: score(7.4),
			Title: "TLS certificate does not match the domain", URL: c.HTTPSBase,
			Description: "The certificate was issued for other names, so browsers warn visitors.",
			Fix:         "Issue a certificate that includes this domain (and www. if used).", Detail: strings.Join(leaf.DNSNames, ", ")})
	case errors.As(verr, &authErr) || verr != nil:
		c.add(Issue{Check: "tls.cert_untrusted", Category: "tls", Severity: "high", CVSS: score(7.4),
			Title: "TLS certificate is not trusted", URL: c.HTTPSBase,
			Description: "The certificate is self-signed or its chain is incomplete, so browsers warn visitors.",
			Fix:         "Use a certificate from a public CA and serve the full chain (including intermediates).", Detail: shortErr(verr)})
	case leaf.NotAfter.Sub(now) < 14*24*time.Hour:
		c.add(Issue{Check: "tls.cert_expiring", Category: "tls", Severity: "medium",
			Title: "TLS certificate expires soon", URL: c.HTTPSBase,
			Description: "When it expires, browsers will block visitors with a security warning.",
			Fix:         "Renew now and make sure automatic renewal works.", Detail: "expires " + exp})
	}

	// Legacy protocol support (TLS 1.0 / 1.1).
	legacy := &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11} //nolint:gosec
	if lc, err := (&tls.Dialer{NetDialer: dialer, Config: legacy}).DialContext(ctx, "tcp", c.TLSAddr); err == nil {
		v := lc.(*tls.Conn).ConnectionState().Version
		lc.Close()
		c.add(Issue{Check: "tls.legacy_protocol", Category: "tls", Severity: "medium", CVSS: score(5.9),
			Title: "Outdated TLS versions are enabled", URL: c.HTTPSBase,
			Description: "The server still accepts TLS 1.0/1.1, which have known weaknesses and are disabled in modern browsers.",
			Fix:         "Allow only TLS 1.2 and TLS 1.3 in your web server or CDN settings.", Detail: tls.VersionName(v)})
	}
}

func (c *Checker) checkRedirect(ctx context.Context) {
	noFollow := *c.Client
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	saved := c.Client
	c.Client = &noFollow
	p, err := c.get(ctx, c.HTTPBase+"/", nil, 4096)
	c.Client = saved
	if err != nil {
		return // port 80 closed: nothing to redirect
	}
	loc := p.Header.Get("Location")
	if p.Status >= 300 && p.Status < 400 && strings.HasPrefix(strings.ToLower(loc), "https://") {
		return
	}
	c.add(Issue{Check: "tls.no_redirect", Category: "tls", Severity: "medium", CVSS: score(4.8),
		Title: "HTTP does not redirect to HTTPS", URL: c.HTTPBase + "/",
		Description: "Visitors who type the address without https:// stay on an unencrypted connection.",
		Fix:         "Redirect all http:// requests to https:// with a 301 (and enable HSTS).", Detail: fmt.Sprintf("HTTP %d", p.Status)})
}

// ---------- headers ----------

var cspUnsafe = regexp.MustCompile(`(?i)(script-src|default-src)[^;]*('unsafe-inline'|'unsafe-eval'|\s\*(\s|;|$)|\shttps?:(\s|;|$)|\sdata:)`)

func (c *Checker) checkHeaders(p *Page, https bool) {
	h := p.Header
	csp := h.Get("Content-Security-Policy")
	switch {
	case csp == "":
		c.add(Issue{Check: "hdr.csp_missing", Category: "headers", Severity: "medium", CVSS: score(5.4),
			Title: "Content-Security-Policy header is missing", URL: p.URL,
			Description: "Without a CSP, any injected script (XSS) runs with full access to the page and users' sessions.",
			Fix:         "Add a Content-Security-Policy that allows scripts only from your own origin, e.g. default-src 'self'; frame-ancestors 'self'. Start with Content-Security-Policy-Report-Only to test."})
	case cspUnsafe.MatchString(csp) || !strings.Contains(strings.ToLower(csp), "src"):
		c.add(Issue{Check: "hdr.csp_weak", Category: "headers", Severity: "low", CVSS: score(3.1),
			Title: "Content-Security-Policy is weak", URL: p.URL, Detail: trunc(csp, 200),
			Description: "The policy allows inline/eval scripts or any host, so it gives little protection against XSS.",
			Fix:         "Remove 'unsafe-inline'/'unsafe-eval' and wildcards from script-src; use nonces or hashes for inline scripts."})
	}
	if https {
		hsts := h.Get("Strict-Transport-Security")
		if hsts == "" {
			c.add(Issue{Check: "hdr.hsts_missing", Category: "headers", Severity: "medium", CVSS: score(4.8),
				Title: "Strict-Transport-Security (HSTS) header is missing", URL: p.URL,
				Description: "Browsers may still connect over plain HTTP first, allowing SSL-stripping attacks on public Wi-Fi.",
				Fix:         "Send Strict-Transport-Security: max-age=31536000; includeSubDomains"})
		} else if m := regexp.MustCompile(`(?i)max-age=(\d+)`).FindStringSubmatch(hsts); m == nil || atoi(m[1]) < 15552000 {
			c.add(Issue{Check: "hdr.hsts_short", Category: "headers", Severity: "low", CVSS: score(3.1),
				Title: "HSTS max-age is too short", URL: p.URL, Detail: hsts,
				Description: "A short max-age means browsers forget the HTTPS-only rule quickly.",
				Fix:         "Use max-age of at least 15552000 (180 days); 31536000 (1 year) is recommended."})
		}
	}
	if h.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		c.add(Issue{Check: "hdr.xfo_missing", Category: "headers", Severity: "medium", CVSS: score(4.3),
			Title: "Clickjacking protection is missing", URL: p.URL,
			Description: "Neither X-Frame-Options nor CSP frame-ancestors is set, so another site can embed your pages in a hidden frame and trick users into clicking.",
			Fix:         "Send X-Frame-Options: DENY (or SAMEORIGIN), or CSP frame-ancestors 'self'."})
	}
	if !strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff") {
		c.add(Issue{Check: "hdr.xcto_missing", Category: "headers", Severity: "low", CVSS: score(3.1),
			Title: "X-Content-Type-Options: nosniff is missing", URL: p.URL,
			Description: "Browsers may guess content types and execute uploaded files as scripts.",
			Fix:         "Send X-Content-Type-Options: nosniff on all responses."})
	}
	if rp := strings.ToLower(h.Get("Referrer-Policy")); rp == "" || rp == "unsafe-url" || rp == "no-referrer-when-downgrade" {
		c.add(Issue{Check: "hdr.referrer_missing", Category: "headers", Severity: "low", CVSS: score(3.1),
			Title: "Referrer-Policy is missing or permissive", URL: p.URL, Detail: rp,
			Description: "Full URLs (which can contain tokens or personal data) leak to other sites in the Referer header.",
			Fix:         "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer)."})
	}
	if h.Get("Permissions-Policy") == "" {
		c.add(Issue{Check: "hdr.permissions_missing", Category: "headers", Severity: "info",
			Title: "Permissions-Policy header is missing", URL: p.URL,
			Description: "Browser features such as camera, microphone and geolocation are not explicitly restricted.",
			Fix:         "Send Permissions-Policy: camera=(), microphone=(), geolocation=() (allow only what you use)."})
	}
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// ---------- cookies ----------

var sessionLike = regexp.MustCompile(`(?i)sess|auth|token|login|jwt|sid|remember|csrf|xsrf`)

func (c *Checker) checkCookies(p *Page, https bool) {
	var noSecure, noHTTPOnly, noSameSite []string
	for _, ck := range p.Resp.Cookies() {
		if https && !ck.Secure {
			noSecure = append(noSecure, ck.Name)
		}
		if !ck.HttpOnly && sessionLike.MatchString(ck.Name) && !strings.Contains(strings.ToLower(ck.Name), "csrf") && !strings.Contains(strings.ToLower(ck.Name), "xsrf") {
			noHTTPOnly = append(noHTTPOnly, ck.Name)
		}
		if ck.SameSite == 0 || ck.SameSite == http.SameSiteDefaultMode {
			noSameSite = append(noSameSite, ck.Name)
		}
	}
	if len(noSecure) > 0 {
		c.add(Issue{Check: "cookie.no_secure", Category: "cookies", Severity: sevIf(anySession(noSecure), "medium", "low"), CVSS: score(4.3),
			Title: "Cookies without the Secure flag", URL: p.URL, Detail: strings.Join(noSecure, ", "),
			Description: "These cookies can be sent over plain HTTP and intercepted.",
			Fix:         "Set the Secure attribute on every cookie."})
	}
	if len(noHTTPOnly) > 0 {
		c.add(Issue{Check: "cookie.no_httponly", Category: "cookies", Severity: "medium", CVSS: score(4.3),
			Title: "Session cookies readable by JavaScript (no HttpOnly)", URL: p.URL, Detail: strings.Join(noHTTPOnly, ", "),
			Description: "If any XSS exists, scripts can steal these session cookies.",
			Fix:         "Set the HttpOnly attribute on session and authentication cookies."})
	}
	if len(noSameSite) > 0 {
		c.add(Issue{Check: "cookie.no_samesite", Category: "cookies", Severity: "low", CVSS: score(3.1),
			Title: "Cookies without a SameSite attribute", URL: p.URL, Detail: strings.Join(noSameSite, ", "),
			Description: "Without SameSite, cookies are sent on some cross-site requests, which helps CSRF attacks.",
			Fix:         "Set SameSite=Lax (or Strict) on cookies; use SameSite=None; Secure only where cross-site use is required."})
	}
}

func anySession(names []string) bool {
	for _, n := range names {
		if sessionLike.MatchString(n) {
			return true
		}
	}
	return false
}

func sevIf(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// ---------- disclosure ----------

var versionish = regexp.MustCompile(`\d+\.\d+`)

func (c *Checker) checkDisclosureHeaders(p *Page) {
	if s := p.Header.Get("Server"); versionish.MatchString(s) {
		c.add(Issue{Check: "disc.server_version", Category: "disclosure", Severity: "low", CVSS: score(2.7),
			Title: "Server header reveals the software version", URL: p.URL, Detail: s,
			Description: "Attackers can look up known vulnerabilities for this exact version.",
			Fix:         "Hide version numbers (nginx: server_tokens off; Apache: ServerTokens Prod)."})
	}
	var leaked []string
	for _, h := range []string{"X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator", "X-Drupal-Cache", "X-Runtime"} {
		if v := p.Header.Get(h); v != "" {
			leaked = append(leaked, h+": "+v)
		}
	}
	if len(leaked) > 0 {
		c.add(Issue{Check: "disc.tech_headers", Category: "disclosure", Severity: "low", CVSS: score(2.7),
			Title: "Headers reveal the technology stack", URL: p.URL, Detail: strings.Join(leaked, "; "),
			Description: "These headers tell attackers which framework and version to target.",
			Fix:         "Remove them (Next.js: poweredByHeader: false in next.config; Express: app.disable('x-powered-by'); PHP: expose_php = Off)."})
	}
}

var stackTrace = regexp.MustCompile(`(?i)(Traceback \(most recent call last\)|at [a-z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)|Whoops, looks like something went wrong|Werkzeug Debugger|DEBUG = True|<b>Fatal error</b>:|<b>Warning</b>:.* on line <b>\d+|Stack trace:|System\.[A-Za-z.]+Exception|SQLSTATE\[|You have an error in your SQL syntax)`)

var defaultErrBanner = regexp.MustCompile(`(?i)<address>(Apache|nginx)/[\d.]+[^<]*</address>|<center>nginx/[\d.]+</center>|Apache Tomcat/[\d.]+`)

// checkErrorPage requests a random missing path. Its response is also the
// baseline used to ignore catch-all pages in checkPaths.
func (c *Checker) checkErrorPage(ctx context.Context, base string) *Page {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	p, err := c.get(ctx, base+"/oneaction-check-"+hex.EncodeToString(b), nil, 256<<10)
	if err != nil {
		return nil
	}
	if m := stackTrace.Find(p.Body); m != nil {
		c.add(Issue{Check: "disc.debug_error", Category: "disclosure", Severity: "medium", CVSS: score(5.3),
			Title: "Error pages show debug information", URL: p.URL, Detail: trunc(string(m), 120),
			Description: "Stack traces or debug output reveal code paths, versions and sometimes secrets.",
			Fix:         "Turn off debug mode in production and show a generic error page."})
	} else if m := defaultErrBanner.Find(p.Body); m != nil {
		c.add(Issue{Check: "disc.error_banner", Category: "disclosure", Severity: "low", CVSS: score(2.7),
			Title: "Default error page reveals server version", URL: p.URL, Detail: trunc(string(m), 120),
			Description: "The built-in error page prints the server name and version.",
			Fix:         "Use custom error pages and hide server tokens."})
	}
	return p
}

// ---------- CORS ----------

func (c *Checker) checkCORS(ctx context.Context, base string) {
	const evil = "https://oneaction-cors-test.example"
	p, err := c.get(ctx, base+"/", http.Header{"Origin": {evil}}, 4096)
	if err != nil {
		return
	}
	acao := p.Header.Get("Access-Control-Allow-Origin")
	cred := strings.EqualFold(p.Header.Get("Access-Control-Allow-Credentials"), "true")
	switch {
	case acao == evil && cred:
		c.add(Issue{Check: "cors.reflect_credentials", Category: "cors", Severity: "high", CVSS: score(8.1),
			Title: "CORS trusts any origin with credentials", URL: p.URL, Detail: "Access-Control-Allow-Origin: " + acao + "; Allow-Credentials: true",
			Description: "Any website can read authenticated responses from your site on behalf of a logged-in visitor.",
			Fix:         "Allow only a fixed list of trusted origins; never reflect the Origin header together with Allow-Credentials: true."})
	case acao == evil || acao == "null":
		c.add(Issue{Check: "cors.reflect", Category: "cors", Severity: "medium", CVSS: score(5.3),
			Title: "CORS reflects arbitrary origins", URL: p.URL, Detail: "Access-Control-Allow-Origin: " + acao,
			Description: "Any website can read responses from your site in the visitor's browser.",
			Fix:         "Return Access-Control-Allow-Origin only for an allow-list of trusted origins."})
	}
}

// ---------- exposed files ----------

var listingRe = regexp.MustCompile(`(?i)<title>\s*(Index of /|Directory listing for /)|<h1>\s*Index of /`)

func (c *Checker) checkListing(p *Page) {
	if listingRe.Match(p.Body) {
		c.addListing(p.URL)
	}
}

func (c *Checker) addListing(u string) {
	for _, i := range c.issues {
		if i.Check == "expo.dir_listing" {
			return
		}
	}
	c.add(Issue{Check: "expo.dir_listing", Category: "exposure", Severity: "medium", CVSS: score(5.3),
		Title: "Directory listing is enabled", URL: u,
		Description: "Anyone can browse the files in this folder, including ones that were never linked.",
		Fix:         "Disable auto-indexing (nginx: autoindex off; Apache: Options -Indexes)."})
}

type probe struct {
	paths []string
	match func(p *Page) bool
	issue Issue
}

var (
	envLine = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=`)
	sqlDump = regexp.MustCompile(`(?i)(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)`)
)

func looksHTML(b []byte) bool {
	s := strings.ToLower(string(bytes.TrimSpace(b[:min(len(b), 512)])))
	return strings.HasPrefix(s, "<!doctype") || strings.HasPrefix(s, "<html") || strings.Contains(s, "<head")
}

func (c *Checker) probes() []probe {
	label := strings.Split(c.Domain, ".")[0]
	return []probe{
		{paths: []string{"/.git/HEAD", "/.git/config"},
			match: func(p *Page) bool {
				return bytes.HasPrefix(p.Body, []byte("ref: refs/")) || regexp.MustCompile(`^[0-9a-f]{40}\s*$`).Match(p.Body) || bytes.Contains(p.Body, []byte("[core]"))
			},
			issue: Issue{Check: "expo.git", Category: "exposure", Severity: "high", CVSS: score(7.5),
				Title:       "Git repository is publicly accessible",
				Description: "The .git folder can be downloaded, which exposes your full source code and history (often with passwords and API keys).",
				Fix:         "Block access to /.git in the web server and do not deploy the .git folder. Rotate any secrets that were in the repository."}},
		{paths: []string{"/.env", "/.env.local", "/.env.production", "/.env.backup", "/.env.bak"},
			match: func(p *Page) bool { return !looksHTML(p.Body) && envLine.Match(p.Body) },
			issue: Issue{Check: "expo.env", Category: "exposure", Severity: "critical", CVSS: score(9.1),
				Title:       "Environment file (.env) is publicly accessible",
				Description: "The .env file usually contains database passwords, API keys and secret keys.",
				Fix:         "Remove the file from the public folder, block /.env* in the web server, and rotate every secret it contained."}},
		{paths: []string{"/backup.zip", "/backup.tar.gz", "/site.zip", "/www.zip", "/" + label + ".zip", "/backup.sql", "/dump.sql", "/database.sql", "/db.sql"},
			match: func(p *Page) bool {
				b := p.Body
				return bytes.HasPrefix(b, []byte("PK\x03\x04")) || bytes.HasPrefix(b, []byte{0x1f, 0x8b}) ||
					(!looksHTML(b) && sqlDump.Match(b))
			},
			issue: Issue{Check: "expo.backup", Category: "exposure", Severity: "high", CVSS: score(7.5),
				Title:       "Backup or database dump is downloadable",
				Description: "A backup archive or SQL dump is publicly downloadable and may contain source code, user data and passwords.",
				Fix:         "Delete backups from the web root and store them outside the public folder."}},
		{paths: []string{"/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.save", "/config.php.bak", "/web.config.bak", "/.htpasswd"},
			match: func(p *Page) bool {
				s := string(p.Body)
				return !looksHTML(p.Body) && (strings.Contains(s, "DB_PASSWORD") || strings.HasPrefix(strings.TrimSpace(s), "<?php") ||
					strings.Contains(s, "<configuration") || regexp.MustCompile(`(?m)^[^:\s]+:(\$apr1\$|\$2[aby]\$|\{SHA\})`).MatchString(s))
			},
			issue: Issue{Check: "expo.config_backup", Category: "exposure", Severity: "high", CVSS: score(7.5),
				Title:       "Configuration file or backup is readable",
				Description: "A configuration backup is served as plain text and can reveal database credentials.",
				Fix:         "Delete the backup copies and block such extensions (.bak, ~, .save) in the web server. Rotate exposed credentials."}},
		{paths: []string{"/phpinfo.php", "/info.php"},
			match: func(p *Page) bool {
				return bytes.Contains(p.Body, []byte("phpinfo()")) || bytes.Contains(p.Body, []byte("<title>PHP "))
			},
			issue: Issue{Check: "expo.phpinfo", Category: "exposure", Severity: "medium", CVSS: score(5.3),
				Title:       "phpinfo() page is public",
				Description: "It reveals PHP version, modules, paths and environment variables.",
				Fix:         "Delete the phpinfo file from the server."}},
		{paths: []string{"/server-status"},
			match: func(p *Page) bool { return bytes.Contains(p.Body, []byte("Apache Server Status")) },
			issue: Issue{Check: "expo.server_status", Category: "exposure", Severity: "medium", CVSS: score(5.3),
				Title:       "Apache server-status page is public",
				Description: "It shows live requests, client IPs and internal URLs.",
				Fix:         "Restrict /server-status to localhost or disable mod_status."}},
		{paths: []string{"/phpmyadmin/", "/pma/"},
			match: func(p *Page) bool { return bytes.Contains(p.Body, []byte("phpMyAdmin")) },
			issue: Issue{Check: "expo.phpmyadmin", Category: "exposure", Severity: "medium", CVSS: score(5.3),
				Title:       "phpMyAdmin is reachable from the internet",
				Description: "The database admin panel is a frequent target of password guessing and exploits.",
				Fix:         "Restrict it by IP/VPN or remove it from the public server."}},
		{paths: []string{"/.DS_Store"},
			match: func(p *Page) bool { return bytes.HasPrefix(p.Body, []byte("\x00\x00\x00\x01Bud1")) },
			issue: Issue{Check: "expo.ds_store", Category: "exposure", Severity: "low", CVSS: score(3.7),
				Title:       ".DS_Store file is public",
				Description: "This macOS file lists the names of files in the folder, including hidden ones.",
				Fix:         "Delete .DS_Store files from the server and block them."}},
	}
}

var passwordInput = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?password`)

func (c *Checker) checkPaths(ctx context.Context, base string, baseline *Page) {
	for _, pr := range c.probes() {
		for _, path := range pr.paths {
			p, err := c.get(ctx, base+path, http.Header{"Range": {"bytes=0-8191"}}, 8192)
			if errors.Is(err, errBudget) || ctx.Err() != nil {
				return
			}
			if err != nil || (p.Status != 200 && p.Status != 206) || !pr.match(p) {
				continue
			}
			i := pr.issue
			i.URL, i.Detail = base+path, fmt.Sprintf("HTTP %d, %d bytes read", p.Status, len(p.Body))
			c.add(i)
			break
		}
	}
	for _, dir := range []string{"/uploads/", "/images/", "/files/", "/backup/"} {
		p, err := c.get(ctx, base+dir, nil, 64<<10)
		if err == nil && p.Status == 200 && listingRe.Match(p.Body) {
			c.addListing(base + dir)
			break
		}
	}
	// Admin logins: informational, only when the page really has a password
	// field and is not the same catch-all page as a random missing path.
	for _, path := range []string{"/admin", "/administrator/", "/wp-login.php", "/admin/login", "/login"} {
		p, err := c.get(ctx, base+path, nil, 256<<10)
		if err != nil || p.Status != 200 || !passwordInput.Match(p.Body) {
			continue
		}
		if baseline != nil && baseline.Status == 200 && bytes.Equal(baseline.Body, p.Body) {
			continue
		}
		c.add(Issue{Check: "expo.admin_login", Category: "exposure", Severity: "info", URL: p.URL,
			Title:       "Admin/login page is publicly reachable",
			Description: "Public login pages attract password-guessing attacks.",
			Fix:         "Use strong passwords with 2FA and rate limiting; restrict admin panels by IP or VPN where possible."})
		break
	}
	p, err := c.get(ctx, base+"/.well-known/security.txt", nil, 8192)
	if err == nil && !(p.Status == 200 && bytes.Contains(bytes.ToLower(p.Body), []byte("contact:"))) {
		c.add(Issue{Check: "info.security_txt", Category: "disclosure", Severity: "info", URL: base + "/.well-known/security.txt",
			Title:       "No security.txt file",
			Description: "Security researchers have no published way to report vulnerabilities to you.",
			Fix:         "Publish /.well-known/security.txt with at least a Contact: line (see securitytxt.org)."})
	}
}
