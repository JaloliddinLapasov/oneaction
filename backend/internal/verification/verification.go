// Package verification proves that a user controls a domain before any scan
// is allowed against it. This is the platform's core legal/safety rule:
// NO DOMAIN IS SCANNED UNTIL OWNERSHIP IS VERIFIED.
//
// Three methods are accepted. A check tries all of them at once, so the
// owner can use whichever is easiest for their hosting:
//   - Meta: <meta name="oneaction-verify" content="<token>"> on the home page
//   - File: https://<domain>/oneaction-verify.txt (or /.well-known/...) containing <token>
//   - DNS:  TXT record  _oneaction-challenge.<domain>  =  oneaction-verify=<token>
//
// Each check reports a machine-readable reason so the UI can tell the owner
// exactly what is wrong ("TXT not found", "found, but the value differs: …").
package verification

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/html"
)

type Method string

const (
	MethodMeta Method = "meta"
	MethodFile Method = "file"
	MethodDNS  Method = "dns"

	DNSHost         = "_oneaction-challenge"
	DNSRecordPrefix = DNSHost + "."
	DNSValuePrefix  = "oneaction-verify="
	MetaName        = "oneaction-verify"
	FileName        = "oneaction-verify.txt"
	FilePath        = "/" + FileName
	WellKnownPath   = "/.well-known/" + FileName
)

// Reasons returned in Check.Reason. The frontend translates them.
const (
	ReasonOK             = "ok"
	ReasonMetaNotFound   = "meta_not_found"
	ReasonMetaMismatch   = "meta_mismatch"
	ReasonFileNotFound   = "file_not_found"
	ReasonFileMismatch   = "file_mismatch"
	ReasonHTTPStatus     = "http_status"
	ReasonUnreachable    = "unreachable"
	ReasonPrivateAddress = "private_address"
	ReasonRedirect       = "redirect_offsite"
	ReasonDNSNotFound    = "dns_not_found"
	ReasonDNSMismatch    = "dns_mismatch"
	ReasonDNSError       = "dns_error"
)

var ErrNotVerified = errors.New("domain ownership not verified")

// NewToken returns a random, unguessable challenge token.
func NewToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NormalizeDomain turns what people paste ("https://www.Example.com/path")
// into a bare host name ("example.com").
func NormalizeDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	for _, p := range []string{"https://", "http://"} {
		s = strings.TrimPrefix(s, p)
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.LastIndex(s, ":"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimPrefix(s, "www.")
	return s
}

// Check is the outcome of one method.
type Check struct {
	Method Method `json:"method"`
	Target string `json:"target"`
	Reason string `json:"reason"`
	Found  string `json:"found,omitempty"`
	Status int    `json:"status,omitempty"`
}

func (c Check) OK() bool { return c.Reason == ReasonOK }

// Result is the outcome of checking every method.
type Result struct {
	Verified bool    `json:"verified"`
	Method   Method  `json:"method,omitempty"`
	Checks   []Check `json:"checks"`
}

// Verifier checks whether a challenge token is published for a domain.
type Verifier interface {
	Check(ctx context.Context, domain, token string) Result
}

// TXTResolver is the part of net.Resolver we use (fakeable in tests).
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

type DefaultVerifier struct {
	Resolver TXTResolver
	Client   *http.Client
}

var errPrivate = errors.New("refusing private address")

// NewDefaultVerifier never connects to private, loopback or link-local
// addresses, so a "domain" pointing at internal hosts cannot be used to
// make the platform probe its own network.
func NewDefaultVerifier() *DefaultVerifier {
	dialer := &net.Dialer{Timeout: 8 * time.Second, Control: guardControl}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
	}
	return &DefaultVerifier{
		Resolver: net.DefaultResolver,
		Client:   &http.Client{Timeout: 10 * time.Second, Transport: tr},
	}
}

func guardControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	if IsPrivate(ip) {
		return errPrivate
	}
	return nil
}

// IsPrivate reports addresses that must never be contacted.
func IsPrivate(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(ip) // carrier-grade NAT
}

// Check runs all methods concurrently and succeeds if any one passes.
func (v *DefaultVerifier) Check(ctx context.Context, domain, token string) Result {
	checks := make([]Check, 3)
	var wg sync.WaitGroup
	for i, f := range []func(context.Context, string, string) Check{v.checkMeta, v.checkFile, v.checkDNS} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			checks[i] = f(ctx, domain, token)
		}()
	}
	wg.Wait()
	res := Result{Checks: checks}
	for _, c := range checks {
		if c.OK() {
			res.Verified, res.Method = true, c.Method
			break
		}
	}
	return res
}

// matches accepts the bare token or "oneaction-verify=<token>", ignoring
// surrounding whitespace, quotes and a UTF-8 BOM (Windows Notepad adds one).
func matches(got, token string) bool {
	got = clean(got)
	return got == token || got == DNSValuePrefix+token
}

func clean(s string) string {
	s = strings.TrimPrefix(s, "\ufeff")
	return strings.Trim(strings.TrimSpace(s), `"'`)
}

func shorten(s string) string {
	s = clean(s)
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return s
}

// fetch GETs path on the domain over HTTPS, falling back to HTTP only when
// HTTPS cannot be reached at all. Redirects may only stay on the domain or
// its www. variant.
func (v *DefaultVerifier) fetch(ctx context.Context, domain, path string, limit int64) (status int, body []byte, reason string) {
	client := *v.Client
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		h := strings.ToLower(req.URL.Hostname())
		if h != domain && h != "www."+domain {
			return errOffsite
		}
		return nil
	}
	var lastReason string
	for _, scheme := range []string{"https", "http"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+domain+path, nil)
		if err != nil {
			return 0, nil, ReasonUnreachable
		}
		req.Header.Set("User-Agent", "ONEAction-Verify/1.0")
		resp, err := client.Do(req)
		if err != nil {
			switch {
			case errors.Is(err, errOffsite):
				return 0, nil, ReasonRedirect
			case errors.Is(err, errPrivate):
				return 0, nil, ReasonPrivateAddress
			}
			lastReason = ReasonUnreachable
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
		resp.Body.Close()
		return resp.StatusCode, b, ""
	}
	return 0, nil, lastReason
}

var errOffsite = errors.New("redirect leaves the domain")

func (v *DefaultVerifier) checkFile(ctx context.Context, domain, token string) Check {
	c := Check{Method: MethodFile, Target: "https://" + domain + FilePath}
	var best Check
	for _, p := range []string{FilePath, WellKnownPath} {
		r := c
		status, body, reason := v.fetch(ctx, domain, p, 4096)
		switch {
		case reason != "":
			r.Reason = reason
		case status == http.StatusOK && matches(string(body), token):
			r.Reason = ReasonOK
			r.Target = "https://" + domain + p
			return r
		case status == http.StatusOK:
			r.Reason, r.Found = ReasonFileMismatch, shorten(string(body))
		case status == http.StatusNotFound:
			r.Reason, r.Status = ReasonFileNotFound, status
		default:
			r.Reason, r.Status = ReasonHTTPStatus, status
		}
		if best.Reason == "" || rank(r.Reason) > rank(best.Reason) {
			best = r
		}
	}
	return best
}

// rank orders failures by how close they are to success, to report the
// most useful one when several paths were tried.
func rank(reason string) int {
	switch reason {
	case ReasonFileMismatch:
		return 4
	case ReasonFileNotFound, ReasonHTTPStatus:
		return 3
	case ReasonRedirect, ReasonPrivateAddress:
		return 2
	default:
		return 1
	}
}

func (v *DefaultVerifier) checkMeta(ctx context.Context, domain, token string) Check {
	c := Check{Method: MethodMeta, Target: "https://" + domain + "/"}
	status, body, reason := v.fetch(ctx, domain, "/", 1<<20)
	if reason != "" {
		c.Reason = reason
		return c
	}
	if status != http.StatusOK {
		c.Reason, c.Status = ReasonHTTPStatus, status
		return c
	}
	found, ok := findMeta(string(body))
	switch {
	case !ok:
		c.Reason = ReasonMetaNotFound
	case matches(found, token):
		c.Reason = ReasonOK
	default:
		c.Reason, c.Found = ReasonMetaMismatch, shorten(found)
	}
	return c
}

// findMeta returns the content of <meta name="oneaction-verify" content="…">.
func findMeta(doc string) (string, bool) {
	z := html.NewTokenizer(strings.NewReader(doc))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return "", false
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			if t.Data != "meta" {
				continue
			}
			var name, content string
			for _, a := range t.Attr {
				switch strings.ToLower(a.Key) {
				case "name", "property":
					name = strings.ToLower(strings.TrimSpace(a.Val))
				case "content":
					content = a.Val
				}
			}
			if name == MetaName {
				return content, true
			}
		}
	}
}

func (v *DefaultVerifier) checkDNS(ctx context.Context, domain, token string) Check {
	c := Check{Method: MethodDNS, Target: DNSRecordPrefix + domain}
	var others []string
	lookupFailed := false
	for _, name := range []string{DNSRecordPrefix + domain, domain} {
		records, err := v.Resolver.LookupTXT(ctx, name)
		if err != nil {
			var de *net.DNSError
			if !(errors.As(err, &de) && de.IsNotFound) {
				lookupFailed = true
			}
			continue
		}
		for _, r := range records {
			if matches(r, token) {
				c.Reason = ReasonOK
				c.Target = name
				return c
			}
			// On the challenge name every record is relevant; on the apex
			// only ours (SPF etc. are not).
			if name != domain || strings.HasPrefix(clean(r), DNSValuePrefix) {
				others = append(others, r)
			}
		}
	}
	switch {
	case len(others) > 0:
		c.Reason, c.Found = ReasonDNSMismatch, shorten(others[0])
	case lookupFailed:
		c.Reason = ReasonDNSError
	default:
		c.Reason = ReasonDNSNotFound
	}
	return c
}

// Summary is a one-line English description for logs and API clients.
func (r Result) Summary() string {
	if r.Verified {
		return "verified via " + string(r.Method)
	}
	parts := make([]string, 0, len(r.Checks))
	for _, c := range r.Checks {
		s := string(c.Method) + ": " + c.Reason
		if c.Status != 0 {
			s += fmt.Sprintf(" (%d)", c.Status)
		}
		parts = append(parts, s)
	}
	return ErrNotVerified.Error() + " — " + strings.Join(parts, "; ")
}
