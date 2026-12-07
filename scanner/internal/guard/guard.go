// Package guard holds the scanner's non-negotiable safety rules:
//
//  1. A target is only touched if its domain has a verified ownership record
//     (checked again here, even though the API already checked it).
//  2. Connections to private, loopback, link-local, multicast or otherwise
//     non-public addresses are refused at dial time. Checking at dial time
//     (not just before the scan) also defeats DNS-rebinding tricks.
//  3. Redirects may not leave the verified domain (or its subdomains).
package guard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

var (
	ErrNotVerified   = errors.New("domain ownership not verified: refusing to scan")
	ErrPrivateTarget = errors.New("target resolves to a private or internal address: refusing to scan")
	ErrOffScope      = errors.New("redirect leaves the verified domain: refusing to follow")
)

// Extra ranges not covered by netip helpers.
var blocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64 can map to internal v4
}

// IsPublic reports whether ip is a globally routable unicast address.
func IsPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func CheckOwnership(verifiedAt *time.Time) error {
	if verifiedAt == nil {
		return ErrNotVerified
	}
	return nil
}

// PreflightResolve fails fast (status "refused") if any address of host is non-public.
func PreflightResolve(ctx context.Context, host string, allowPrivate bool) error {
	if allowPrivate {
		return nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", host, err)
	}
	for _, a := range addrs {
		if !IsPublic(a) {
			return ErrPrivateTarget
		}
	}
	return nil
}

func InScope(host, domain string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	domain = strings.ToLower(domain)
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// ClientOptions configures NewClient. AllowPrivate exists only for tests
// against httptest servers on 127.0.0.1; production code must leave it false.
type ClientOptions struct {
	Domain       string
	Timeout      time.Duration
	AllowPrivate bool
	UserAgent    string
}

type uaTransport struct {
	base http.RoundTripper
	ua   string
}

func (t uaTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r.Header.Set("User-Agent", t.ua)
	return t.base.RoundTrip(r)
}

// NewDialer refuses non-public addresses at connect time (rule 2). Use it for
// every raw connection the scanner makes, e.g. TLS handshakes.
func NewDialer(allowPrivate bool) *net.Dialer {
	return &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			if allowPrivate {
				return nil
			}
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return err
			}
			if !IsPublic(ap.Addr()) {
				return ErrPrivateTarget
			}
			return nil
		},
	}
}

// NewClient returns an HTTP client that enforces rules 2 and 3 on every connection.
func NewClient(o ClientOptions) *http.Client {
	if o.Timeout == 0 {
		o.Timeout = 15 * time.Second
	}
	if o.UserAgent == "" {
		o.UserAgent = "ONEActionScanner/0.2 (+authorized scan of a verified domain)"
	}
	dialer := NewDialer(o.AllowPrivate)
	tr := &http.Transport{
		Proxy:                 nil, // never route scans through an environment proxy
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{
		Timeout:   o.Timeout,
		Transport: uaTransport{base: tr, ua: o.UserAgent},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if !InScope(req.URL.Hostname(), o.Domain) {
				return ErrOffScope
			}
			return nil
		},
	}
}
