// Package scan runs one scan end to end:
// claim -> ownership guard -> network guard -> safe configuration checks
// -> fingerprint (server + JS libraries) -> CVE match -> findings.
package scan

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/oneaction/oneaction/scanner/internal/checks"
	"github.com/oneaction/oneaction/scanner/internal/fingerprint"
	"github.com/oneaction/oneaction/scanner/internal/guard"
	"github.com/oneaction/oneaction/scanner/internal/match"
	"github.com/oneaction/oneaction/scanner/internal/store"
)

type Runner struct {
	Store *store.Store
	// Test-only overrides. Production leaves them empty/false/zero.
	BaseURL      string // e.g. httptest server URL instead of https://<domain>
	AllowPrivate bool
	CheckDelay   time.Duration
}

// Run never returns an error for an expected refusal; it records it on the scan.
func (r *Runner) Run(ctx context.Context, scanID string) error {
	t, err := r.Store.Claim(ctx, scanID)
	if err != nil {
		return err
	}
	finish := func(status, msg string) error {
		log.Printf("scan %s (%s): %s %s", t.ScanID, t.Domain, status, msg)
		return r.Store.Finish(context.WithoutCancel(ctx), t.ScanID, status, msg)
	}

	// Rule 1: never touch a domain whose ownership is not verified.
	if err := guard.CheckOwnership(t.VerifiedAt); err != nil {
		return finish("refused", err.Error())
	}
	if err := guard.PreflightResolve(ctx, t.Domain, r.AllowPrivate); err != nil {
		if errors.Is(err, guard.ErrPrivateTarget) {
			return finish("refused", err.Error())
		}
		return finish("failed", err.Error())
	}

	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	client := guard.NewClient(guard.ClientOptions{Domain: t.Domain, AllowPrivate: r.AllowPrivate})
	ck := &checks.Checker{Client: client, Domain: t.Domain, AllowPrivate: r.AllowPrivate, Delay: r.CheckDelay}
	if r.BaseURL != "" {
		ck.HTTPSBase, ck.HTTPBase = r.BaseURL, r.BaseURL
		if u, err := url.Parse(r.BaseURL); err == nil {
			ck.TLSAddr = u.Host
		}
	}
	issues, home, err := ck.Run(ctx)
	if err != nil {
		if errors.Is(err, guard.ErrPrivateTarget) || errors.Is(err, guard.ErrOffScope) {
			return finish("refused", err.Error())
		}
		return finish("failed", err.Error())
	}

	for _, is := range issues {
		ev := map[string]any{
			"check": is.Check, "category": is.Category, "url": is.URL, "detail": is.Detail,
			"summary": is.Description, "fix": is.Fix, "cvss": is.CVSS, "confidence": "observed",
		}
		if err := r.Store.InsertIssue(ctx, t.ScanID, is.Title, is.Severity, ev); err != nil {
			return finish("failed", "store issue: "+err.Error())
		}
	}

	techs := fingerprint.Detect(home.Header, home.Resp.Cookies(), home.Body)
	techs = append(techs, ck.DetectLibraries(ctx, home, 8)...)
	total := 0
	for _, tech := range techs {
		techID, err := r.Store.InsertTechnology(ctx, t.ScanID, tech)
		if err != nil {
			return finish("failed", "store technology: "+err.Error())
		}
		if tech.Version == "" {
			continue
		}
		affected, err := r.Store.AffectedFor(ctx, tech.Vendor, tech.Product)
		if err != nil {
			return finish("failed", "load CVEs: "+err.Error())
		}
		note := "Detected from a version banner. Linux distributions sometimes backport fixes without changing the version, so confirm before acting."
		if strings.HasPrefix(tech.Source, "script:") || tech.Source == "inline-script" {
			note = "Detected from a JavaScript library loaded by the page. Upgrade the library to the latest version."
		}
		for _, a := range affected {
			if !match.Matches(tech.Version, a) {
				continue
			}
			title := fmt.Sprintf("%s %s is affected by %s", tech.Product, tech.Version, a.CVEID)
			evidence := map[string]any{
				"vendor": tech.Vendor, "product": tech.Product, "version": tech.Version,
				"source": tech.Source, "url": home.URL,
				"cvss": a.CVSS, "in_cisa_kev": a.InKEV, "summary": a.Summary,
				"confidence": "version-match", "note": note,
			}
			if err := r.Store.InsertFinding(ctx, t.ScanID, techID, a.CVEID, title, strings.ToLower(a.Severity), evidence); err != nil {
				return finish("failed", "store finding: "+err.Error())
			}
			total++
		}
	}
	return finish("done", fmt.Sprintf("%d technologies, %d CVE findings, %d configuration issues", len(techs), total, len(issues)))
}
