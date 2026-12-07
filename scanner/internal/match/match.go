// Package match decides whether a detected version falls in a CVE's affected range.
package match

import "github.com/oneaction/oneaction/scanner/internal/version"

type Affected struct {
	CVEID          string
	Severity       string
	CVSS           *float64
	Summary        string
	InKEV          bool
	Exact          string
	StartIncluding string
	StartExcluding string
	EndIncluding   string
	EndExcluding   string
}

// Matches follows NVD CPE-match semantics. A detected version of "" never
// matches: without a version we cannot claim a vulnerability.
func Matches(v string, a Affected) bool {
	v = version.Normalize(v)
	if v == "" {
		return false
	}
	if a.Exact != "" && a.Exact != "*" && a.Exact != "-" {
		return version.Compare(v, a.Exact) == 0
	}
	bounded := false
	if a.StartIncluding != "" {
		bounded = true
		if version.Compare(v, a.StartIncluding) < 0 {
			return false
		}
	}
	if a.StartExcluding != "" {
		bounded = true
		if version.Compare(v, a.StartExcluding) <= 0 {
			return false
		}
	}
	if a.EndIncluding != "" {
		bounded = true
		if version.Compare(v, a.EndIncluding) > 0 {
			return false
		}
	}
	if a.EndExcluding != "" {
		bounded = true
		if version.Compare(v, a.EndExcluding) >= 0 {
			return false
		}
	}
	// An unbounded "all versions" entry is too broad to report from a banner.
	return bounded
}
