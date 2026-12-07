package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultNVDURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	nvdPageSize   = 2000
	nvdMaxWindow  = 120 * 24 * time.Hour // API limit for lastMod date ranges
	nvdTimeLayout = "2006-01-02T15:04:05.000"
)

// Record is one CVE, normalised for storage.
type Record struct {
	ID         string
	Summary    string
	CVSS       *float64
	Severity   string
	Status     string
	Published  *time.Time
	Modified   *time.Time
	KEVAdded   *time.Time
	Affected   []Affected
	RawConfigs json.RawMessage
}

func (r Record) Rejected() bool { return strings.EqualFold(r.Status, "Rejected") }

// Affected is one vulnerable application CPE with its version bounds.
type Affected struct {
	Vendor, Product                                            string
	Exact                                                      string
	StartIncluding, StartExcluding, EndIncluding, EndExcluding string
}

// ---- wire format (subset of the NVD 2.0 schema) ----

type nvdPage struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID             string `json:"id"`
	Published      string `json:"published"`
	LastModified   string `json:"lastModified"`
	VulnStatus     string `json:"vulnStatus"`
	CisaExploitAdd string `json:"cisaExploitAdd"`
	Descriptions   []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics        map[string][]nvdMetric `json:"metrics"`
	Configurations json.RawMessage        `json:"configurations"`
}

type nvdMetric struct {
	Type         string `json:"type"`
	BaseSeverity string `json:"baseSeverity"` // CVSS v2 keeps it here
	CvssData     struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

type nvdConfig struct {
	Nodes []struct {
		CpeMatch []struct {
			Vulnerable            bool   `json:"vulnerable"`
			Criteria              string `json:"criteria"`
			VersionStartIncluding string `json:"versionStartIncluding"`
			VersionStartExcluding string `json:"versionStartExcluding"`
			VersionEndIncluding   string `json:"versionEndIncluding"`
			VersionEndExcluding   string `json:"versionEndExcluding"`
		} `json:"cpeMatch"`
	} `json:"nodes"`
}

func parseNVDTime(s string) *time.Time {
	for _, l := range []string{nvdTimeLayout, "2006-01-02T15:04:05", time.RFC3339Nano, "2006-01-02"} {
		if t, err := time.Parse(l, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

func toRecord(c nvdCVE) Record {
	r := Record{
		ID:         c.ID,
		Status:     c.VulnStatus,
		Published:  parseNVDTime(c.Published),
		Modified:   parseNVDTime(c.LastModified),
		RawConfigs: c.Configurations,
	}
	if c.CisaExploitAdd != "" {
		r.KEVAdded = parseNVDTime(c.CisaExploitAdd)
	}
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			r.Summary = d.Value
			break
		}
	}
	// Prefer the newest CVSS version, and the NVD ("Primary") score within it.
	for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		ms := c.Metrics[key]
		if len(ms) == 0 {
			continue
		}
		m := ms[0]
		for _, x := range ms {
			if x.Type == "Primary" {
				m = x
				break
			}
		}
		score := m.CvssData.BaseScore
		r.CVSS = &score
		r.Severity = m.CvssData.BaseSeverity
		if r.Severity == "" {
			r.Severity = m.BaseSeverity
		}
		break
	}
	if r.Severity == "" {
		r.Severity = "UNKNOWN"
	}
	if len(r.RawConfigs) == 0 {
		r.RawConfigs = json.RawMessage("[]")
	}

	var cfgs []nvdConfig
	_ = json.Unmarshal(c.Configurations, &cfgs)
	seen := map[Affected]bool{}
	for _, cfg := range cfgs {
		for _, n := range cfg.Nodes {
			for _, m := range n.CpeMatch {
				if !m.Vulnerable {
					continue // platform context (e.g. "running on Windows"), not the vulnerable product
				}
				cpe, ok := ParseCPE(m.Criteria)
				if !ok || cpe.Part != "a" { // the scanner fingerprints applications only
					continue
				}
				a := Affected{
					Vendor: cpe.Vendor, Product: cpe.Product,
					StartIncluding: m.VersionStartIncluding, StartExcluding: m.VersionStartExcluding,
					EndIncluding: m.VersionEndIncluding, EndExcluding: m.VersionEndExcluding,
				}
				if cpe.Version != "*" && cpe.Version != "-" {
					a.Exact = strings.ReplaceAll(cpe.Version, `\`, "")
				}
				if !seen[a] {
					seen[a] = true
					r.Affected = append(r.Affected, a)
				}
			}
		}
	}
	return r
}

// NVDClient pages through the CVE API, respecting its rate limits.
type NVDClient struct {
	BaseURL string
	APIKey  string
	HTTP    *http.Client
	// Delay between requests. NVD allows 5 req/30s without a key and 50 with one.
	Delay time.Duration
	// First wait after a throttled/failed request; doubles on each retry.
	RetryBackoff time.Duration
	Log          func(format string, args ...any)
}

func NewNVDClient(baseURL, apiKey string) *NVDClient {
	if baseURL == "" {
		baseURL = DefaultNVDURL
	}
	delay := 6500 * time.Millisecond
	if apiKey != "" {
		delay = 700 * time.Millisecond
	}
	return &NVDClient{BaseURL: baseURL, APIKey: apiKey, HTTP: &http.Client{Timeout: 2 * time.Minute}, Delay: delay, RetryBackoff: 10 * time.Second, Log: func(string, ...any) {}}
}

// Window is a lastModified range; a zero Start means "everything" (initial full sync).
type Window struct{ Start, End time.Time }

// Windows splits [from, to] into ranges the API accepts.
func Windows(from, to time.Time) []Window {
	if from.IsZero() {
		return []Window{{}}
	}
	var out []Window
	for s := from; s.Before(to); s = s.Add(nvdMaxWindow) {
		e := s.Add(nvdMaxWindow)
		if e.After(to) {
			e = to
		}
		out = append(out, Window{s, e})
	}
	return out
}

func fmtNVD(t time.Time) string { return t.UTC().Format(nvdTimeLayout) + "+00:00" }

// Fetch calls fn with every page of records in the window.
func (c *NVDClient) Fetch(ctx context.Context, w Window, fn func([]Record) error) error {
	for start, first := 0, true; ; first = false {
		if !first {
			if err := sleep(ctx, c.Delay); err != nil {
				return err
			}
		}
		q := url.Values{}
		q.Set("resultsPerPage", strconv.Itoa(nvdPageSize))
		q.Set("startIndex", strconv.Itoa(start))
		if !w.Start.IsZero() {
			q.Set("lastModStartDate", fmtNVD(w.Start))
			q.Set("lastModEndDate", fmtNVD(w.End))
		}
		page, err := c.getPage(ctx, c.BaseURL+"?"+q.Encode())
		if err != nil {
			return err
		}
		recs := make([]Record, 0, len(page.Vulnerabilities))
		for _, v := range page.Vulnerabilities {
			recs = append(recs, toRecord(v.CVE))
		}
		if err := fn(recs); err != nil {
			return err
		}
		start += len(page.Vulnerabilities)
		c.Log("nvd: %d/%d", start, page.TotalResults)
		if len(page.Vulnerabilities) == 0 || start >= page.TotalResults {
			return nil
		}
	}
}

func (c *NVDClient) getPage(ctx context.Context, u string) (*nvdPage, error) {
	backoff := c.RetryBackoff
	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		if attempt > 0 {
			c.Log("nvd: retry %d after %v (%v)", attempt, backoff, lastErr)
			if err := sleep(ctx, backoff); err != nil {
				return nil, err
			}
			backoff *= 2
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		if c.APIKey != "" {
			req.Header.Set("apiKey", c.APIKey)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		// NVD answers 403/429/503 when throttled.
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("nvd status %d", resp.StatusCode)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("nvd status %d: %s", resp.StatusCode, truncate(body, 200))
		}
		var p nvdPage
		if err := json.Unmarshal(body, &p); err != nil {
			return nil, fmt.Errorf("nvd decode: %w", err)
		}
		return &p, nil
	}
	return nil, lastErr
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func truncate(b []byte, n int) string {
	if len(b) > n {
		return string(b[:n]) + "..."
	}
	return string(b)
}

// FetchByID loads a single CVE (used to fill KEV entries NVD has not sent yet).
func (c *NVDClient) FetchByID(ctx context.Context, id string) (*Record, error) {
	page, err := c.getPage(ctx, c.BaseURL+"?"+url.Values{"cveId": {id}}.Encode())
	if err != nil {
		return nil, err
	}
	if len(page.Vulnerabilities) == 0 {
		return nil, nil
	}
	r := toRecord(page.Vulnerabilities[0].CVE)
	return &r, nil
}
