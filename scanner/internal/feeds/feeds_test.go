package feeds

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseCPE(t *testing.T) {
	c, ok := ParseCPE("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
	if !ok || c.Part != "a" || c.Vendor != "apache" || c.Product != "http_server" || c.Version != "2.4.49" {
		t.Fatalf("%+v", c)
	}
	c, ok = ParseCPE(`cpe:2.3:a:joomla:joomla\!:4.0.0:*:*:*:*:*:*:*`)
	if !ok || c.Product != `joomla\!` {
		t.Fatalf("escape: %+v", c)
	}
	if _, ok := ParseCPE("not-a-cpe"); ok {
		t.Fatal("garbage accepted")
	}
}

func loadFixture(t *testing.T) nvdPage {
	t.Helper()
	b, err := os.ReadFile("testdata/nvd_page.json")
	if err != nil {
		t.Fatal(err)
	}
	var p nvdPage
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestToRecordRealNVDData(t *testing.T) {
	recs := map[string]Record{}
	for _, v := range loadFixture(t).Vulnerabilities {
		recs[v.CVE.ID] = toRecord(v.CVE)
	}

	r := recs["CVE-2021-41773"]
	if r.KEVAdded == nil || r.CVSS == nil || r.Severity == "" || r.Summary == "" {
		t.Fatalf("41773 metadata: %+v", r)
	}
	foundApache := false
	for _, a := range r.Affected {
		if a.Vendor == "fedoraproject" {
			t.Fatal("OS (part o) entries must be skipped")
		}
		if a.Vendor == "apache" && a.Product == "http_server" && a.Exact == "2.4.49" {
			foundApache = true
		}
	}
	if !foundApache {
		t.Fatalf("apache 2.4.49 not extracted: %+v", r.Affected)
	}

	n := recs["CVE-2021-23017"]
	ok := false
	for _, a := range n.Affected {
		if a.Vendor == "f5" && a.Product == "nginx" && a.StartIncluding == "0.6.18" && a.EndExcluding == "1.20.1" {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("nginx range not extracted: %+v", n.Affected)
	}
}

func TestWindows(t *testing.T) {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(300 * 24 * time.Hour)
	ws := Windows(from, to)
	if len(ws) != 3 || !ws[0].Start.Equal(from) || !ws[2].End.Equal(to) {
		t.Fatalf("%+v", ws)
	}
	for _, w := range ws {
		if w.End.Sub(w.Start) > nvdMaxWindow {
			t.Fatal("window too large")
		}
	}
	if w := Windows(time.Time{}, to); len(w) != 1 || !w[0].Start.IsZero() {
		t.Fatal("zero start must mean full sync")
	}
}

func TestFetchPagingAndThrottleRetry(t *testing.T) {
	page := loadFixture(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusTooManyRequests) // first call throttled
			return
		}
		if r.Header.Get("apiKey") != "k" {
			t.Errorf("apiKey header missing")
		}
		// Serve the 3 fixture CVEs one per page.
		start := 0
		_, _ = fmtSscan(r.URL.Query().Get("startIndex"), &start)
		p := nvdPage{TotalResults: len(page.Vulnerabilities), StartIndex: start}
		if start < len(page.Vulnerabilities) {
			p.Vulnerabilities = page.Vulnerabilities[start : start+1]
		}
		_ = json.NewEncoder(w).Encode(p)
	}))
	defer srv.Close()

	c := NewNVDClient(srv.URL, "k")
	c.Delay = 0
	c.RetryBackoff = 10 * time.Millisecond
	got := 0
	err := c.Fetch(context.Background(), Window{}, func(rs []Record) error { got += len(rs); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if got != 3 {
		t.Fatalf("got %d records", got)
	}
}
