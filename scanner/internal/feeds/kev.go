package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Official CISA feed. A GitHub mirror (cisagov/kev-data) can be set via KEV_URL.
const DefaultKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

type KEVEntry struct {
	CVEID     string
	DateAdded *time.Time
}

func FetchKEV(ctx context.Context, client *http.Client, u string) (catalogVersion string, entries []KEVEntry, err error) {
	if u == "" {
		u = DefaultKEVURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return "", nil, fmt.Errorf("kev status %d: %s", resp.StatusCode, body)
	}
	var doc struct {
		CatalogVersion  string `json:"catalogVersion"`
		Vulnerabilities []struct {
			CVEID     string `json:"cveID"`
			DateAdded string `json:"dateAdded"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return "", nil, fmt.Errorf("kev decode: %w", err)
	}
	if len(doc.Vulnerabilities) == 0 {
		return "", nil, fmt.Errorf("kev feed is empty")
	}
	for _, v := range doc.Vulnerabilities {
		entries = append(entries, KEVEntry{CVEID: v.CVEID, DateAdded: parseNVDTime(v.DateAdded)})
	}
	return doc.CatalogVersion, entries, nil
}
