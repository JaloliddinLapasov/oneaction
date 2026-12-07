package checks

import (
	"context"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"

	"github.com/oneaction/oneaction/scanner/internal/fingerprint"
	"github.com/oneaction/oneaction/scanner/internal/version"
)

// Front-end JavaScript libraries, mapped to their NVD CPE vendor/product so
// their versions go through the same CVE matching as server software.
type lib struct {
	vendor, product string
	// file name / CDN path patterns; group 1 is the version.
	url []*regexp.Regexp
	// version banners inside the file (first 4 KB).
	banner []*regexp.Regexp
}

const ver = `(\d+\.\d+(?:\.\d+)?)`

var libs = map[string]lib{
	"jquery": {"jquery", "jquery",
		[]*regexp.Regexp{regexp.MustCompile(`(?i)/jquery[-.@]` + ver + `(?:\.slim)?(?:\.min)?\.js`), regexp.MustCompile(`(?i)/jquery/` + ver + `/`), regexp.MustCompile(`(?i)/jquery@` + ver)},
		[]*regexp.Regexp{regexp.MustCompile(`jQuery (?:JavaScript Library )?v` + ver), regexp.MustCompile(`jQuery v@?` + ver)}},
	"jquery-ui": {"jqueryui", "jquery_ui",
		[]*regexp.Regexp{regexp.MustCompile(`(?i)/jquery-ui[-.@/]` + ver), regexp.MustCompile(`(?i)/jqueryui/` + ver + `/`)},
		[]*regexp.Regexp{regexp.MustCompile(`jQuery UI - v` + ver)}},
	"lodash": {"lodash", "lodash",
		[]*regexp.Regexp{regexp.MustCompile(`(?i)/lodash[-.@/]` + ver)},
		[]*regexp.Regexp{regexp.MustCompile(`(?i)lodash(?:\.com)?[^\n]{0,40}?(?:v|version\s*=?\s*['"]?)` + ver), regexp.MustCompile(`@license\s+Lodash\s+` + ver)}},
	"underscore": {"underscorejs", "underscore",
		[]*regexp.Regexp{regexp.MustCompile(`(?i)/underscore[-.@/]` + ver)},
		[]*regexp.Regexp{regexp.MustCompile(`Underscore\.js ` + ver)}},
	"bootstrap": {"getbootstrap", "bootstrap",
		[]*regexp.Regexp{regexp.MustCompile(`(?i)/bootstrap[-.@/]` + ver + `[^"']*\.js`), regexp.MustCompile(`(?i)/twitter-bootstrap/` + ver + `/`)},
		[]*regexp.Regexp{regexp.MustCompile(`Bootstrap v` + ver)}},
	"angularjs": {"angularjs", "angular.js",
		[]*regexp.Regexp{regexp.MustCompile(`(?i)/angular(?:js)?[-.@/]` + `(1\.\d+\.\d+)`)},
		[]*regexp.Regexp{regexp.MustCompile(`AngularJS v` + `(1\.\d+\.\d+)`)}},
	"moment": {"momentjs", "moment",
		[]*regexp.Regexp{regexp.MustCompile(`(?i)/moment[-.@/]` + ver)},
		[]*regexp.Regexp{regexp.MustCompile(`(?i)moment(?:\.js)?\s*:?\s*(?:version\s*:?\s*)?` + ver)}},
	"handlebars": {"handlebarsjs", "handlebars",
		[]*regexp.Regexp{regexp.MustCompile(`(?i)/handlebars[-.@/]` + ver)},
		[]*regexp.Regexp{regexp.MustCompile(`handlebars v` + ver)}},
	"dompurify": {"cure53", "dompurify",
		[]*regexp.Regexp{regexp.MustCompile(`(?i)/dompurify[-.@/]` + ver)},
		[]*regexp.Regexp{regexp.MustCompile(`DOMPurify ` + ver)}},
	"vue": {"vuejs", "vue.js",
		[]*regexp.Regexp{regexp.MustCompile(`(?i)/vue[-.@/]` + ver + `[^"']*\.js`)},
		[]*regexp.Regexp{regexp.MustCompile(`Vue\.js v` + ver)}},
}

// ScriptSources returns the absolute src URLs of <script> tags.
func ScriptSources(pageURL string, body []byte) []string {
	base, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	z := html.NewTokenizer(strings.NewReader(string(body)))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return out
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		t := z.Token()
		if t.Data != "script" {
			continue
		}
		for _, a := range t.Attr {
			if a.Key != "src" {
				continue
			}
			u, err := base.Parse(strings.TrimSpace(a.Val))
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
				continue
			}
			s := u.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
}

// DetectLibraries finds JS libraries and versions from script URLs and, for
// scripts on the verified domain only, from the first bytes of the file.
// At most maxFetch same-site scripts are downloaded.
func (c *Checker) DetectLibraries(ctx context.Context, home *Page, maxFetch int) []fingerprint.Tech {
	if home == nil {
		return nil
	}
	found := map[string]fingerprint.Tech{}
	add := func(name, v, source string) {
		l := libs[name]
		v = version.Normalize(v)
		if v == "" {
			return
		}
		if _, ok := found[name]; !ok {
			found[name] = fingerprint.Tech{Vendor: l.vendor, Product: l.product, Version: v, Source: source}
		}
	}
	fetched := 0
	for _, src := range ScriptSources(home.URL, home.Body) {
		hit := false
		for name, l := range libs {
			for _, re := range l.url {
				if m := re.FindStringSubmatch(src); m != nil {
					add(name, m[1], "script:"+trunc(src, 150))
					hit = true
				}
			}
		}
		u, _ := url.Parse(src)
		if hit || fetched >= maxFetch || u == nil || !c.inScope(u) {
			continue
		}
		fetched++
		body, ok := c.FetchScript(ctx, src)
		if !ok {
			continue
		}
		for name, l := range libs {
			for _, re := range l.banner {
				if m := re.FindSubmatch(body); m != nil {
					add(name, string(m[1]), "script:"+trunc(src, 150))
				}
			}
		}
	}
	// Inline scripts can carry banners too (bundled pages).
	for name, l := range libs {
		for _, re := range l.banner {
			if m := re.FindSubmatch(home.Body); m != nil {
				add(name, string(m[1]), "inline-script")
			}
		}
	}
	out := make([]fingerprint.Tech, 0, len(found))
	for _, t := range found {
		out = append(out, t)
	}
	return out
}
