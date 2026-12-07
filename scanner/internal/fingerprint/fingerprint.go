// Package fingerprint detects web technologies and their versions from a
// single, ordinary HTTP response (headers, cookies, HTML generator tags).
// It is passive: it never sends attack payloads.
package fingerprint

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/oneaction/oneaction/scanner/internal/version"
)

type Tech struct {
	Vendor  string
	Product string
	Version string // normalised; empty when unknown
	Source  string // where it was seen, e.g. "header:Server"
}

func (t Tech) Key() string { return t.Vendor + "/" + t.Product }

// known maps a lowercase banner name to NVD CPE vendor/product.
var known = map[string][2]string{
	"nginx":                   {"f5", "nginx"},
	"apache":                  {"apache", "http_server"},
	"microsoft-iis":           {"microsoft", "internet_information_services"},
	"litespeed":               {"litespeedtech", "litespeed_web_server"},
	"openresty":               {"openresty", "openresty"},
	"jetty":                   {"eclipse", "jetty"},
	"lighttpd":                {"lighttpd", "lighttpd"},
	"caddy":                   {"caddyserver", "caddy"},
	"openssl":                 {"openssl", "openssl"},
	"php":                     {"php", "php"},
	"gunicorn":                {"gunicorn", "gunicorn"},
	"express":                 {"expressjs", "express"},
	"next.js":                 {"vercel", "next.js"},
	"asp.net":                 {"microsoft", "asp.net"},
	"wordpress":               {"wordpress", "wordpress"},
	"drupal":                  {"drupal", "drupal"},
	"joomla!":                 {"joomla", "joomla\\!"},
	"tomcat":                  {"apache", "tomcat"},
	"apache-coyote":           {"apache", "tomcat"},
	"kestrel":                 {"microsoft", "kestrel"},
	"envoy":                   {"envoyproxy", "envoy"},
	"cloudflare":              {"cloudflare", "cloudflare"},
	"ghost":                   {"ghost", "ghost"},
	"hugo":                    {"gohugo", "hugo"},
	"typo3 cms":               {"typo3", "typo3"},
	"mediawiki":               {"mediawiki", "mediawiki"},
	"shopify":                 {"shopify", "shopify"},
	"squarespace":             {"squarespace", "squarespace"},
	"wix.com website builder": {"wix", "wix"},
}

var cookieHints = map[string][2]string{
	"phpsessid":         {"php", "php"},
	"jsessionid":        {"java", "servlet"},
	"laravel_session":   {"laravel", "laravel"},
	"asp.net_sessionid": {"microsoft", "asp.net"},
	"ci_session":        {"codeigniter", "codeigniter"},
}

var (
	// "nginx/1.18.0", "Apache/2.4.41", "OpenSSL/1.1.1f"
	bannerToken = regexp.MustCompile(`([A-Za-z][A-Za-z0-9._!-]*)(?:/([0-9][0-9A-Za-z._+-]*))?`)
	metaGen     = regexp.MustCompile(`(?is)<meta[^>]+name=["']generator["'][^>]*content=["']([^"']+)["']|<meta[^>]+content=["']([^"']+)["'][^>]*name=["']generator["']`)
	genWithVer  = regexp.MustCompile(`^(.*?)[\s/]+v?(\d+(?:\.\d+)*[a-z]?)\b`)
)

// Detect inspects a response. body should be the first few hundred KB at most.
func Detect(h http.Header, cookies []*http.Cookie, body []byte) []Tech {
	found := map[string]Tech{}
	add := func(t Tech) {
		if t.Vendor == "" {
			return
		}
		cur, ok := found[t.Key()]
		if !ok || (cur.Version == "" && t.Version != "") {
			found[t.Key()] = t
		}
	}

	for _, name := range []string{"Server", "X-Powered-By"} {
		for _, v := range h.Values(name) {
			for _, t := range parseBanner(v, "header:"+name) {
				add(t)
			}
		}
	}
	if v := h.Get("X-AspNet-Version"); v != "" {
		add(Tech{"microsoft", "asp.net", version.Normalize(v), "header:X-AspNet-Version"})
	}
	if v := h.Get("X-Generator"); v != "" {
		add(parseGenerator(v, "header:X-Generator"))
	}
	for _, c := range cookies {
		if vp, ok := cookieHints[strings.ToLower(c.Name)]; ok {
			add(Tech{vp[0], vp[1], "", "cookie:" + c.Name})
		}
	}
	for _, m := range metaGen.FindAllSubmatch(body, 5) {
		content := string(m[1])
		if content == "" {
			content = string(m[2])
		}
		add(parseGenerator(content, "html:meta-generator"))
	}

	out := make([]Tech, 0, len(found))
	for _, t := range found {
		out = append(out, t)
	}
	return out
}

func parseBanner(v, source string) []Tech {
	var out []Tech
	for _, m := range bannerToken.FindAllStringSubmatch(v, -1) {
		name := strings.ToLower(m[1])
		vp, ok := known[name]
		if !ok {
			continue
		}
		out = append(out, Tech{vp[0], vp[1], version.Normalize(m[2]), source})
	}
	return out
}

// parseGenerator handles "WordPress 6.4.2", "Drupal 10 (https://www.drupal.org)", "Joomla! - Open Source ...".
func parseGenerator(v, source string) Tech {
	v = strings.TrimSpace(v)
	name, ver := v, ""
	if m := genWithVer.FindStringSubmatch(v); m != nil {
		name, ver = m[1], m[2]
	}
	name = strings.ToLower(strings.TrimSpace(strings.SplitN(name, " - ", 2)[0]))
	if vp, ok := known[name]; ok {
		return Tech{vp[0], vp[1], version.Normalize(ver), source}
	}
	if first := strings.Fields(name); len(first) > 0 {
		if vp, ok := known[first[0]]; ok {
			return Tech{vp[0], vp[1], version.Normalize(ver), source}
		}
	}
	return Tech{}
}
