package fingerprint

import (
	"net/http"
	"testing"
)

func find(ts []Tech, product string) (Tech, bool) {
	for _, t := range ts {
		if t.Product == product {
			return t, true
		}
	}
	return Tech{}, false
}

func TestDetect(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "Apache/2.4.49 (Unix) OpenSSL/1.1.1f PHP/7.4.3-4ubuntu2.19")
	h.Set("X-Powered-By", "PHP/7.4.3")
	body := []byte(`<html><head><meta name="generator" content="WordPress 6.4.2" /></head></html>`)
	cookies := []*http.Cookie{{Name: "PHPSESSID", Value: "x"}}

	ts := Detect(h, cookies, body)
	want := map[string]string{"http_server": "2.4.49", "openssl": "1.1.1f", "php": "7.4.3", "wordpress": "6.4.2"}
	for p, v := range want {
		got, ok := find(ts, p)
		if !ok || got.Version != v {
			t.Errorf("%s: got %+v, want version %s", p, got, v)
		}
	}
}

func TestDetectNginxNoVersion(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "nginx")
	ts := Detect(h, nil, nil)
	got, ok := find(ts, "nginx")
	if !ok || got.Version != "" || got.Vendor != "f5" {
		t.Fatalf("got %+v", ts)
	}
}

func TestDetectDrupalGenerator(t *testing.T) {
	h := http.Header{}
	h.Set("X-Generator", "Drupal 10 (https://www.drupal.org)")
	got, ok := find(Detect(h, nil, nil), "drupal")
	if !ok || got.Version != "10" {
		t.Fatalf("got %+v", got)
	}
}
