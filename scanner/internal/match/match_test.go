package match

import "testing"

func TestMatches(t *testing.T) {
	cve41773 := Affected{CVEID: "CVE-2021-41773", Exact: "2.4.49"}
	if !Matches("2.4.49", cve41773) || Matches("2.4.50", cve41773) {
		t.Fatal("exact version match wrong")
	}
	rng := Affected{StartIncluding: "1.0.0", EndExcluding: "1.25.3"}
	for v, want := range map[string]bool{"0.9": false, "1.0.0": true, "1.18.0": true, "1.25.3": false, "1.26.0": false, "": false} {
		if got := Matches(v, rng); got != want {
			t.Errorf("Matches(%q)=%v want %v", v, got, want)
		}
	}
	if Matches("1.0", Affected{}) {
		t.Error("unbounded range must not match")
	}
	if !Matches("1.1.1f", Affected{EndExcluding: "1.1.1k"}) {
		t.Error("openssl letter versions")
	}
}
