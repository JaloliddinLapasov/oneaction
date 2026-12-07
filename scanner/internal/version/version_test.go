package version

import "testing"

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.18.0", "1.18.0", 0},
		{"1.18.0", "1.20.1", -1},
		{"2.4.49", "2.4.5", 1},
		{"1.1.1", "1.1.1k", -1},
		{"1.1.1f", "1.1.1k", -1},
		{"10.0", "9.9.9", 1},
		{"1.2", "1.2.0", -1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"7.4.3-4ubuntu2.19": "7.4.3",
		"1.1.1f":            "1.1.1f",
		"v2.0":              "2.0",
		"(Ubuntu)":          "",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q)=%q want %q", in, got, want)
		}
	}
}
