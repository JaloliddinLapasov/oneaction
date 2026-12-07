// Package version compares software version strings such as
// "1.18.0", "2.4.49", "1.1.1k", "8.1.2-rc1".
package version

import (
	"regexp"
	"strconv"
	"strings"
)

var leading = regexp.MustCompile(`^\d+(\.\d+)*[a-z]?`)

// Normalize trims distribution suffixes: "7.4.3-4ubuntu2" -> "7.4.3", "1.1.1f" stays.
func Normalize(v string) string {
	v = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "v")
	return leading.FindString(v)
}

type part struct {
	num   int
	alpha string
	isNum bool
}

func split(v string) []part {
	var out []part
	for _, seg := range strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' || r == '_' || r == '+' }) {
		i := 0
		for i < len(seg) {
			j := i
			if seg[i] >= '0' && seg[i] <= '9' {
				for j < len(seg) && seg[j] >= '0' && seg[j] <= '9' {
					j++
				}
				n, _ := strconv.Atoi(seg[i:j])
				out = append(out, part{num: n, isNum: true})
			} else {
				for j < len(seg) && !(seg[j] >= '0' && seg[j] <= '9') {
					j++
				}
				out = append(out, part{alpha: seg[i:j]})
			}
			i = j
		}
	}
	return out
}

// Compare returns -1, 0 or 1. Numeric parts compare numerically, letters
// lexically; a missing trailing part sorts first ("1.1.1" < "1.1.1a").
func Compare(a, b string) int {
	pa, pb := split(strings.ToLower(a)), split(strings.ToLower(b))
	for i := 0; i < len(pa) || i < len(pb); i++ {
		if i >= len(pa) {
			return -1
		}
		if i >= len(pb) {
			return 1
		}
		x, y := pa[i], pb[i]
		switch {
		case x.isNum && y.isNum:
			if x.num != y.num {
				if x.num < y.num {
					return -1
				}
				return 1
			}
		case !x.isNum && !y.isNum:
			if c := strings.Compare(x.alpha, y.alpha); c != 0 {
				return c
			}
		case x.isNum: // number beats letters
			return 1
		default:
			return -1
		}
	}
	return 0
}
