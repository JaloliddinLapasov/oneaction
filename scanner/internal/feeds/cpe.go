// Package feeds downloads vulnerability data (NVD CVE API 2.0, CISA KEV)
// and stores it in the cves / cve_affected tables the scanner matches against.
package feeds

import "strings"

// CPE is the part of a CPE 2.3 formatted string the scanner needs.
type CPE struct {
	Part, Vendor, Product, Version string
}

// ParseCPE splits "cpe:2.3:a:apache:http_server:2.4.49:*:..." honouring
// backslash escapes (e.g. "joomla\!" or "a\:b").
func ParseCPE(s string) (CPE, bool) {
	var fields []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			cur.WriteByte(s[i])
			cur.WriteByte(s[i+1])
			i++
		case s[i] == ':':
			fields = append(fields, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(s[i])
		}
	}
	fields = append(fields, cur.String())
	if len(fields) < 6 || fields[0] != "cpe" || fields[1] != "2.3" {
		return CPE{}, false
	}
	return CPE{Part: fields[2], Vendor: fields[3], Product: fields[4], Version: fields[5]}, true
}
