package secinv

import (
	"strconv"
	"strings"
)

// Versions of findings, files and products are compared by their numbers. Scans write four parts ("9.0.12.0"),
// folders and products often three ("9.0.12"); missing parts count as 0.

const maxVersionParts = 6

// numericVersion reads the dot-separated numbers of a version. A single letter after the last number counts as one
// more part by its place in the alphabet, as OpenSSL 1.x names its releases ("1.1.1w" is 1.1.1.23). What follows a
// "-", "+" or a space (a prerelease, a build, a word) is left out. false: there is no number to compare.
func numericVersion(s string) ([]int, bool) {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "-+ "); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if s == "" || len(parts) > maxVersionParts {
		return nil, false
	}
	out := make([]int, 0, len(parts)+1)
	for i, p := range parts {
		letter := 0
		if n := len(p); i == len(parts)-1 && n > 1 && p[n-1] >= 'a' && p[n-1] <= 'z' {
			letter = int(p[n-1]-'a') + 1
			p = p[:n-1]
		}
		if p == "" || len(p) > 9 || strings.Trim(p, "0123456789") != "" {
			return nil, false
		}
		v, _ := strconv.Atoi(p)
		out = append(out, v)
		if letter > 0 {
			out = append(out, letter)
		}
	}
	return out, true
}

// compareVersions returns -1, 0 or 1 as a is older than, the same as or newer than b; ok is false when either has no
// number to compare.
func compareVersions(a, b string) (cmp int, ok bool) {
	x, okA := numericVersion(a)
	y, okB := numericVersion(b)
	if !okA || !okB {
		return 0, false
	}
	for i := 0; i < max(len(x), len(y)); i++ {
		var p, q int
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		switch {
		case p < q:
			return -1, true
		case p > q:
			return 1, true
		}
	}
	return 0, true
}
