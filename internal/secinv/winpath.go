package secinv

import (
	"strings"
	"unicode"
)

// Windows paths, handled the same on every system the code runs on. Windows compares them without regard to case.

// cleanPath turns "/" into "\", drops white space around it, doubled separators and a trailing separator (but keeps
// the one of a drive root, "C:\").
func cleanPath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "/", `\`))
	unc := strings.HasPrefix(p, `\\`)
	for strings.Contains(p, `\\`) {
		p = strings.ReplaceAll(p, `\\`, `\`)
	}
	if unc {
		p = `\` + p
	}
	if len(p) > 3 || len(p) == 3 && p[1] != ':' {
		p = strings.TrimRight(p, `\`)
	}
	if len(p) == 2 && p[1] == ':' {
		p += `\`
	}
	return p
}

// joinPath puts names below dir.
func joinPath(dir string, names ...string) string {
	out := cleanPath(dir)
	for _, n := range names {
		out = strings.TrimRight(out, `\`) + `\` + strings.Trim(n, `\`)
	}
	return out
}

// dirOf is the folder of a path ("" for a drive root or a name without folder).
func dirOf(p string) string {
	p = cleanPath(p)
	i := strings.LastIndex(p, `\`)
	switch {
	case i < 0, isDriveRoot(p):
		return ""
	case i == 2 && p[1] == ':':
		return p[:3]
	}
	return p[:i]
}

// baseOf is the last name of a path.
func baseOf(p string) string {
	p = cleanPath(p)
	return p[strings.LastIndex(p, `\`)+1:]
}

// under reports whether p is dir or lies below it.
func under(p, dir string) bool {
	p, dir = strings.ToLower(cleanPath(p)), strings.ToLower(cleanPath(dir))
	if p == "" || dir == "" {
		return false
	}
	return p == dir || strings.HasPrefix(p, strings.TrimRight(dir, `\`)+`\`)
}

// samePath compares two paths as Windows does.
func samePath(a, b string) bool { return strings.EqualFold(cleanPath(a), cleanPath(b)) }

// pathKey is the form a path is remembered by.
func pathKey(p string) string { return strings.ToLower(cleanPath(p)) }

// isDriveRoot: "C:\".
func isDriveRoot(p string) bool {
	p = cleanPath(p)
	return len(p) == 3 && p[1] == ':' && p[2] == '\\'
}

// localPath reports whether p is an absolute path on a drive letter that names a file and nothing else: no UNC or
// device path (\\server\share, \\?\, \\.\), no ".." and no stream (":" after the drive), no wildcard and no control
// character, and no name Windows would turn into another (see plainName). Only such a path from a findings list is
// ever opened, and then only to read its metadata (ADR-0216).
func localPath(p string) bool {
	if len(p) < 4 || len(p) > MaxPathLen || !isLetter(p[0]) || p[1] != ':' || p[2] != '\\' {
		return false
	}
	if strings.ContainsAny(p[2:], `:*?"<>|`) || strings.ContainsFunc(p, unicode.IsControl) {
		return false
	}
	for _, part := range strings.Split(p[3:], `\`) {
		if part == ".." || part == "." || !plainName(part) {
			return false
		}
	}
	return true
}

// plainName reports whether Windows takes a name in a path as it is. It does not for a device name - CON, PRN, AUX,
// NUL, COM0-9, LPT0-9, CONIN$, CONOUT$, also with an extension or trailing spaces, in any folder: "C:\x\COM1.dll"
// opens the serial port - nor for a name ending in a dot or a space, which Windows drops ("C:\Windows.\x" is in
// C:\Windows).
func plainName(name string) bool {
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return false
	}
	base, _, _ := strings.Cut(name, ".")
	base = strings.ToUpper(strings.TrimRight(base, " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return false
	}
	if strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT") {
		switch base[3:] {
		case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
			return false
		}
	}
	return true
}

// LocalPath reports whether p is an absolute path on a drive letter, without "..", a stream or a wildcard; the
// command line takes such folders as roots.
func LocalPath(p string) bool { return localPath(cleanPath(p)) }

func isLetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }

// expandPercent replaces %NAME% with lookup(NAME), as Windows expands REG_EXPAND_SZ values and command lines. A name
// lookup does not know stays as it is.
func expandPercent(s string, lookup func(string) string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '%')
		if i < 0 {
			break
		}
		j := strings.IndexByte(s[i+1:], '%')
		if j < 0 {
			break
		}
		name := s[i+1 : i+1+j]
		if v := lookup(name); name != "" && v != "" {
			b.WriteString(s[:i])
			b.WriteString(v)
			s = s[i+2+j:]
			continue
		}
		b.WriteString(s[:i+1])
		s = s[i+1:]
	}
	b.WriteString(s)
	return b.String()
}
