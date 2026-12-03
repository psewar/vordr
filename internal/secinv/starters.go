package secinv

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"unicode/utf16"
)

// Starters: what starts applications on the host - IIS sites, services and scheduled tasks. An application in the
// folder of a starter runs; one without is often an old deployment.

// Starter is one site, service or task with the folder of what it starts.
type Starter struct {
	Kind string // iis, service, task
	Name string
	Pool string // IIS only
	Dir  string
}

// Label names the starter in the report.
func (s Starter) Label() string {
	switch s.Kind {
	case "iis":
		return "iis " + s.Name + " (pool " + s.Pool + ")"
	case "service":
		return "service " + s.Name
	}
	return "task " + s.Name
}

// maxTaskBytes bounds one task definition; real ones have a few kilobytes.
const maxTaskBytes = 1 << 20

// iisStarters reads applicationHost.config: every virtual directory of every application of every site.
func iisStarters(raw []byte, expand func(string) string) ([]Starter, error) {
	var cfg struct {
		Sites struct {
			Defaults struct {
				Pool string `xml:"applicationPool,attr"`
			} `xml:"applicationDefaults"`
			Site []struct {
				Name string `xml:"name,attr"`
				Apps []struct {
					Path string `xml:"path,attr"`
					Pool string `xml:"applicationPool,attr"`
					Dirs []struct {
						Physical string `xml:"physicalPath,attr"`
					} `xml:"virtualDirectory"`
				} `xml:"application"`
			} `xml:"site"`
		} `xml:"system.applicationHost>sites"`
	}
	dec := xml.NewDecoder(bytes.NewReader(decodeText(raw)))
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil } // decodeText made it UTF-8
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	pool := cfg.Sites.Defaults.Pool
	if pool == "" {
		pool = "DefaultAppPool"
	}
	var out []Starter
	for _, site := range cfg.Sites.Site {
		for _, app := range site.Apps {
			p := app.Pool
			if p == "" {
				p = pool
			}
			for _, d := range app.Dirs {
				out = append(out, Starter{Kind: "iis", Name: site.Name + app.Path, Pool: p,
					Dir: cleanPath(expand(d.Physical))})
			}
		}
	}
	return out, nil
}

var exeLine = regexp.MustCompile(`(?i)^(.+?\.exe)(\s.*)?$`)
var dllArg = regexp.MustCompile(`(?i)"?([^"]+?\.dll)"?`)

// splitCommandLine: the program of a command line and, for "dotnet app.dll", the application's dll. ok is false when
// no program can be told.
func splitCommandLine(line string, expand func(string) string) (exe, dll string, ok bool) {
	text := strings.TrimSpace(expand(strings.TrimSpace(line)))
	var rest string
	switch {
	case strings.HasPrefix(text, `"`):
		end := strings.Index(text[1:], `"`)
		if end < 0 {
			return "", "", false
		}
		exe, rest = text[1:1+end], text[2+end:]
	default:
		m := exeLine.FindStringSubmatch(text)
		if m == nil {
			return "", "", false
		}
		exe, rest = m[1], m[2]
	}
	if strings.EqualFold(baseOf(exe), "dotnet.exe") {
		if m := dllArg.FindStringSubmatch(rest); m != nil {
			dll = strings.TrimSpace(m[1])
		}
	}
	return exe, dll, true
}

// commandDir: the folder of what a command line starts (the dll for "dotnet app.dll").
func commandDir(exe, dll string) string {
	if dll != "" {
		return dirOf(dll)
	}
	return dirOf(exe)
}

// taskStarters reads the scheduled tasks' definitions below tasksDir, as the task scheduler keeps them, leaving out
// Windows' own (the folder Microsoft). unreadable: the folder is there but could not be read (without
// administrator rights).
func taskStarters(sys System, tasksDir string, expand func(string) string) (out []Starter, unreadable bool) {
	if _, err := sys.ReadDir(tasksDir); err != nil {
		return nil, !errors.Is(err, fs.ErrNotExist)
	}
	stack := []string{tasksDir}
	for len(stack) > 0 {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		entries, err := sys.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			path := joinPath(dir, e.Name)
			switch {
			case e.Reparse:
			case e.Dir && samePath(path, joinPath(tasksDir, "Microsoft")):
			case e.Dir:
				stack = append(stack, path)
			default:
				name := `\` + strings.TrimPrefix(path[len(cleanPath(tasksDir)):], `\`)
				for _, d := range taskDirs(sys, path, expand) {
					out = append(out, Starter{Kind: "task", Name: name, Dir: d})
				}
			}
		}
	}
	return out, false
}

// taskDirs: the folders of the programs a task definition starts.
func taskDirs(sys System, path string, expand func(string) string) []string {
	f, err := sys.Open(path)
	if err != nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxTaskBytes+1))
	f.Close()
	if err != nil || len(raw) > maxTaskBytes {
		return nil
	}
	var task struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Actions>Exec"`
	}
	dec := xml.NewDecoder(bytes.NewReader(decodeText(raw)))
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if dec.Decode(&task) != nil {
		return nil
	}
	var dirs []string
	for _, x := range task.Exec {
		cmd := strings.Trim(strings.TrimSpace(x.Command), `"`)
		if cmd == "" {
			continue
		}
		if exe, dll, ok := splitCommandLine(`"`+cmd+`" `+x.Arguments, expand); ok {
			dirs = append(dirs, commandDir(exe, dll))
		}
	}
	return dirs
}

// decodeText turns UTF-16 with a byte order mark (as the task scheduler writes its files) into UTF-8 and drops a
// UTF-8 byte order mark.
func decodeText(raw []byte) []byte {
	var big bool
	switch {
	case bytes.HasPrefix(raw, []byte{0xff, 0xfe}):
	case bytes.HasPrefix(raw, []byte{0xfe, 0xff}):
		big = true
	default:
		return bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	}
	raw = raw[2:]
	units := make([]uint16, len(raw)/2)
	for i := range units {
		if big {
			units[i] = uint16(raw[2*i])<<8 | uint16(raw[2*i+1])
		} else {
			units[i] = uint16(raw[2*i+1])<<8 | uint16(raw[2*i])
		}
	}
	return []byte(string(utf16.Decode(units)))
}
