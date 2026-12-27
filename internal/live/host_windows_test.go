package live

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestThisHost(t *testing.T) {
	h := NewHost()
	if _, total, ok := h.CPU(); !ok || total == 0 {
		t.Error("no processor time")
	}
	if m, ok := h.Memory(); !ok || m.Used <= 0 || m.Used >= m.Total {
		t.Errorf("memory %+v", m)
	}
	if v := h.Volumes(); len(v) == 0 || v[0].Free <= 0 || v[0].Free > v[0].Size {
		t.Errorf("volumes %+v", v)
	}
	services, err := h.Services()
	i := slices.IndexFunc(services, func(s Service) bool { return s.Name == "EventLog" })
	if err != nil || i < 0 || services[i].State != StateRunning || services[i].Display == "" {
		t.Fatalf("%d services, %v", len(services), err)
	}
	if start, protected := h.ServiceStart("EventLog"); start != StartAuto || !protected {
		t.Errorf("EventLog: %s, protected %v", start, protected)
	}
	if start, protected := h.ServiceStart("no-such-service"); start != StartUnknown || !protected {
		t.Errorf("one that is not there: %s, protected %v", start, protected)
	}
}

func TestProtected(t *testing.T) {
	h := &windowsHost{systemDir: `C:\Windows`, self: `C:\Program Files\vordr\vordr-agent.exe`}
	t.Setenv("LIVE_TEST_ROOT", `C:\Windows`)
	for line, want := range map[string]bool{
		`C:\Windows\system32\svchost.exe -k netsvcs`:   true,
		`%LIVE_TEST_ROOT%\System32\spoolsv.exe`:        true,
		`"c:\program files\VORDR\vordr-agent.exe" run`: true,
		`"D:\Apps\Shop\Shop.Worker.exe" --service`:     false,
		`D:\Apps\My Shop\Shop.Worker.exe --service`:    false,
		`C:\WindowsApps\Shop.exe`:                      false,
		`Shop.exe`:                                     true,
		``:                                             true,
		`"` + filepath.Join(`D:\x\..\..\Windows`, `a.exe`) + `" -k x`: false,
	} {
		if got := h.protected(line); got != want {
			t.Errorf("%q: %v", line, got)
		}
	}
}

// fakeAppcmd makes the test program play appcmd.exe: what it prints, a new line, and how it ends.
const fakeAppcmd = "LIVE_TEST_APPCMD"

func init() {
	if want := os.Getenv(fakeAppcmd); want != "" {
		code, text, _ := strings.Cut(want, " ")
		if code == "hang" {
			fmt.Print(text)
			time.Sleep(time.Minute)
		}
		n, _ := strconv.Atoi(code)
		fmt.Print(strings.ReplaceAll(text, "ARGS", strings.Join(os.Args[1:], " ")))
		os.Exit(n)
	}
}

func TestIISStatesOfAppcmd(t *testing.T) {
	h := &windowsHost{systemDir: t.TempDir()}
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.MkdirAll(filepath.Dir(h.inetsrv("appcmd.exe")), 0o755), os.WriteFile(h.inetsrv("appcmd.exe"), self, 0o755)); err != nil {
		t.Fatal(err)
	}
	const one = `SITE "a" (id:1,bindings:,state:Started)`
	for _, c := range []struct {
		plays string
		names []string
		fails string
	}{
		{"0 SITE \"ARGS\" (id:1,bindings:,state:Started)", []string{"list site"}, ""},
		{"1 ", nil, ""},                      // there is none
		{"5 ", nil, "5"},                     // nothing said, but not for want of websites
		{"5 " + one, nil, "5"},               // a list that ended early
		{"13 ERROR ( message:x )", nil, "x"}, // its own error
		{"hang " + one + "\n", nil, context.DeadlineExceeded.Error()},
		{"hang", nil, context.DeadlineExceeded.Error()},
	} {
		t.Setenv(fakeAppcmd, c.plays)
		wait := 30 * time.Second
		if strings.HasPrefix(c.plays, "hang") {
			wait = 2 * time.Second
		}
		ctx, cancel := context.WithTimeout(t.Context(), wait)
		_, names, err := h.states(ctx, "site")
		cancel()
		if !slices.Equal(names, c.names) || (err == nil) != (c.fails == "") || err != nil && !strings.Contains(err.Error(), c.fails) {
			t.Errorf("%q: %v, %v", c.plays, names, err)
		}
	}
}

func TestConsoleText(t *testing.T) {
	if got := consoleText([]byte("Tür")); string(got) != "Tür" {
		t.Errorf("%q", got)
	}
	// Which letter it is depends on the machine's code page.
	if got := consoleText([]byte{'Z', 0x81, 'r'}); !utf8.Valid(got) || got[0] != 'Z' || got[len(got)-1] != 'r' {
		t.Errorf("%q", got)
	}
	if excerpt(nil, os.ErrNotExist) != os.ErrNotExist.Error() {
		t.Error("an empty output hides the error")
	}
}
