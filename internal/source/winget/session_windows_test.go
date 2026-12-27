package winget

import (
	"context"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A command gets the token and the environment it is given. Only LocalSystem gets another user's token, so the test
// uses the one of its own process.
func TestACommandRunsWithTheToken(t *testing.T) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(),
		windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE|windows.TOKEN_ASSIGN_PRIMARY, &token); err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	env, err := token.Environ(false)
	if err != nil {
		t.Fatal(err)
	}
	res := sessionLines{prepare: inUserSession(token, append(env, "VORDR_MARK=here"))}.
		Lines(context.Background(), func(string) {}, windowsCmd(t), "/d", "/c", "echo %VORDR_MARK% %CD%")
	dir, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(res.Stdout)); !res.Ran() || !strings.EqualFold(got, "here "+dir) {
		t.Errorf("%q, %+v", got, res)
	}
}

func windowsCmd(t *testing.T) string {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	return dir + `\cmd.exe`
}

// Only LocalSystem may ask for the token of a session; for anybody else there is none, and nothing fails.
func TestOnlyTheServiceGetsSessions(t *testing.T) {
	if localSystem() {
		t.Skip("runs as LocalSystem")
	}
	if got := UserSessions(); len(got) != 0 {
		t.Errorf("%d sessions", len(got))
	}
}
