package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

// nodeIn puts what npmIn looks for into dir.
func nodeIn(t *testing.T, dir string) {
	t.Helper()
	cli := filepath.Join(dir, "node_modules", "npm", "bin", "npm-cli.js")
	for _, p := range []string{filepath.Join(dir, "node.exe"), cli} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("not a program"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNpmIsNotTakenFromTheSearchPath(t *testing.T) {
	dir := t.TempDir()
	nodeIn(t, dir)
	t.Setenv("PATH", dir+";"+os.Getenv("PATH"))
	node, args, ok := npmCommand()
	if registered := nodeFolder(registry.LOCAL_MACHINE, nodeKey); registered == "" {
		if ok {
			t.Errorf("no Node.js registered, yet %s taken", node)
		}
		return
	}
	if ok && (strings.HasPrefix(node, dir) || !filepath.IsAbs(node) || len(args) != 1 || !filepath.IsAbs(args[0])) {
		t.Errorf("npm: %s %q", node, args)
	}
}

func TestNodeFolderIsTheRegisteredOne(t *testing.T) {
	const key = `Software\vordr-test-node`
	if got := nodeFolder(registry.CURRENT_USER, key); got != "" {
		t.Fatalf("without a key: %q", got)
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, key, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		k.Close()
		if err := registry.DeleteKey(registry.CURRENT_USER, key); err != nil {
			t.Error(err)
		}
	})
	if got := nodeFolder(registry.CURRENT_USER, key); got != "" {
		t.Errorf("without the value: %q", got)
	}
	want := t.TempDir() + `\`
	if err := k.SetStringValue("InstallPath", want); err != nil {
		t.Fatal(err)
	}
	if got := nodeFolder(registry.CURRENT_USER, key); got != want {
		t.Errorf("folder %q, want %q", got, want)
	}
}

func TestNpmInItsFolder(t *testing.T) {
	dir := t.TempDir()
	nodeIn(t, dir)
	node, args, ok := npmIn(dir + `\`) // as the installer writes it
	if !ok || node != filepath.Join(dir, "node.exe") || len(args) != 1 ||
		args[0] != filepath.Join(dir, "node_modules", "npm", "bin", "npm-cli.js") {
		t.Errorf("%s %q %v", node, args, ok)
	}
	if err := os.Remove(args[0]); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	for _, d := range []string{dir, "", ".", t.TempDir()} { // without npm, not registered, relative, empty
		if node, _, ok := npmIn(d); ok {
			t.Errorf("%q: %s taken", d, node)
		}
	}
}
