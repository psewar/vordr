package inventory

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

// nodeKey: where the installer of Node.js names its folder, for all users (value InstallPath). Below
// HKEY_LOCAL_MACHINE only administrators write there.
const nodeKey = `SOFTWARE\Node.js`

// npmMissing: what a refused update says when there is no npm.
const npmMissing = `npm not found: no Node.js installed for all users, with node.exe and npm in the folder that ` +
	`InstallPath of HKLM\` + nodeKey + ` names - install it with the installer of Node.js`

// npmCommand: node.exe with npm's script, since npm.cmd is a batch file. Both from the folder the installer of Node.js
// registered, never from the search path (ADR-0285); ADR-0282 judges the files found.
func npmCommand() (string, []string, bool) {
	return npmIn(nodeFolder(registry.LOCAL_MACHINE, nodeKey))
}

// nodeFolder: the registered folder; "" when none is.
func nodeFolder(root registry.Key, key string) string {
	k, err := registry.OpenKey(root, key, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	dir, _, err := k.GetStringValue("InstallPath")
	if err != nil {
		return ""
	}
	return dir
}

// npmIn: node.exe and npm's script in dir, a full path.
func npmIn(dir string) (string, []string, bool) {
	if !filepath.IsAbs(dir) {
		return "", nil, false
	}
	node := filepath.Join(dir, "node.exe")
	cli := filepath.Join(dir, "node_modules", "npm", "bin", "npm-cli.js")
	for _, p := range []string{node, cli} {
		if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
			return "", nil, false
		}
	}
	return node, []string{cli}, true
}
