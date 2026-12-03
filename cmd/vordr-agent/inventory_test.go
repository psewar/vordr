package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/psewar/vordr/internal/agent"
	"github.com/psewar/vordr/internal/policy"
)

const findingsList = `{"format": 1, "kind": "security-findings", "exportedAt": "2026-12-02T07:30:00Z", "servers": [
  {"server": "HOST-A.example.org", "findings": [{"software": "chrome", "vendor": "google", "version": "158.0",
    "paths": ["c:\\program files\\google\\chrome\\application\\chrome.exe"], "taskIds": ["t1"]}]},
  {"server": "host-b", "findings": [{"software": "openssl", "version": "3.0.13", "paths": []}]}]}`

func reader(content string, err error) func(string) ([]byte, error) {
	return func(string) ([]byte, error) { return []byte(content), err }
}

// The report says whether an install job could fix a finding: the app that names the winget package, else all.
func TestInventoryScopes(t *testing.T) {
	cfg := policy.Config{Node: "host-a", Install: policy.Install{AllowedScopes: []string{"security", "app:chrome"}},
		Apps: []policy.App{{ID: "chrome", Name: "Chrome", Source: "winget-package", Package: "Google.Chrome"},
			{ID: "gitlab", Name: "GitLab", Source: "apt-package", Package: "gitlab-ce"}}}
	s := agent.SecurityScopes(cfg)
	if s.Apps["google.chrome"] != "chrome" || len(s.Apps) != 1 || len(s.Allowed) != 2 {
		t.Errorf("%+v", s)
	}
}

// The roots of agent.yaml come first and are checked as those of the command line.
func TestInventoryTakesTheRootsOfAgentYaml(t *testing.T) {
	cfg := policy.Config{Node: "host-a", SecurityInventory: policy.SecurityInventory{Roots: []string{`D:\Apps`}}}
	opt, err := inventoryOptions(cfg, "", []string{`E:\More`}, reader("", nil), fixedExcept("Z:"))
	if err != nil || strings.Join(opt.Roots, "|") != `D:\Apps|E:\More` {
		t.Errorf("%v %v", opt.Roots, err)
	}
	cfg.SecurityInventory.Roots = []string{`Z:\Share`}
	if _, err := inventoryOptions(cfg, "", nil, reader("", nil), fixedExcept("Z:")); err == nil {
		t.Error("a root of agent.yaml on a drive that is not a fixed disk was taken")
	}
}

// fixedExcept: every drive is a local fixed disk but the one named.
func fixedExcept(drive string) func(string) bool {
	return func(p string) bool { return !strings.HasPrefix(strings.ToUpper(p), drive) }
}

func TestInventoryTakesTheHostsEntries(t *testing.T) {
	cfg := policy.Config{Node: "host-a"}
	opt, err := inventoryOptions(cfg, "list.json", nil, reader(findingsList, nil), fixedExcept("Z:"), "HOST-A")
	if err != nil {
		t.Fatal(err)
	}
	if len(opt.Findings) != 1 || opt.Findings[0].Software != "chrome" || opt.List == nil || opt.List.Code != "" ||
		opt.List.Server[0] != "HOST-A.example.org" || opt.List.ExportedAt != "2026-12-02T07:30:00Z" {
		t.Errorf("%+v %+v", opt.Findings, opt.List)
	}
	opt, err = inventoryOptions(policy.Config{Node: "host-c"}, "list.json", nil, reader(findingsList, nil),
		fixedExcept("Z:"), "HOST-C")
	if err != nil || opt.List == nil || opt.List.Code != "server_not_listed" || opt.Findings == nil ||
		len(opt.Findings) != 0 {
		t.Errorf("a list without this host: %+v %v", opt.List, err)
	}
	if opt, _ := inventoryOptions(cfg, "", nil, nil, fixedExcept("Z:")); opt.List != nil || opt.Findings != nil {
		t.Errorf("without a list: %+v", opt)
	}
}

func TestInventoryRefusesBeforeReading(t *testing.T) {
	cfg := policy.Config{Node: "host-a"}
	cases := []struct {
		name  string
		list  string
		roots []string
		read  func(string) ([]byte, error)
		want  string
	}{
		{"a list out of bounds", "l.json", nil, reader(strings.Replace(findingsList, `"t1"`, `"t\u0009"`, 1), nil),
			"servers[0].findings[0].taskIds[0] is out of bounds (characters)"},
		{"another kind", "l.json", nil, reader(`{"format": 1, "kind": "inventory"}`, nil), "kind is out of bounds"},
		{"no file", "l.json", nil, reader("", errors.New("not found")), "not found"},
		{"a relative root", "", []string{`apps`}, nil, `root "apps"`},
		{"a share as root", "", []string{`\\files.invalid\apps`}, nil, "--root"},
		{"a root on a drive that is no local fixed disk", "", []string{`Z:\Apps`}, nil, `root "Z:\\Apps"`},
	}
	for _, c := range cases {
		_, err := inventoryOptions(cfg, c.list, c.roots, c.read, fixedExcept("Z:"), "HOST-A")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if opt, err := inventoryOptions(cfg, "", []string{`D:\Apps`}, nil, fixedExcept("Z:")); err != nil || len(opt.Roots) != 1 {
		t.Errorf("a local root: %+v %v", opt.Roots, err)
	}
}
