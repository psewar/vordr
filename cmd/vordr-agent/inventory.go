package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/psewar/vordr/internal/agent"
	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/secinv"
)

// inventory prints what this Windows host carries that vulnerability scans report on - shared .NET runtimes and who
// uses them, OpenSSL libraries with owner and users - and, with a findings list, what the host says about each
// finding the list has for it (design/security-findings.md, ADR-0215, ADR-0216). It only reads and asks no hub.
func inventory(cfgPath, listPath string, roots []string) int {
	cfg, ok := loadPolicy(cfgPath)
	if !ok {
		return 2
	}
	sys, ok := secinv.Local()
	if !ok {
		fmt.Fprintln(os.Stderr, "inventory: Windows only - it reads the .NET runtimes, OpenSSL libraries and the "+
			"uninstall list of Windows (design/security-findings.md)")
		return 2
	}
	host, _ := os.Hostname()
	opt, err := inventoryOptions(cfg, listPath, roots, readList, sys.FixedDrive, host, os.Getenv("COMPUTERNAME"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "inventory: "+err.Error())
		return 2
	}
	opt.AgentVersion = version
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(secinv.Run(ctx, sys, opt)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}

// readList reads a findings list, at most one byte more than the bound, so that a larger file is refused as such.
func readList(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, secinv.MaxListBytes+1))
}

// inventoryOptions checks the command line and the findings list before anything is read on the host. A root must lie
// on a local fixed disk (fixed). The list's entries for this host are those named like its node or its host name; a
// list without one is no error, the report says so (server_not_listed).
func inventoryOptions(cfg policy.Config, listPath string, roots []string, read func(string) ([]byte, error),
	fixed func(string) bool, names ...string) (secinv.Options, error) {
	opt := secinv.Options{Node: cfg.Node, Scopes: agent.SecurityScopes(cfg)}
	// The roots of agent.yaml first, checked by check-config already, then those of the command line.
	for _, r := range append(append([]string{}, cfg.SecurityInventory.Roots...), roots...) {
		if !secinv.LocalPath(r) || !fixed(r) {
			return opt, fmt.Errorf("root %q (--root or security_inventory.roots): an absolute folder on a local fixed disk, such as D:\\Apps", r)
		}
		opt.Roots = append(opt.Roots, r)
	}
	if listPath == "" {
		return opt, nil
	}
	raw, err := read(listPath)
	if err != nil {
		return opt, fmt.Errorf("--findings %s: %v", listPath, err)
	}
	list, err := secinv.ParseList(raw)
	if le := (*secinv.ListError)(nil); errors.As(err, &le) {
		return opt, fmt.Errorf("--findings %s: refused whole, %s is out of bounds (%s); the list is a %s list of "+
			"format 1 (design/security-findings.md)", listPath, le.Field, le.Code, secinv.ListKind)
	} else if err != nil {
		return opt, fmt.Errorf("--findings %s: %v", listPath, err)
	}
	findings, matched := list.For(append([]string{cfg.Node}, names...)...)
	opt.Findings = findings
	opt.List = &secinv.ListInfo{ExportedAt: list.ExportedAt, Server: append([]string{}, matched...),
		Findings: len(findings)}
	if len(matched) == 0 {
		opt.List.Code = "server_not_listed"
		opt.Findings = []secinv.Finding{}
	}
	return opt, nil
}
