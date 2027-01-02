// vordr-agent keeps one host up to date and reports every outcome as a fixed state (design/architecture.md).
// Phase 1: tunnel to the hub with approval, reports and signed check jobs. Install and reboot follow in phase 2.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/psewar/vordr/internal/agent"
	"github.com/psewar/vordr/internal/detection"
	"github.com/psewar/vordr/internal/facts"
	"github.com/psewar/vordr/internal/identity"
	"github.com/psewar/vordr/internal/investigate"
	"github.com/psewar/vordr/internal/live"
	"github.com/psewar/vordr/internal/policy"
	"github.com/psewar/vordr/internal/protocol"
	"github.com/psewar/vordr/internal/readings"
	"github.com/psewar/vordr/internal/runner"
	"github.com/psewar/vordr/internal/secinv"
	"github.com/psewar/vordr/internal/source"
	"github.com/psewar/vordr/internal/target"
	"github.com/psewar/vordr/internal/winevents"
	"github.com/psewar/vordr/internal/wire"
)

var version = "dev"

func usage() {
	fmt.Fprintf(os.Stderr, `vordr-agent %s

  vordr-agent <verb> [--config <path>]

  run                   connect to the hub (hub.url, hub.public_key), wait for approval, report, carry out jobs
  hub-check             can this host reach its hub, and is hub.public_key its key? dns, connect, tls, websocket,
                        challenge, hub_key - without logging in. Exit 0 ok (hub_key: matches, or not checked
                        with a hub that does not sign), 1 a stage before hub_key failed, 2 agent.yaml not usable,
                        3 the hub does not sign with hub.public_key
  check [--no-refresh]  check every update source once and print the report as JSON
                        (refreshes the package lists only as root and only if apt's lock is free)
  check-config          load agent.yaml and list every issue (exit 0 ok, 1 issues, 2 not found or unreadable)
  packages              print the pip/pipx/npm packages this agent reports, as JSON (packages: in agent.yaml)
  packages --plan <location>[/<name>]   what an update would install there (candidates and dependencies);
                        asks the registry and lets pip/npm resolve, changes nothing, asks no hub
  packages --plan-deps <location>:<name>[,<name>...]   what refreshing these dependencies would install there
                        (ADR-0104: npm folders with a lock file); the hub would name them, here you do
  inventory [--findings <file>] [--root <folder>]... [--all-drives]
                        Windows: print as JSON the shared .NET runtimes and the applications that use them, OpenSSL
                        libraries with owner and users, and with a findings list (kind security-findings) the status
                        of each finding for this host and what fixes it. Only reads, asks no hub. --root adds a
                        folder with applications, --all-drives searches every local fixed disk with the user
                        profiles, which can take minutes. Exit 0 printed, 2 refused (agent.yaml, list, not Windows)
  software              print as JSON which containers and named services run (software:, ADR-0288), as the agent
                        reports them
  live                  print as JSON what the host shows while someone watches it (live:, ADR-0256): load, disks and
                        the services, application pools and websites agent.yaml names; changes nothing
  storage               print as JSON the free space of the volumes and the size of the folders agent.yaml names
                        (storage:, ADR-0237), as the agent reports them after each check, and the largest subfolders
                        of each folder. Only reads, deletes nothing, asks no hub; at most 5 minutes. Exit 0 printed,
                        2 refused (agent.yaml)
  identity             show fingerprint and public key of this agent; creates the key pair on first use
  install --hub <wss-url> --hub-key <base64> [--node <name>] [--ca-file <path>]
          [--operator-key <base64> [--backup-operator-key <base64>]] [--replace-config "<reason>"]
                        Linux, as root (ADR-0169): set this host up from this binary alone. Writes a minimal
                        agent.yaml (node: the host name; check only, no install, no reboot; self-update with an
                        operator key), checks root, systemd, apt, agent.yaml, an installed agent.yaml and the hub
                        first, then installs with the embedded deploy/install-agent.sh. Exit 0 done, 2 refused
                        (nothing changed), 1 failed after the first change. The last line is for programs:
                        result=installed node=<node> fingerprint=<hex> | result=refused code=<code> | result=failed
                        code=<code>
  install-service [--replace-config "<reason>"]
                        Windows, as administrator: set the agent up as a service (checks config, folders and hub
                        first; a folder another account controls is refused with folder_not_safe, ADR-0283).
                        An installed agent.yaml that differs is replaced only with a reason: kept as
                        agent.yaml.bak-<time>, difference shown, reason in agent.log. Exit 0 done, 2 refused
                        (nothing changed), 3 failed and put back (service as before), 1 failed, state printed
  uninstall-service     Windows: stop and remove the service (identity and agent.yaml stay)
  update-guard --job <id> --exe <path>
                        started by the agent itself before it swaps its binary (ADR-0098): if that update is still
                        pending after 15 min, put <path>.old back and restart the agent. Exit 0, 1 rollback failed
  supervise --exe <path> -- run --config <agent.yaml>
                        Linux, the first process of a container (ADR-0273): put this binary at <path> in the state
                        volume unless a newer release is there, run it with the arguments after --, start it again
                        5 s after it ends, reap what ends, pass a stop on. The agent updates itself there. Exit: the
                        agent's last, 2 refused
  version

  Default config: %s
`, version, policy.DefaultConfigPath)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "supervise" { // its arguments after -- are the agent's
		os.Exit(supervise(os.Args[2:]))
	}
	cfgPath := policy.DefaultConfigPath
	var verb, plan, planDeps, reason, job, exe, stray, findings string
	var roots []string
	refresh, replace, cfgSet, allDrives := true, false, false, false
	var ins installArgs
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--config" && i+1 < len(args):
			cfgPath, cfgSet = args[i+1], true
			i++
		case strings.HasPrefix(args[i], "--config="):
			cfgPath, cfgSet = strings.TrimPrefix(args[i], "--config="), true
		case args[i] == "--no-refresh":
			refresh = false
		case args[i] == "--plan" && i+1 < len(args):
			plan = args[i+1]
			i++
		case args[i] == "--plan-deps" && i+1 < len(args):
			planDeps = args[i+1]
			i++
		case args[i] == "--replace-config" && i+1 < len(args):
			replace, reason = true, args[i+1]
			i++
		case strings.HasPrefix(args[i], "--replace-config="):
			replace, reason = true, strings.TrimPrefix(args[i], "--replace-config=")
		case args[i] == "--job" && i+1 < len(args):
			job = args[i+1]
			i++
		case args[i] == "--exe" && i+1 < len(args):
			exe = args[i+1]
			i++
		case args[i] == "--findings" && i+1 < len(args):
			findings = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--findings="):
			findings = strings.TrimPrefix(args[i], "--findings=")
		case args[i] == "--root" && i+1 < len(args):
			roots = append(roots, args[i+1])
			i++
		case args[i] == "--all-drives":
			allDrives = true
		case ins.takeFlag(args, &i):
		case verb == "" && !strings.HasPrefix(args[i], "-"):
			verb = args[i]
		case stray == "":
			stray = args[i]
		}
	}
	if verb == "install" {
		// install reports every outcome in its last line, a wrong command line too (ADR-0169).
		ins.config, ins.replace, ins.reason = cfgSet, replace, reason
		if stray != "" {
			ins.note(stray + " does not belong to install")
		}
		if !refresh || plan != "" || planDeps != "" || job != "" || exe != "" || findings != "" || len(roots) > 0 ||
			allDrives {
			ins.note("--no-refresh, --plan, --plan-deps, --job, --exe, --findings, --root and --all-drives do not belong to install")
		}
		os.Exit(install(realHost(), ins))
	}
	switch {
	case stray != "":
		usage()
		os.Exit(2)
	case len(ins.given) > 0 || ins.problem != "":
		fmt.Fprintln(os.Stderr, "--hub, --hub-key, --node, --ca-file, --operator-key and --backup-operator-key belong to install")
		os.Exit(2)
	case replace && verb != "install-service":
		fmt.Fprintln(os.Stderr, "--replace-config belongs to install and install-service")
		os.Exit(2)
	case replace && strings.TrimSpace(reason) == "":
		fmt.Fprintln(os.Stderr, "--replace-config needs a reason")
		os.Exit(2)
	case verb == "update-guard" && (job == "" || exe == ""), verb != "update-guard" && (job != "" || exe != ""):
		fmt.Fprintln(os.Stderr, "--job and --exe belong to update-guard, which needs both")
		os.Exit(2)
	case (plan != "" || planDeps != "") && verb != "packages", plan != "" && planDeps != "":
		fmt.Fprintln(os.Stderr, "--plan and --plan-deps belong to packages, one of them at a time")
		os.Exit(2)
	case (findings != "" || len(roots) > 0 || allDrives) && verb != "inventory":
		fmt.Fprintln(os.Stderr, "--findings, --root and --all-drives belong to inventory")
		os.Exit(2)
	}
	switch verb {
	case "version":
		fmt.Println(version)
	case "check-config":
		os.Exit(checkConfig(cfgPath))
	case "identity":
		os.Exit(showIdentity(cfgPath))
	case "check":
		os.Exit(check(cfgPath, refresh))
	case "packages":
		os.Exit(packages(cfgPath, plan, planDeps))
	case "inventory":
		os.Exit(inventory(cfgPath, findings, roots, allDrives))
	case "software":
		os.Exit(showSoftware(cfgPath, os.Stdout))
	case "live":
		os.Exit(showLive(cfgPath, os.Stdout))
	case "storage":
		os.Exit(storage(cfgPath, os.Stdout))
	case "run":
		if asService() {
			os.Exit(runService(cfgPath))
		}
		os.Exit(runAgent(cfgPath))
	case "hub-check":
		os.Exit(hubCheck(cfgPath))
	case "install-service":
		os.Exit(installService(cfgPath, reason))
	case "uninstall-service":
		os.Exit(uninstallService())
	case "update-guard":
		os.Exit(updateGuard(cfgPath, job, exe))
	default:
		usage()
		os.Exit(2)
	}
}

// loadPolicy: a missing file means the strict defaults; a file with issues is not used at all.
func loadPolicy(path string) (policy.Config, bool) {
	cfg, issues, found, err := policy.Load(path)
	switch {
	case err != nil:
		fmt.Fprintf(os.Stderr, "config %s: %v\n", path, err)
		return policy.Config{}, false
	case !found:
		cfg, _ = policy.Parse(nil)
		return cfg, true
	case len(issues) > 0:
		fmt.Fprintf(os.Stderr, "config %s has %d issue(s) - run check-config\n", path, len(issues))
		return policy.Config{}, false
	}
	return cfg, true
}

func checkConfig(path string) int {
	cfg, issues, found, err := policy.Load(path)
	if sys, ok := secinv.Local(); ok && err == nil && found {
		issues = append(issues, cfg.RootIssues(sys.FixedDrive)...) // only Windows tells a drive's type
	}
	var notes []string
	if readings.Supported() && err == nil && found {
		var here []policy.Issue
		here, notes = cfg.StorageIssues(readings.Place, readings.SystemDriveID())
		issues = append(issues, here...)
	}
	switch {
	case err != nil:
		fmt.Fprintf(os.Stderr, "config %s: %v\n", path, err)
		return 2
	case !found:
		fmt.Fprintf(os.Stderr, "config %s: not found - the agent runs with the strict defaults (check only)\n", path)
		return 2
	case len(issues) > 0:
		for _, i := range issues {
			fmt.Println("issue  " + i.String())
		}
		return 1
	}
	hub := "not configured (every job is rejected)"
	if cfg.HubKey() != nil {
		hub = cfg.Hub.URL
	}
	scopes := strings.Join(cfg.Install.AllowedScopes, ", ")
	if scopes == "" {
		scopes = "none"
	}
	fmt.Printf("ok     %s\n", path)
	fmt.Printf("       node %s, state_dir %s\n", cfg.Node, cfg.StateDir)
	fmt.Printf("       hub: %s\n", hub)
	mode := cfg.Install.Mode
	if mode == "" {
		mode = "full-upgrade (default)"
	}
	auto := cfg.Install.Auto
	if cfg.Install.AutoScope != "" {
		auto += " (scope " + cfg.Install.AutoScope + ")"
	}
	fmt.Printf("       install: scopes %s, default %q, auto %s, mode %s\n", scopes, cfg.Install.DefaultScope, auto, mode)
	if n := cfg.Install.Burst; n > 1 {
		fmt.Printf("         up to %d runs in a row, one more every %d h\n", n, cfg.Install.MinIntervalH)
	}
	for _, h := range cfg.Install.Hold {
		fmt.Printf("       held: %s (%s)\n", h.Package, h.Reason)
	}
	backup := ""
	if cfg.AgentUpdate.BackupPublicKey != "" {
		backup = " (with backup key)"
	}
	fmt.Printf("       reboot allowed: %v, agent_update: %v%s, apps: %d, health checks: %d\n", cfg.Reboot.Allowed,
		cfg.AgentUpdate.Enabled, backup, len(cfg.Apps), len(cfg.Health))
	for _, h := range cfg.Health {
		fmt.Printf("         after installs: %s\n", h)
	}
	if cfg.SecurityInventory.AllDrives {
		fmt.Printf("       security inventory: searches every local fixed disk, user profiles included\n")
	}
	if st := cfg.Storage; len(st.Volumes) > 0 || len(st.Folders) > 0 {
		fmt.Printf("       storage: %d volume(s) and %d folder(s) from agent.yaml; vordr-agent storage shows what is measured\n",
			len(st.Volumes), len(st.Folders))
	}
	if sw := cfg.Software; sw.On() {
		what := []string{}
		if sw.Containers {
			what = append(what, "containers")
		}
		if n := len(sw.Services); n > 0 {
			what = append(what, fmt.Sprintf("%d service pattern(s)", n))
		}
		problem := "shown only"
		if sw.Problem {
			problem = "what is down is a problem of the host"
		}
		fmt.Printf("       software: %s, %s; vordr-agent software shows them\n", strings.Join(what, " and "), problem)
	}
	if l := cfg.Live; l.Enabled {
		what := "shown only"
		if l.Control {
			what = "may be started and stopped by the hub"
		}
		fmt.Printf("       live: load and disks while someone watches; %d service, %d application pool and %d website pattern(s), %s; "+
			"vordr-agent live shows them\n", len(l.Services), len(l.AppPools), len(l.Sites), what)
	}
	for _, n := range notes {
		fmt.Printf("         note: %s\n", n)
	}
	if cfg.Remove.UnusedDotnet {
		fmt.Printf("       remove: a .NET package nothing needs, by button, in the install window or with a reason\n")
	}
	if cfg.Remove.OlderCopies {
		fmt.Printf("       remove: an older copy of a program beside its newest version, by button, in the install window or with a reason\n")
	}
	if cfg.Remove.OlderRunnerVersions {
		fmt.Printf("       remove: a version a runner's update left, by button, in the install window or with a reason\n")
		if cfg.Remove.RestartRunnerService {
			fmt.Printf("       remove: the runner's service is restarted first when it still runs from that version and no job runs\n")
		}
	}
	for _, f := range cfg.Storage.Folders {
		if f.RemoveOld && f.OlderThanDays != nil {
			fmt.Printf("       remove: the files of %s older than %d days, by button, in the install window or with a reason\n",
				f.ID, *f.OlderThanDays)
			if f.AutoRemove {
				fmt.Printf("       remove: the same, by the hub itself once a day in the install window\n")
			}
		}
	}
	fmt.Printf("       %s\n", rebootSummary(cfg.Reboot))
	if b := cfg.GuestBackup; b != nil {
		fmt.Printf("       guest backups before installs: to %s, at most %d min each (never pruned)\n", b.Storage, b.TimeoutMin)
	}
	if t := cfg.Target; t != nil && t.FromFiles() {
		// The device's own files (ADR-0271): no address, no credentials, no configuration backup.
		fmt.Printf("       target: %s, the device's files below %s, DSM's check stale after %d h\n", t.Driver, t.Root,
			t.StaleHours)
	} else if t != nil {
		tlsWay := "certificate for " + t.ServerName
		switch fp := t.TargetFingerprint(); {
		case t.HostKey != "": // SSH drivers pin the host key instead (ADR-0094)
			kind, k, _ := strings.Cut(t.HostKey, " ")
			tlsWay = "host key " + kind + " " + k[:min(len(k), 16)] + "..."
		case fp != "": // check-config allows exactly one of the two
			tlsWay = "fingerprint " + fp
		}
		fmt.Printf("       target: %s at %s, %s, credentials %s\n", t.Driver, t.Address, tlsWay, t.Credentials)
		fmt.Printf("       config backup: keep %d, max age %d h, in %s\n", cfg.ConfigBackup.Keep,
			cfg.ConfigBackup.MaxAgeH, filepath.Join(cfg.StateDir, "config-backups"))
	}
	fmt.Printf("       %s\n", packagesSummary(cfg.Packages, cfg.Install.ImagePatterns()))
	return 0
}

// rebootSummary is check-config's line about reboots through Vördr: when they may run, whether a reason from Home
// Assistant opens the window (ADR-0087) or not (reboot.window_only, ADR-0154), and the idle check that can hold them
// (ADR-0155). An operator checking agent.yaml must see when, and on whose word, this host can be rebooted from outside.
func rebootSummary(rb policy.Reboot) string {
	if !rb.Allowed {
		if rb.WindowOnly || len(rb.IdleCheck) > 0 {
			return "reboot: not through Vördr (window_only and idle_check do nothing without reboot.allowed)"
		}
		return "reboot: not through Vördr"
	}
	s := "reboot: window "
	if w := rb.Window; w != nil { // check-config requires it with reboot.allowed
		s += strings.Join(w.Days, ",") + " " + w.Start + "-" + w.End + " (host's local time)"
	}
	if rb.WindowOnly {
		s += ", kept shut also for a reason (window_only)"
	} else {
		s += ", a reason opens it"
	}
	if len(rb.IdleCheck) == 0 {
		return s + ", no idle check"
	}
	return s + ", idle check " + strings.Join(rb.IdleCheck, " ")
}

// packagesSummary is check-config's line about packages: where the agent looks, and whether it reports the images of
// the running containers (ADR-0113) - new traffic to their registries when outdated is on, so it is shown either way -
// and whose rebuilds it installs by button (ADR-0119): the agent then writes to the engine.
func packagesSummary(pk policy.Packages, images []string) string {
	if !pk.InventoryOn() {
		return "packages: off"
	}
	s := fmt.Sprintf("packages: well-known places %v, %d location(s) from agent.yaml", pk.DetectOn(), len(pk.Locations))
	switch {
	case !pk.Containers:
		return s + ", container images off"
	case pk.OutdatedOn() && len(images) > 0:
		return s + ", container images on (compared with their registries; rebuilds installed by button for " +
			strings.Join(images, ", ") + ")"
	case pk.OutdatedOn():
		return s + ", container images on (compared with their registries, only reported)"
	default:
		return s + ", container images on (listed only: outdated is off)"
	}
}

// packages prints the inventory exactly as the agent would send it; an empty list when packages.inventory is false.
func packages(path, plan, planDeps string) int {
	cfg, ok := loadPolicy(path)
	if !ok {
		return 2
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	var out any
	switch {
	case plan != "":
		sc, ok := protocol.ParseScope("pkg:" + plan)
		if !ok {
			fmt.Fprintf(os.Stderr, "--plan %q: <location>[/<name>]\n", plan)
			return 2
		}
		out = agent.PlanUpdate(context.Background(), cfg.Packages, sc.Location, sc.Package)
	case planDeps != "":
		loc, list, _ := strings.Cut(planDeps, ":")
		names := strings.Split(list, ",")
		if !protocol.ValidAppID(loc) || slices.ContainsFunc(names, func(n string) bool {
			return !protocol.PackageNamePattern.MatchString(n)
		}) {
			fmt.Fprintf(os.Stderr, "--plan-deps %q: <location>:<name>[,<name>...]\n", planDeps)
			return 2
		}
		out = agent.PlanDeps(context.Background(), cfg.Packages, loc, names)
	default:
		// as to a hub that keeps images
		out = agent.Inventory(cfg, cfg.StateDir, version, log.New(os.Stderr, "", 0), time.Now)(context.Background(),
			agent.Wants{Containers: true, ImageContents: true})
	}
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}

func showIdentity(path string) int {
	cfg, ok := loadPolicy(path)
	if !ok {
		return 2
	}
	id, created, err := identity.LoadOrCreate(cfg.StateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "identity in %s: %v\n", cfg.StateDir, err)
		return 2
	}
	if created {
		fmt.Println("new key pair created")
	}
	// fingerprint is the hybrid key's, as a hub from ADR-0223 on shows it; fingerprint_ed25519 the one an older hub
	// shows, and one that registered this host before it proved its hybrid key (ADR-0225).
	fmt.Printf("node        %s\nfingerprint %s\npublic_key  %s\nfingerprint_ed25519 %s\npublic_key_ed25519  %s\n",
		cfg.Node, id.Fingerprint(), id.PublicB64(), id.ClassicalFingerprint(), id.ClassicalB64())
	return 0
}

type checkOutput struct {
	Node         string          `json:"node"`
	AgentVersion string          `json:"agent_version"`
	Host         facts.Host      `json:"host"`
	Sources      []source.Report `json:"sources"`
	Reboot       *source.Reboot  `json:"reboot,omitempty"`
}

// check prints the report; the outcome is in the report (state, code), the exit code only says whether there is one.
func check(path string, refresh bool) int {
	cfg, ok := loadPolicy(path)
	if !ok {
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	host := facts.Collect(ctx, runner.Exec{})
	checker := agent.System(host, refresh, cfg.Install)
	if cfg.Target != nil {
		var res target.Result
		if checker, _, host, res = targetSetup(ctx, cfg, log.New(os.Stderr, "", 0)); !res.OK() {
			fmt.Fprintf(os.Stderr, "target %s: %s %s\n", cfg.Target.Driver, res.Code, res.Detail)
			return 2
		}
	}
	rep := checker.Check(ctx)
	out := checkOutput{Node: cfg.Node, AgentVersion: version, Host: host, Sources: rep.Sources, Reboot: rep.Reboot}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}

var stageHint = map[agent.ProbeStage]string{
	agent.StageConfig:    "set hub.url (wss://...) and hub.public_key (vordr-hub key) in agent.yaml",
	agent.StageDNS:       "the hub's name does not resolve here - check DNS for this network",
	agent.StageConnect:   "no connection - is the hub running, the port right, a firewall in between?",
	agent.StageTLS:       "certificate not trusted - check name, chain and hub.ca_file",
	agent.StageWebSocket: "TLS works, but no vordr tunnel at this URL - check the path (/v1/tunnel) and port",
	agent.StageChallenge: "something answers, but it is not a vordr hub",
	agent.StageHubKey: "the hub at hub.url does not sign with hub.public_key - copy the key again from vordr-hub key " +
		"on the hub, or check that hub.url names your hub",
}

// downgradeHint replaces the hint of stage hub_key when the hub signed before and does not now (ADR-0170).
const downgradeHint = "the hub at hub.url signed its challenge with hub.public_key before and does not now - check " +
	"that hub.url still reaches your hub and that nothing in between drops the header " + wire.ChallengeNonceHeader

// notHybridHint replaces the hint of stage hub_key when the hub must sign with its hybrid key and does not (ADR-0225).
const notHybridHint = "the hub at hub.url must sign its challenge with its hybrid key (Ed25519 and ML-DSA-65) and " +
	"does not - check that hub.url still reaches your hub, that it runs a version from ADR-0223 on, and that nothing " +
	"in between drops the header " + wire.SignatureSchemeHeader

// hubKeyFact: the line hub-check prints about hub.public_key when every stage passed.
var hubKeyFact = map[wire.HubKeyCheck]string{
	wire.HubKeyMatches:  "matches hub.public_key (the hub signed its challenge with it)",
	wire.HubKeyUnsigned: "not checked - the hub does not sign its challenge (a hub before ADR-0170); its jobs are checked as always",
}

// hubKeyHybridFact replaces hubKeyFact's matches when the challenge carried the hub's hybrid signature (ADR-0223).
const hubKeyHybridFact = "matches hub.public_key (the hub signed its challenge with its hybrid key, Ed25519 and " +
	"ML-DSA-65)"

// keyExchangeFact: the line hub-check prints about the TLS key exchange (ADR-0226).
func keyExchangeFact(r agent.ProbeResult) string {
	if r.PostQuantum {
		return r.KeyExchange + " (post-quantum)"
	}
	return r.KeyExchange + " (not post-quantum: a recording of this connection could be read later with a quantum " +
		"computer)"
}

// hub-check's exit codes: its finding as a code, so that install-agent.sh and install-service tell an unreachable hub
// from one with another key without reading its text (ADR-0170).
const (
	hubCheckOK          = 0 // every stage passed: hub.public_key matches, or the hub does not sign (an older hub)
	hubCheckUnreachable = 1 // a stage before hub_key failed
	hubCheckNoConfig    = 2 // agent.yaml is not usable
	hubCheckWrongKey    = 3 // the hub answers, but does not sign its challenge with hub.public_key (or no longer signs, or no longer with its hybrid key)
)

// hubCheckRefusal is what install-service makes of hub-check's exit code: "" when it may go on, otherwise its reason
// for changing nothing. Apart from the Windows service code, so that the refused cases are tested on every platform.
func hubCheckRefusal(code int, cfgPath string) string {
	switch code {
	case hubCheckOK:
		return ""
	case hubCheckWrongKey: // ADR-0170: the agent would not log in, and the hub's jobs would be refused
		return "install-service: the hub does not sign with hub.public_key of " + cfgPath + " - nothing changed"
	case hubCheckNoConfig:
		return "install-service: " + cfgPath + " is not usable - run check-config; nothing changed"
	}
	return "install-service: the hub is not reachable from here - nothing changed"
}

// hubCheck reports the first stage that fails, or every detail of a working connection.
func hubCheck(path string) int {
	cfg, issues, found, err := policy.Load(path)
	if err != nil || !found || len(issues) > 0 {
		fmt.Fprintf(os.Stderr, "config %s not usable - run check-config\n", path)
		return hubCheckNoConfig
	}
	return reportProbe(os.Stdout, cfg.Hub.URL, agent.Probe(context.Background(), cfg))
}

// reportProbe prints what Probe found and returns hub-check's exit code for it.
func reportProbe(w io.Writer, url string, r agent.ProbeResult) int {
	if r.Failed != "" {
		hint := stageHint[r.Failed]
		switch r.HubKey {
		case wire.HubKeyDowngrade:
			hint = downgradeHint
		case wire.HubKeyNotHybrid:
			hint = notHybridHint
		}
		fmt.Fprintf(w, "hub-check %s: failed at stage %s\n  %s\n", url, r.Failed, hint)
		if r.Detail != "" {
			fmt.Fprintf(w, "  detail: %s\n", r.Detail)
		}
		if r.Failed == agent.StageHubKey {
			return hubCheckWrongKey
		}
		return hubCheckUnreachable
	}
	fact := hubKeyFact[r.HubKey]
	if r.HubKey == wire.HubKeyMatches && r.HubKeyHybrid {
		fact = hubKeyHybridFact
	}
	fmt.Fprintf(w, "hub-check %s: ok\n  addresses: %s\n  chain: %s\n  key exchange: %s\n  hub key: %s\n", url,
		strings.Join(r.Addresses, ", "), strings.Join(r.Chain, " <- "), keyExchangeFact(r), fact)
	return hubCheckOK
}

// updateGuard watches the self-update job until it is settled, or rolls it back (ADR-0098). The agent starts it, on
// Linux in the transient unit vordr-agent-update-guard (its journal), on Windows detached (agent.log).
func updateGuard(path, job, exe string) int {
	cfg, ok := loadPolicy(path)
	if !ok {
		return 2
	}
	logger := log.New(serviceLog(cfg.StateDir), "update-guard: ", log.LstdFlags)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	g := agent.NewGuard(cfg.StateDir, exe, job, restartAgent, logger)
	var err error
	if g.Requests, g.Start, err = plannedRestarts(ctx, job); err != nil {
		// The agent then finds no guard to ask (armGuard refuses the swap, an agent's own rollback ends with an error).
		logger.Printf("job %s: planned restart not available: %v", job, err)
	}
	out := g.Watch(ctx)
	logger.Printf("job %s: %s", job, out)
	if out == agent.GuardFailed {
		return 1
	}
	return 0
}

// targetSetup opens the instance's driver, its backup store under the state directory and the appliance's facts, and
// the installer where the driver installs (ADR-0205; nil otherwise). logger gets the attempts of a check the device
// does not answer (ADR-0220).
func targetSetup(ctx context.Context, cfg policy.Config, logger *log.Logger) (agent.Checker, agent.Installer,
	facts.Host, target.Result) {
	d, res := target.Open(cfg.Target)
	if !res.OK() {
		return nil, nil, facts.Host{}, res
	}
	// A driver that reads the device's files exports nothing (ADR-0271): no store, and maxAge 0 reports no backup.
	store, maxAge := target.Store{}, time.Duration(0)
	if b := cfg.ConfigBackup; b != nil {
		store = target.Store{Dir: filepath.Join(cfg.StateDir, "config-backups"), Keep: b.Keep}
		maxAge = time.Duration(b.MaxAgeH) * time.Hour
	}
	checker := agent.TargetChecker(d, store, maxAge, time.Now, logger.Printf)
	return checker, agent.TargetInstaller(d, store, time.Now), agent.TargetFacts(ctx, cfg.Node, d), target.Result{}
}

// onItsDevice gives an instance on its own device, in a container of its own, what is its there: the device's volumes
// mounted into it (ADR-0271), the device's images through the allowlist proxy (ADR-0272) and, under vordr-agent
// supervise, its own update (ADR-0273).
func onItsDevice(client *agent.Client, cfg policy.Config, path string, logger *log.Logger) {
	if len(cfg.Storage.Volumes) > 0 {
		client.Readings = agent.Readings(cfg)
	}
	if cfg.Packages.Containers {
		client.Inventory = agent.Inventory(cfg, cfg.StateDir, version, logger, time.Now)
	}
	client.Software = agent.NewSoftware(cfg, logger.Printf) // the device's containers, through the proxy as well (ADR-0288)
	updater, why := agent.NewSelfUpdate(cfg, path)
	client.Updater = updater
	if updater == nil && cfg.AgentUpdate.Enabled {
		logger.Printf("self-update off: %s", why)
	}
}

// runAgent runs in the foreground until interrupted.
func runAgent(path string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runAgentCtx(ctx, path, false, nil)
}

// runAgentCtx needs a valid agent.yaml with the hub configured: without the pinned hub key every job would be
// rejected, so there is no point in connecting. toFile: log to <state_dir>\agent.log (a Windows service has no
// console). onClient, if set, gets the client before it connects (the Windows service tells it about sleep).
func runAgentCtx(ctx context.Context, path string, toFile bool, onClient func(*agent.Client)) int {
	cfg, issues, found, err := policy.Load(path)
	switch {
	case err != nil:
		fmt.Fprintf(os.Stderr, "config %s: %v\n", path, err)
		return 2
	case !found:
		fmt.Fprintf(os.Stderr, "config %s: not found - run needs hub.url and hub.public_key\n", path)
		return 2
	case len(issues) > 0:
		fmt.Fprintf(os.Stderr, "config %s has %d issue(s) - run check-config\n", path, len(issues))
		return 2
	case cfg.Hub.URL == "" || cfg.HubKey() == nil:
		fmt.Fprintf(os.Stderr, "config %s: hub.url and hub.public_key are required for run\n", path)
		return 2
	}
	logger := log.New(os.Stderr, "", log.LstdFlags)
	if toFile {
		logger.SetOutput(serviceLog(cfg.StateDir))
	}
	id, created, err := identity.LoadOrCreate(cfg.StateDir)
	if err != nil {
		logger.Printf("identity in %s: %v", cfg.StateDir, err)
		return 2
	}
	if created {
		logger.Printf("new key pair created")
	}
	if cfg.Target != nil {
		// A proxy instance (design/proxy-agent.md): it speaks for its appliance only. No reboot, containers, packages or
		// self-update - they would act on the container it runs in (4.3: the container's own agent updates the shared
		// binary and restarts the instances); on its own device, in a container of its own, the device's images and
		// its own update are its (ADR-0272, ADR-0273). It installs only through the appliance's own updater, where
		// the driver can (ADR-0205); agent.yaml decides whether it may.
		checker, installer, host, res := targetSetup(ctx, cfg, logger)
		if !res.OK() {
			logger.Printf("target %s: %s %s", cfg.Target.Driver, res.Code, res.Detail)
			return 2
		}
		client := agent.NewClient(cfg, id, version, host, checker, logger)
		if installer != nil {
			client.Installer = installer
		}
		where := cfg.Target.Address
		if cfg.Target.FromFiles() {
			where = "its files below " + cfg.Target.Root
			onItsDevice(client, cfg, path, logger)
		} else {
			client.Software = agent.NewSoftware(cfg, logger.Printf) // the services an appliance lists itself (ADR-0290)
		}
		logger.Printf("vordr-agent %s, node %s for %s at %s, fingerprint %s, hub %s, verbs %v", version, cfg.Node,
			cfg.Target.Driver, where, id.Fingerprint(), cfg.Hub.URL, client.Verbs())
		if onClient != nil {
			onClient(client)
		}
		client.Run(ctx)
		client.WaitRuns() // a stop request does not cut an appliance's install short
		return 0
	}
	host := facts.Collect(ctx, runner.Exec{})
	client := agent.NewClient(cfg, id, version, host, agent.System(host, true, cfg.Install), logger)
	client.Installer = agent.SystemInstaller(host, cfg.Install)
	client.Health = agent.NewHealth(cfg.Health)
	client.Rebooter = agent.NewRebooter(cfg, client.Installer)
	client.Containers = agent.NewContainers()
	if cfg.Packages.InventoryOn() {
		client.Inventory = agent.Inventory(cfg, cfg.StateDir, version, logger, time.Now)
		client.Packages = agent.NewPackageUpdates(cfg.Packages)
		client.Images = agent.NewImageUpdates(cfg) // ADR-0119: only with image:<project>/<service> in allowed_scopes
	}
	client.SecurityInventory = agent.SecurityInventory(cfg, version) // Windows only (ADR-0215)
	client.Readings = agent.Readings(cfg)                            // free space and watched folders (ADR-0237)
	client.Remover = agent.NewDotnetRemover(cfg, version)            // only with remove.unused_dotnet (ADR-0228)
	if client.Remover == nil && cfg.Remove.UnusedDotnet {
		logger.Printf("removing .NET off: the agent runs without administrator rights")
	}
	client.OlderRemover = agent.NewOlderRemover(cfg) // only with remove.older_copies (ADR-0236)
	if client.OlderRemover == nil && cfg.Remove.OlderCopies {
		logger.Printf("removing older copies off: the agent runs without administrator rights")
	}
	client.RunnerRemover = agent.NewRunnerRemover(cfg) // only with remove.older_runner_versions (ADR-0238)
	if client.RunnerRemover == nil && cfg.Remove.OlderRunnerVersions {
		logger.Printf("removing older runner versions off: the agent runs without administrator rights")
	}
	client.OldFiles = agent.NewOldFilesRemover(cfg) // only with remove_old in storage.folders (ADR-0248)
	if client.OldFiles == nil && slices.ContainsFunc(cfg.Storage.Folders, func(f policy.StorageFolder) bool { return f.RemoveOld }) {
		logger.Printf("deleting old files off: the agent runs without administrator rights")
	}
	// Investigations and detection run only where agent.yaml turns them on (ADR-0252, ADR-0251).
	if cfg.Investigate != nil {
		client.Investigations = agent.NewInvestigations(cfg.Investigate,
			&investigate.Runner{Config: cfg.Investigate, StateDir: cfg.StateDir, GOOS: runtime.GOOS, Now: time.Now, Log: logger})
	}
	client.Detection = agent.NewDetection(cfg.Detection.Enabled && winevents.Supported(),
		func(ctx context.Context) agent.EventSource {
			return winevents.Start(ctx, detection.Catalog, cfg.Detection.MaxEventsPerMinute, time.Now)
		})
	client.Live = agent.NewLive(cfg, live.NewHost())        // only with live.enabled (ADR-0256)
	client.Software = agent.NewSoftware(cfg, logger.Printf) // only with software (ADR-0288)
	updater, why := agent.NewSelfUpdate(cfg, path)
	client.Updater = updater
	if updater == nil && cfg.AgentUpdate.Enabled {
		logger.Printf("self-update off: %s", why)
	}
	client.Backups, why = agent.NewGuestBackups(cfg)
	if why != "" {
		logger.Printf("guest backups off: %s", why)
	}
	logger.Printf("vordr-agent %s, node %s, fingerprint %s, hub %s, verbs %v", version, cfg.Node, id.Fingerprint(),
		cfg.Hub.URL, client.Verbs())
	if onClient != nil {
		onClient(client)
	}
	go announcePower(ctx, client, logger) // not for a proxy instance: its appliance does not sleep with this host
	client.Run(ctx)
	client.WaitRuns() // a stop request does not cut an install run short
	return 0
}
