package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/psewar/vordr/internal/identity"
	"github.com/psewar/vordr/internal/policy"
)

// What install-service decides and how it changes things, apart from the Windows service manager, so that it is tested
// on every platform (service_windows.go uses it).

type configAction int

const (
	configNew     configAction = iota // no agent.yaml installed yet: the given one is copied
	configSame                        // the installed file is the given one, or identical: nothing to copy
	configReplace                     // it differs and --replace-config names the reason: kept as backup, then replaced
)

// configPlan: what install-service does with the installed agent.yaml.
type configPlan struct {
	action configAction
	backup string   // configReplace: where the installed file is kept
	diff   []string // configReplace: the lines that change
}

// planConfig compares the installed agent.yaml with the given one. Changing a host's local policy is a decision, not a
// side effect of an update (ADR-0006): a different file is replaced only with a reason, as install-agent.sh does on
// Linux. Without one, the error names the state and the next step; nothing has changed then.
func planConfig(installed, given, reason string, now time.Time) (configPlan, error) {
	if strings.EqualFold(filepath.Clean(installed), filepath.Clean(given)) {
		return configPlan{action: configSame}, nil
	}
	_, err := os.Stat(installed)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return configPlan{action: configNew}, nil
	case err != nil:
		return configPlan{}, fmt.Errorf("cannot read %s: %v - nothing changed", installed, err)
	}
	old, err := os.ReadFile(installed)
	if err != nil {
		return configPlan{}, fmt.Errorf("cannot read %s: %v - nothing changed", installed, err)
	}
	want, err := os.ReadFile(given)
	if err != nil {
		return configPlan{}, fmt.Errorf("cannot read %s: %v - nothing changed", given, err)
	}
	if string(old) == string(want) {
		return configPlan{action: configSame}, nil
	}
	if reason == "" {
		return configPlan{}, fmt.Errorf("%s exists and differs from %s - compare them and decide yourself, "+
			"or replace it with --replace-config \"<reason>\"; nothing changed", installed, given)
	}
	return configPlan{action: configReplace, backup: installed + ".bak-" + now.Format("20060102-150405"),
		diff: lineDiff(old, want)}, nil
}

// lineDiff lists the lines that differ, "-" with the line number in a, "+" with the one in b, in file order (longest
// common subsequence; agent.yaml is short).
func lineDiff(a, b []byte) []string {
	x, y := lines(a), lines(b)
	// common[i][j]: length of the longest common subsequence of x[i:] and y[j:]
	common := make([][]int, len(x)+1)
	for i := range common {
		common[i] = make([]int, len(y)+1)
	}
	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				common[i][j] = common[i+1][j+1] + 1
			} else {
				common[i][j] = max(common[i+1][j], common[i][j+1])
			}
		}
	}
	var out []string
	for i, j := 0, 0; i < len(x) || j < len(y); {
		switch {
		case i < len(x) && j < len(y) && x[i] == y[j]:
			i, j = i+1, j+1
		case i < len(x) && (j == len(y) || common[i+1][j] >= common[i][j+1]):
			out = append(out, fmt.Sprintf("-%4d  %s", i+1, x[i]))
			i++
		default:
			out = append(out, fmt.Sprintf("+%4d  %s", j+1, y[j]))
			j++
		}
	}
	if len(out) == 0 && string(a) != string(b) {
		out = append(out, "      (only line endings or the final newline differ)")
	}
	return out
}

func lines(b []byte) []string {
	s := strings.TrimSuffix(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// serviceChecks is what install-service asks first, and refuses on before it changes anything (exit 2): administrator
// rights, an agent.yaml that is usable and names a hub, the folders of the service (ADR-0283), and the hub with its
// key (ADR-0170). The folders come before the hub: hub-check already reads state_dir, and nothing is read from a
// folder nobody has looked at.
type serviceChecks struct {
	elevated   bool
	folders    folderCheck
	configDir  string                   // where the service reads agent.yaml
	programDir string                   // where its binary goes
	hubCheck   func(cfgPath string) int // hub-check's exit code for the agent.yaml at cfgPath
}

// run asks in that order. refused is what to print when install-service may not go on; otherwise cfg is the policy of
// the agent.yaml at cfgPath and folders are the folders to take, which install-service cannot go on without.
func (s serviceChecks) run(cfgPath string) (cfg policy.Config, folders []serviceFolder, refused []string) {
	if !s.elevated {
		return cfg, nil, []string{"install-service: run it as administrator (it creates a LocalSystem service)"}
	}
	cfg, issues, found, err := policy.Load(cfgPath)
	switch {
	case err != nil || !found || len(issues) > 0:
		return cfg, nil, []string{"install-service: " + cfgPath + " is not usable - run check-config"}
	case cfg.Hub.URL == "" || cfg.HubKey() == nil:
		return cfg, nil, []string{"install-service: " + cfgPath + " needs hub.url and hub.public_key"}
	}
	folders = serviceFolders(s.configDir, cfg.StateDir, s.programDir)
	if lines := s.folders.refusal(folders); lines != nil {
		return cfg, nil, lines
	}
	if refusal := hubCheckRefusal(s.hubCheck(cfgPath), cfgPath); refusal != "" {
		return cfg, nil, []string{refusal}
	}
	return cfg, folders, nil
}

// step: one change install-service makes. undo puts back what do changed; nil when there is nothing to put back
// (an additive step such as installing PowerShell 7, or one before the service was touched).
type step struct {
	what string
	do   func() error
	undo func() error
}

// applied: how apply ended. failed is "" when every step ran.
type applied struct {
	failed string
	err    error
	stuck  []string // undos that failed, with the reason: these changes are still in place
}

// apply runs the steps in order. At the first failure it undoes the steps that ran, the failed one included (it may
// have changed something half-way), last first, and goes on past an undo that fails; the caller then states the
// resulting state as the service manager reports it.
func apply(steps []step, out, errOut io.Writer) applied {
	for n, st := range steps {
		err := st.do()
		if err == nil {
			fmt.Fprintln(out, "ok     "+st.what)
			continue
		}
		fmt.Fprintf(errOut, "failed %s: %v\n", st.what, err)
		res := applied{failed: st.what, err: err}
		for k := n; k >= 0; k-- {
			u := steps[k]
			if u.undo == nil {
				continue
			}
			if err := u.undo(); err != nil {
				fmt.Fprintf(errOut, "STUCK  %s: %v\n", u.what, err)
				res.stuck = append(res.stuck, fmt.Sprintf("%s: %v", u.what, err))
				continue
			}
			fmt.Fprintln(out, "undone "+u.what)
		}
		return res
	}
	return applied{}
}

// identityStep loads the agent's key pair from state_dir, or creates it there, and hands it to the caller through id.
// install-service runs it after state_dir is restricted to SYSTEM and administrators (DPAPI's machine scope does not
// keep local users from the key, the folder's ACL does) and before the service starts. The service then loads this
// key, so the fingerprint install-service prints is the one the hub will show; left to the service, the key would only
// appear once it runs, after install-service has printed its hint. A key created here stays if a later step fails, as
// it stays on uninstall-service: it is no change to the service.
func identityStep(stateDir string, id **identity.Identity) step {
	return step{what: "identity in " + stateDir,
		do: func() error {
			got, _, err := identity.LoadOrCreate(stateDir)
			if err != nil {
				return err
			}
			*id = got
			return nil
		}}
}

// approvalHint: the lines install-service ends with, this agent's fingerprint and the command to run at the hub, as
// install-agent.sh ends on Linux.
func approvalHint(node, fingerprint string) string {
	return fmt.Sprintf("       node %s, fingerprint %s\n"+
		"A new host waits for approval; at the hub, after comparing (an approved host keeps its approval):\n"+
		"  vordr-hub approve %s --fingerprint %s\n", node, fingerprint, node, fingerprint)
}

// logLine appends one line to <state_dir>\agent.log, the agent's log on Windows, and says whether it got there.
func logLine(stateDir, msg string) error {
	f, err := os.OpenFile(filepath.Join(stateDir, "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := log.New(f, "", log.LstdFlags).Output(1, msg); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
