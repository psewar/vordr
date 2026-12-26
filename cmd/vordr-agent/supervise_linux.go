//go:build linux

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/psewar/vordr/internal/agent"
	"github.com/psewar/vordr/internal/policy"
)

// supervise runs the agent in a container (ADR-0273): supervise --exe <path> -- run --config <agent.yaml>. It puts the
// image's binary at <path> unless a newer one is there, then starts and restarts it until the container stops.
func supervise(args []string) int {
	var exe string
	var rest []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--exe" && i+1 < len(args):
			exe = args[i+1]
			i++
		case args[i] == "--":
			rest = args[i+1:]
			i = len(args)
		default:
			fmt.Fprintf(os.Stderr, "supervise: %s does not belong here - supervise --exe <path> -- run --config <agent.yaml>\n", args[i])
			return 2
		}
	}
	logger := log.New(os.Stderr, "supervise: ", log.LstdFlags)
	s, why := agent.NewSupervisor(exe, version, rest, logger)
	if s == nil {
		fmt.Fprintln(os.Stderr, "supervise:", why)
		return 2
	}
	did, err := s.Place()
	if err != nil {
		logger.Printf("%s: %v - the agent does not start", s.Exe, err)
		return 1
	}
	logger.Printf("%s: %s", s.Exe, did)
	resumeGuard(s, configOf(rest), logger)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return s.Run(ctx)
}

// configOf: the agent.yaml the agent's arguments name, as main reads them.
func configOf(args []string) string {
	path := policy.DefaultConfigPath
	for i := 0; i < len(args); i++ {
		if v, ok := strings.CutPrefix(args[i], "--config="); ok {
			path = v
		} else if args[i] == "--config" && i+1 < len(args) {
			path = args[i+1]
			i++
		}
	}
	return path
}

// resumeGuard has the supervisor watch an update the container's stop interrupted. Without it the agent starts all the
// same: a guard that cannot start must not keep a good agent down.
func resumeGuard(s *agent.Supervisor, cfgPath string, logger *log.Logger) {
	cfgPath, err := filepath.Abs(cfgPath)
	if err != nil {
		logger.Printf("update guard not started: %v", err)
		return
	}
	cfg, ok := loadPolicy(cfgPath)
	if !ok {
		logger.Printf("update guard not started: %s is not usable", cfgPath)
		return
	}
	switch job, err := s.ResumeGuard(cfgPath, cfg.StateDir); {
	case err != nil:
		logger.Printf("update guard not started: %v", err)
	case job != "":
		logger.Printf("job %s: its update is not confirmed yet, the update guard watches it again", job)
	}
}
