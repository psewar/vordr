//go:build linux

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/psewar/vordr/internal/agent"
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return s.Run(ctx)
}
