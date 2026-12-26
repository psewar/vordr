package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/psewar/vordr/internal/agent"
	"github.com/psewar/vordr/internal/readings"
)

// storage prints what the agent would report about this host's space (ADR-0237), with the largest subfolders of each
// folder: the way to try an entry of agent.yaml. It only reads and asks no hub.
func storage(cfgPath string, out io.Writer) int {
	cfg, ok := loadPolicy(cfgPath)
	if !ok {
		return 2
	}
	if cfg.Target != nil && !cfg.Target.FromFiles() { // one in a container on its device reports its volumes (ADR-0271)
		fmt.Fprintln(os.Stderr, "storage: this agent.yaml is of an instance for an appliance (target), which reports no "+
			"space; take the agent.yaml of the host's own agent")
		return 2
	}
	if !readings.Supported() {
		fmt.Fprintln(os.Stderr, "storage: built for Linux and Windows only")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), agent.ReadingsTimeout)
	defer cancel()
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(readings.Local(ctx, agent.ReadingsOptions(cfg), time.Now())); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}
