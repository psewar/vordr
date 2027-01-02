package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"github.com/psewar/vordr/internal/agent"
	"github.com/psewar/vordr/internal/software"
)

// showSoftware prints what the agent would report about this host's containers and services (ADR-0288), from one look.
// It only reads and asks no hub.
func showSoftware(cfgPath string, out io.Writer) int {
	cfg, ok := loadPolicy(cfgPath)
	if !ok {
		return 2
	}
	if !cfg.Software.On() {
		fmt.Fprintln(os.Stderr, "software: agent.yaml asks for nothing; set software.containers or software.services")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), software.LookTimeout)
	defer cancel()
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(agent.SoftwareReader(cfg, log.New(os.Stderr, "", 0).Printf).Once(ctx, time.Now())); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	return 0
}
