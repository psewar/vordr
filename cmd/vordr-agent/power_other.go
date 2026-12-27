//go:build !linux

package main

import (
	"context"
	"log"

	"github.com/psewar/vordr/internal/agent"
)

// announcePower: on Windows the service tells the hub (service_windows.go).
func announcePower(context.Context, *agent.Client, *log.Logger) {}
