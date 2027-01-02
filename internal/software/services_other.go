//go:build !windows

package software

import (
	"context"

	"github.com/psewar/vordr/internal/runner"
)

func hostServices(ctx context.Context, patterns []string) ([]Entry, bool) {
	return systemdServices(runner.Exec{})(ctx, patterns)
}
