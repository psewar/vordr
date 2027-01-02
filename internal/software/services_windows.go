//go:build windows

package software

import (
	"context"

	"github.com/psewar/vordr/internal/live"
)

func hostServices(_ context.Context, patterns []string) ([]Entry, bool) {
	return listedServices(live.NewHost(), patterns)
}
