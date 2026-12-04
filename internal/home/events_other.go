//go:build !linux

package home

import (
	"context"
	"time"
)

func watchEventsLinux(_ context.Context, _, _ string, _ time.Duration, _, _, _ int) (<-chan WatchEvent, error) {
	return nil, ErrUnsupportedOS
}
