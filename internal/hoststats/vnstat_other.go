//go:build !linux

package hoststats

import "context"

func ReadVnstat(context.Context, string) (ExternalHistory, error) {
	return ExternalHistory{}, nil
}
