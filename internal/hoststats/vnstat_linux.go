//go:build linux

package hoststats

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"
)

const maxVnstatOutput = 1 << 20

// ReadVnstat opportunistically reads historical interface counters from local
// vnstat if installed and enabled. Missing vnstat returns an empty history and
// nil error so nodes without vnstat operate silently.
func ReadVnstat(ctx context.Context, device string) (ExternalHistory, error) {
	if os.Getenv("NEXUS_VNSTAT") == "off" || !validDevice(device) {
		return ExternalHistory{}, nil
	}
	bin, err := exec.LookPath("vnstat")
	if err != nil {
		return ExternalHistory{}, nil
	}
	tctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(tctx, bin, "-i", device, "--json")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return ExternalHistory{}, err
	}
	if err := cmd.Start(); err != nil {
		return ExternalHistory{}, err
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, maxVnstatOutput+1))
	waitErr := cmd.Wait()
	if readErr != nil || waitErr != nil {
		if readErr != nil {
			return ExternalHistory{}, readErr
		}
		return ExternalHistory{}, waitErr
	}
	if len(data) > maxVnstatOutput {
		return ExternalHistory{}, errors.New("vnstat output too large")
	}
	return ParseVnstatJSON(bytes.TrimSpace(data), device, time.Now(), time.Local)
}
