//go:build !linux

package hoststats

import "errors"

func Read(device string) (Sample, error) {
	return Sample{}, errors.New("host metrics require Linux")
}
