//go:build linux

package hoststats

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func Read(device string) (Sample, error) {
	s, err := readFS(os.DirFS("/"), device)
	if err != nil {
		return Sample{}, err
	}
	var disk syscall.Statfs_t
	if err = syscall.Statfs("/", &disk); err != nil {
		return Sample{}, err
	}
	s.DiskTotal = int64(disk.Blocks) * disk.Bsize
	s.DiskAvailable = int64(disk.Bavail) * disk.Bsize
	s.At = time.Now().UnixMilli()
	return s, s.Validate(time.Now())
}

func defaultDevice(root fs.FS) (string, error) {
	routes, err := fs.ReadFile(root, "proc/net/route")
	if err != nil {
		return "", err
	}
	chosen := ""
	best := int64(1 << 62)
	for _, line := range strings.Split(string(routes), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		flags, e := strconv.ParseInt(fields[3], 16, 64)
		metric, m := strconv.ParseInt(fields[6], 10, 64)
		if e != nil || m != nil || flags&1 == 0 || metric >= best {
			continue
		}
		best = metric
		chosen = fields[0]
	}
	if !validDevice(chosen) {
		return "", errors.New("specify NEXUS_INTERFACE when no IPv4 default route exists")
	}
	return chosen, nil
}

func readFS(root fs.FS, device string) (Sample, error) {
	var s Sample
	var err error
	if device == "" {
		device, err = defaultDevice(root)
		if err != nil {
			return s, err
		}
	}
	if !validDevice(device) {
		return s, errors.New("invalid interface")
	}
	s.Device = device
	read := func(name string) string {
		if err != nil {
			return ""
		}
		var data []byte
		data, err = fs.ReadFile(root, name)
		return strings.TrimSpace(string(data))
	}
	boot := read("proc/sys/kernel/random/boot_id")
	if boot == "" {
		return s, errors.New("missing boot ID")
	}
	digest := sha256.Sum256([]byte(boot))
	s.Boot = hex.EncodeToString(digest[:16])
	cpu := strings.Fields(strings.SplitN(read("proc/stat"), "\n", 2)[0])
	if len(cpu) < 9 || cpu[0] != "cpu" {
		return s, errors.New("invalid cpu counters")
	}
	// guest and guest_nice are already included in user and nice.
	for i, v := range cpu[1:9] {
		n, e := strconv.ParseInt(v, 10, 64)
		if e != nil {
			return s, e
		}
		s.CPUTotal += n
		if i == 3 || i == 4 {
			s.CPUIdle += n
		}
	}
	found := 0
	for _, line := range strings.Split(read("proc/meminfo"), "\n") {
		v := strings.Fields(line)
		if len(v) != 3 || v[2] != "kB" || v[0] != "MemTotal:" && v[0] != "MemAvailable:" {
			continue
		}
		n, e := strconv.ParseInt(v[1], 10, 64)
		if e != nil {
			return s, e
		}
		if v[0] == "MemTotal:" {
			s.MemoryTotal = n * 1024
		} else {
			s.MemoryAvailable = n * 1024
		}
		found++
	}
	if found != 2 {
		return s, errors.New("missing memory counters")
	}
	var seconds float64
	if _, e := fmt.Sscan(read("proc/uptime"), &seconds); e != nil {
		return s, e
	}
	s.Uptime = int64(seconds)
	if _, e := fmt.Sscan(read("proc/loadavg"), &s.Load1); e != nil {
		return s, e
	}
	base := "sys/class/net/" + device + "/"
	for _, value := range []struct {
		name string
		out  any
	}{{"ifindex", &s.Index}, {"statistics/rx_bytes", &s.RX}, {"statistics/tx_bytes", &s.TX}} {
		if _, e := fmt.Sscan(read(base+value.name), value.out); e != nil {
			return s, errors.New("cannot read selected network interface")
		}
	}
	return s, err
}
