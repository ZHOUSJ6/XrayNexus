package hoststats

import (
	"testing"
	"testing/fstest"
	"time"
)

func TestCounters(t *testing.T) {
	fs := fstest.MapFS{}
	for file, data := range map[string]string{
		"proc/net/route":                 "eth0 00000000 00000000 0001 0 0 9 00000000\nens3 00000000 00000000 0003 0 0 3 00000000\n",
		"proc/sys/kernel/random/boot_id": "sample", "proc/stat": "cpu 1 2 3 4 5 6 7 8 90 90\n",
		"proc/meminfo": "MemTotal: 100 kB\nMemAvailable: 45 kB\n", "proc/uptime": "530.20 210.2", "proc/loadavg": "1.23 0.05",
		"sys/class/net/ens3/ifindex": "2", "sys/class/net/ens3/statistics/rx_bytes": "10000", "sys/class/net/ens3/statistics/tx_bytes": "9000",
	} {
		fs[file] = &fstest.MapFile{Data: []byte(data)}
	}
	s, e := readFS(fs, "")
	if e != nil || s.Device != "ens3" || s.Index != 2 || s.RX != 10000 || s.TX != 9000 || s.CPUIdle != 9 || s.CPUTotal != 36 || s.MemoryAvailable != 45*1024 {
		t.Fatal(s, e)
	}
	if _, e = readFS(fs, "../../etc/passwd"); e == nil {
		t.Fatal("path accepted")
	}
	if _, e = readFS(fs, "eth0"); e == nil {
		t.Fatal("silently switched interface")
	}
	real, e := Read("lo")
	if e != nil || real.Validate(time.Now()) != nil {
		t.Fatal("invalid live sample", e)
	}
}
