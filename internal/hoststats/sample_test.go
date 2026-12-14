package hoststats

import "testing"

func TestDiff(t *testing.T) {
	before := Sample{At: 1000, Device: "eth0", Boot: "boot", Index: 1, Uptime: 20, RX: 100, TX: 150, CPUTotal: 1000, CPUIdle: 500}
	after := before
	after.At = 6000
	after.RX += 20
	after.TX += 35
	after.CPUTotal += 100
	after.CPUIdle += 75
	got := Diff(before, after)
	if got.RX != 20 || got.TX != 35 || got.Seconds != 5 || got.CPU == nil || *got.CPU != 25 || got.Gap != "" {
		t.Fatal(got)
	}
	for want, mutate := range map[string]func(*Sample){
		"interface": func(s *Sample) { s.Index++ }, "restart": func(s *Sample) { s.Boot = "new" },
		"reset": func(s *Sample) { s.TX = 100 }, "out_of_order": func(s *Sample) { s.At = 1 },
	} {
		s := after
		mutate(&s)
		c := Diff(before, s)
		if c.Gap != want || c.RX != 0 || c.TX != 0 {
			t.Fatal(want, c)
		}
	}
	after.At = 50000
	if v := Diff(before, after); v.Gap != "interval" || v.RX != 20 {
		t.Fatal(v)
	}
}
