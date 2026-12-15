package collect

import (
	"encoding/json"
	"strings"
	"testing"
)

// Parser fixtures below are synthetic strings shaped like the real
// OS outputs; they test parsing only and are never reported as
// measurements.

func TestParseProcStatAndCPUPercent(t *testing.T) {
	total1, idle1, ok := parseProcStatCPU("cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0 0 0\n")
	if !ok || total1 != 1000 || idle1 != 800 {
		t.Fatalf("parse: total=%d idle=%d ok=%v", total1, idle1, ok)
	}
	total2, idle2, ok := parseProcStatCPU("cpu  150 0 150 900 0 0 0 0 0 0\n")
	if !ok {
		t.Fatal("second parse failed")
	}
	pct, ok := cpuPercentBetween(total1, idle1, total2, idle2)
	if !ok || pct != 50 {
		t.Fatalf("cpu percent: %v ok=%v, want 50", pct, ok)
	}
	if _, ok := cpuPercentBetween(total2, idle2, total1, idle1); ok {
		t.Fatal("counter going backwards must not be ok")
	}
	if _, _, ok := parseProcStatCPU("intr 123\n"); ok {
		t.Fatal("missing cpu line must not be ok")
	}
}

func TestParseMeminfo(t *testing.T) {
	pct, totalMB, availableMB, ok := parseMeminfo(
		"MemTotal:       16384000 kB\nMemFree:         1024000 kB\nMemAvailable:    8192000 kB\n")
	if !ok || pct != 50 || totalMB != 16000 || availableMB != 8000 {
		t.Fatalf("meminfo: pct=%v total=%d avail=%d ok=%v", pct, totalMB, availableMB, ok)
	}
	if _, _, _, ok := parseMeminfo("MemTotal: 16384000 kB\n"); ok {
		t.Fatal("missing MemAvailable must not be ok")
	}
}

func TestParseTopCPUIdleUsesLastSample(t *testing.T) {
	text := "Processes: 400 total\nCPU usage: 10.0% user, 5.0% sys, 85.0% idle\n" +
		"Processes: 401 total\nCPU usage: 30.0% user, 10.0% sys, 60.0% idle\n"
	idle, ok := parseTopCPUIdle(text)
	if !ok || idle != 60 {
		t.Fatalf("top idle: %v ok=%v, want 60", idle, ok)
	}
	if _, ok := parseTopCPUIdle("no cpu line\n"); ok {
		t.Fatal("missing CPU usage line must not be ok")
	}
}

func TestParseVMStatAvailable(t *testing.T) {
	text := "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n" +
		"Pages free:                               10000.\n" +
		"Pages speculative:                         2000.\n" +
		"Pages purgeable:                           3000.\n" +
		"Pages active:                             50000.\n"
	availableMB, ok := parseVMStatAvailableMB(text)
	// (10000+2000+3000) pages * 16384 bytes = 234.375 MB -> 234.
	if !ok || availableMB != 234 {
		t.Fatalf("vm_stat available: %d ok=%v, want 234", availableMB, ok)
	}
	if _, ok := parseVMStatAvailableMB("Pages active: 50000.\n"); ok {
		t.Fatal("no reclaimable pages reported must not be ok")
	}
}

func TestParseWindowsUtilization(t *testing.T) {
	cpuPct, cpuOK, memPct, totalMB, availableMB, memOK := parseWindowsUtilization(
		"cpu=37\r\nmem_total_kb=16384000\r\nmem_free_kb=4096000\r\n")
	if !cpuOK || cpuPct != 37 || !memOK || memPct != 75 || totalMB != 16000 || availableMB != 4000 {
		t.Fatalf("windows: cpu=%v/%v mem=%v total=%d avail=%d ok=%v",
			cpuPct, cpuOK, memPct, totalMB, availableMB, memOK)
	}
	// Missing CPU leaves CPU unmeasured, never zero.
	_, cpuOK, _, _, _, memOK = parseWindowsUtilization("mem_total_kb=1024\nmem_free_kb=512\n")
	if cpuOK || !memOK {
		t.Fatalf("missing cpu: cpuOK=%v memOK=%v", cpuOK, memOK)
	}
}

func TestFullestDisk(t *testing.T) {
	disk, pct, ok := fullestDisk([]Disk{
		{Device: "/dev/a", MountPoint: "/", TotalMB: 1000, FreeMB: 500},
		{Device: "/dev/b", MountPoint: "/data", TotalMB: 1000, FreeMB: 100},
		{Device: "/dev/c", MountPoint: "/unknown", TotalMB: 0, FreeMB: 0},
	})
	if !ok || disk.MountPoint != "/data" || pct != 90 {
		t.Fatalf("fullest: %+v pct=%v ok=%v", disk, pct, ok)
	}
	if _, _, ok := fullestDisk(nil); ok {
		t.Fatal("no disks must not be ok")
	}
}

func TestSampleUtilizationShape(t *testing.T) {
	sample := SampleUtilization()
	if sample == nil {
		t.Skip("no metric measurable on this host; nil sample is the honest result")
	}
	if sample.Source == "" {
		t.Fatal("sample must name its measurement source")
	}
	for _, pct := range []*float64{sample.CPUPercent, sample.MemoryPercent, sample.DiskPercent} {
		if pct != nil && (*pct < 0 || *pct > 100) {
			t.Fatalf("percent out of range: %v", *pct)
		}
	}
	// A metric is either measured or named unsupported, never both,
	// and an unmeasured metric is absent from the JSON, not zero.
	measured := map[string]bool{
		"cpu":    sample.CPUPercent != nil,
		"memory": sample.MemoryPercent != nil,
		"disk":   sample.DiskPercent != nil,
	}
	for _, name := range sample.Unsupported {
		if measured[name] {
			t.Fatalf("metric %q both measured and unsupported", name)
		}
	}
	data, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	if sample.CPUPercent == nil && strings.Contains(string(data), "cpu_percent") {
		t.Fatalf("unmeasured cpu must be omitted, got %s", data)
	}
}
