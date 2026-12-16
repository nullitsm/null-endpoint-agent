package collect

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// UtilizationSample is one DEX-lite utilization sample reported on
// the heartbeat (API_CONTRACT.md section 9.3, migration 0060).
// Every percentage is a pointer: a metric that could not be
// genuinely measured on this platform is omitted and named in
// Unsupported, never reported as zero. Sampling method per platform:
//
//   - Linux: CPU from two /proc/stat reads 250ms apart (busy share
//     of total jiffies, idle plus iowait counted idle), memory from
//     /proc/meminfo MemTotal and MemAvailable, disk from the same
//     statfs data inventory collects (fullest filesystem).
//   - macOS: CPU from the second sample of `top -l 2` (100 minus
//     idle percent over a 1 second window), memory approximated
//     from vm_stat free plus speculative plus purgeable pages
//     against hw.memsize, disk from df (fullest volume).
//   - Windows: CPU from CIM Win32_Processor LoadPercentage (an
//     instantaneous reading, no sample window), memory from CIM
//     Win32_OperatingSystem total and free physical memory, disk
//     from wmic logicaldisk (fullest fixed drive).
//
// The sample rides the 30-minute heartbeat. It is a point sample,
// not a live feed, and the backend labels it stale after 90 minutes.
type UtilizationSample struct {
	SampledAt         time.Time `json:"sampled_at"`
	CPUPercent        *float64  `json:"cpu_percent,omitempty"`
	MemoryPercent     *float64  `json:"memory_percent,omitempty"`
	MemoryTotalMB     *uint64   `json:"memory_total_mb,omitempty"`
	MemoryAvailableMB *uint64   `json:"memory_available_mb,omitempty"`
	DiskPercent       *float64  `json:"disk_percent,omitempty"`
	DiskMountPoint    string    `json:"disk_mount_point,omitempty"`
	DiskTotalMB       *uint64   `json:"disk_total_mb,omitempty"`
	DiskFreeMB        *uint64   `json:"disk_free_mb,omitempty"`
	SampleWindowMS    *int      `json:"sample_window_ms,omitempty"`
	// Battery (candidate 11): BatteryPresent is a pointer because
	// "not reported" (older agent, or battery measurement failed
	// and is named in Unsupported) differs from "platform reports
	// no battery" (false). Percent/state/health/cycles are set
	// only when genuinely measured; health only when the platform
	// reports full-charge and design capacity. See battery.go.
	BatteryPresent       *bool    `json:"battery_present,omitempty"`
	BatteryPercent       *float64 `json:"battery_percent,omitempty"`
	BatteryState         string   `json:"battery_state,omitempty"`
	BatteryHealthPercent *float64 `json:"battery_health_percent,omitempty"`
	BatteryCycleCount    *int     `json:"battery_cycle_count,omitempty"`
	Source               string   `json:"source,omitempty"`
	Unsupported          []string `json:"unsupported,omitempty"`
}

// SampleUtilization measures what this platform can genuinely
// measure and returns nil when nothing at all could be measured, so
// the heartbeat simply carries no sample rather than a fake one.
func SampleUtilization() *UtilizationSample {
	sample := &UtilizationSample{
		SampledAt: time.Now().UTC(),
		Source:    utilizationSource,
	}
	if pct, windowMS, ok := cpuUtilization(); ok {
		pct = roundPercent(pct)
		sample.CPUPercent = &pct
		if windowMS > 0 {
			sample.SampleWindowMS = &windowMS
		}
	} else {
		sample.Unsupported = append(sample.Unsupported, "cpu")
	}
	if pct, totalMB, availableMB, ok := memoryUtilization(); ok {
		pct = roundPercent(pct)
		sample.MemoryPercent = &pct
		if totalMB > 0 {
			sample.MemoryTotalMB = &totalMB
			sample.MemoryAvailableMB = &availableMB
		}
	} else {
		sample.Unsupported = append(sample.Unsupported, "memory")
	}
	if disk, pct, ok := fullestDisk(disks()); ok {
		pct = roundPercent(pct)
		sample.DiskPercent = &pct
		sample.DiskMountPoint = disk.MountPoint
		totalMB, freeMB := disk.TotalMB, disk.FreeMB
		sample.DiskTotalMB = &totalMB
		sample.DiskFreeMB = &freeMB
	} else {
		sample.Unsupported = append(sample.Unsupported, "disk")
	}
	if reading, ok := batteryReading(); ok {
		present := reading.Present
		sample.BatteryPresent = &present
		if reading.Present {
			sample.BatteryPercent = reading.Percent
			sample.BatteryState = reading.State
			sample.BatteryHealthPercent = reading.HealthPercent
			sample.BatteryCycleCount = reading.CycleCount
		}
	} else {
		sample.Unsupported = append(sample.Unsupported, "battery")
	}
	if sample.CPUPercent == nil && sample.MemoryPercent == nil && sample.DiskPercent == nil &&
		sample.BatteryPercent == nil {
		return nil
	}
	return sample
}

func roundPercent(pct float64) float64 {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return math.Round(pct*10) / 10
}

// fullestDisk returns the disk with the highest used percent.
// Disks with no reported total are skipped: unknown capacity is not
// zero usage.
func fullestDisk(list []Disk) (Disk, float64, bool) {
	var best Disk
	bestPct := -1.0
	for _, d := range list {
		if d.TotalMB == 0 {
			continue
		}
		free := d.FreeMB
		if free > d.TotalMB {
			free = d.TotalMB
		}
		pct := float64(d.TotalMB-free) / float64(d.TotalMB) * 100
		if pct > bestPct {
			best, bestPct = d, pct
		}
	}
	if bestPct < 0 {
		return Disk{}, 0, false
	}
	return best, bestPct, true
}

// --- Parsers (shared so every platform's parsing is unit tested) ---

// parseProcStatCPU parses the aggregate "cpu" line of /proc/stat
// into total and idle (idle plus iowait) jiffies.
func parseProcStatCPU(text string) (total, idle uint64, ok bool) {
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[0] != "cpu" {
			continue
		}
		var values []uint64
		for _, f := range fields[1:] {
			n, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			values = append(values, n)
			total += n
		}
		// user nice system idle iowait irq softirq steal ...
		idle = values[3]
		if len(values) > 4 {
			idle += values[4]
		}
		return total, idle, total > 0
	}
	return 0, 0, false
}

// cpuPercentBetween computes busy percent between two /proc/stat
// readings. Counter wrap or a zero-length interval is not ok.
func cpuPercentBetween(total1, idle1, total2, idle2 uint64) (float64, bool) {
	if total2 <= total1 || idle2 < idle1 {
		return 0, false
	}
	deltaTotal := float64(total2 - total1)
	deltaIdle := float64(idle2 - idle1)
	if deltaIdle > deltaTotal {
		return 0, false
	}
	return (1 - deltaIdle/deltaTotal) * 100, true
}

// parseMeminfo parses MemTotal and MemAvailable (kB) from
// /proc/meminfo into used percent and MB totals.
func parseMeminfo(text string) (pct float64, totalMB, availableMB uint64, ok bool) {
	var totalKB, availableKB uint64
	var haveTotal, haveAvailable bool
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB, haveTotal = n, true
		case "MemAvailable:":
			availableKB, haveAvailable = n, true
		}
	}
	if !haveTotal || !haveAvailable || totalKB == 0 || availableKB > totalKB {
		return 0, 0, 0, false
	}
	pct = float64(totalKB-availableKB) / float64(totalKB) * 100
	return pct, totalKB / 1024, availableKB / 1024, true
}

// parseTopCPUIdle extracts the idle percent from the last
// "CPU usage:" line of `top -l 2` output (the second sample covers
// the interval; the first is since boot and is discarded).
func parseTopCPUIdle(text string) (idlePct float64, ok bool) {
	found := false
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "CPU usage:") {
			continue
		}
		for _, part := range strings.Split(line, ",") {
			part = strings.TrimSpace(part)
			if !strings.HasSuffix(part, "idle") {
				continue
			}
			value := strings.TrimSpace(strings.TrimSuffix(part, "idle"))
			value = strings.TrimSuffix(value, "%")
			if n, err := strconv.ParseFloat(value, 64); err == nil {
				idlePct, found = n, true
			}
		}
	}
	return idlePct, found
}

// parseVMStatAvailableMB approximates available memory from vm_stat:
// free plus speculative plus purgeable pages. This is an
// approximation of reclaimable memory, documented as such; it is
// not presented as an exact kernel figure.
func parseVMStatAvailableMB(text string) (availableMB uint64, ok bool) {
	var pageSize uint64 = 4096
	var pages uint64
	seen := false
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "page size of") {
			fields := strings.Fields(line)
			for i, f := range fields {
				if f == "of" && i+1 < len(fields) {
					if n, err := strconv.ParseUint(fields[i+1], 10, 64); err == nil && n > 0 {
						pageSize = n
					}
				}
			}
			continue
		}
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		switch strings.TrimSpace(key) {
		case "Pages free", "Pages speculative", "Pages purgeable":
			n, err := strconv.ParseUint(strings.Trim(strings.TrimSpace(value), "."), 10, 64)
			if err != nil {
				continue
			}
			pages += n
			seen = true
		}
	}
	if !seen {
		return 0, false
	}
	return pages * pageSize / (1024 * 1024), true
}

// parseWindowsUtilization parses the key=value lines the Windows
// CIM query prints: cpu (LoadPercentage), mem_total_kb,
// mem_free_kb. Missing keys leave that metric unmeasured.
func parseWindowsUtilization(text string) (cpuPct float64, cpuOK bool, memPct float64, memTotalMB, memAvailableMB uint64, memOK bool) {
	var totalKB, freeKB uint64
	var haveTotal, haveFree bool
	for _, line := range strings.Split(text, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "cpu":
			if n, err := strconv.ParseFloat(value, 64); err == nil && n >= 0 && n <= 100 {
				cpuPct, cpuOK = n, true
			}
		case "mem_total_kb":
			if n, err := strconv.ParseUint(value, 10, 64); err == nil {
				totalKB, haveTotal = n, true
			}
		case "mem_free_kb":
			if n, err := strconv.ParseUint(value, 10, 64); err == nil {
				freeKB, haveFree = n, true
			}
		}
	}
	if haveTotal && haveFree && totalKB > 0 && freeKB <= totalKB {
		memPct = float64(totalKB-freeKB) / float64(totalKB) * 100
		memTotalMB = totalKB / 1024
		memAvailableMB = freeKB / 1024
		memOK = true
	}
	return cpuPct, cpuOK, memPct, memTotalMB, memAvailableMB, memOK
}
