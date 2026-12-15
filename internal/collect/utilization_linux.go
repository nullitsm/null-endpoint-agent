//go:build linux

package collect

import (
	"os"
	"time"
)

const utilizationSource = "linux_proc_stat"

// cpuUtilization measures busy percent over a 250ms window from
// two /proc/stat aggregate readings.
func cpuUtilization() (float64, int, bool) {
	first, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	total1, idle1, ok := parseProcStatCPU(string(first))
	if !ok {
		return 0, 0, false
	}
	const window = 250 * time.Millisecond
	time.Sleep(window)
	second, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	total2, idle2, ok := parseProcStatCPU(string(second))
	if !ok {
		return 0, 0, false
	}
	pct, ok := cpuPercentBetween(total1, idle1, total2, idle2)
	return pct, int(window / time.Millisecond), ok
}

func memoryUtilization() (float64, uint64, uint64, bool) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, 0, false
	}
	return parseMeminfo(string(data))
}
