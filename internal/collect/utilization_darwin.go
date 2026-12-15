//go:build darwin

package collect

const utilizationSource = "darwin_top_vm_stat"

// cpuUtilization uses the second sample of `top -l 2 -s 1`, which
// covers a 1 second window. The first sample is since boot and is
// discarded by the parser taking the last CPU usage line.
func cpuUtilization() (float64, int, bool) {
	out, err := runCmd("top", "-l", "2", "-n", "0", "-s", "1")
	if err != nil {
		return 0, 0, false
	}
	idle, ok := parseTopCPUIdle(out)
	if !ok || idle < 0 || idle > 100 {
		return 0, 0, false
	}
	return 100 - idle, 1000, true
}

// memoryUtilization approximates available memory from vm_stat
// (free plus speculative plus purgeable pages) against total
// physical memory. Documented approximation, not an exact figure.
func memoryUtilization() (float64, uint64, uint64, bool) {
	totalMB := totalMemoryMB()
	if totalMB == 0 {
		return 0, 0, 0, false
	}
	out, err := runCmd("vm_stat")
	if err != nil {
		return 0, 0, 0, false
	}
	availableMB, ok := parseVMStatAvailableMB(out)
	if !ok || availableMB > totalMB {
		return 0, 0, 0, false
	}
	pct := float64(totalMB-availableMB) / float64(totalMB) * 100
	return pct, totalMB, availableMB, true
}
