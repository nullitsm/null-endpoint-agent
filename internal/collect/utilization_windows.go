//go:build windows

package collect

import "time"

const utilizationSource = "windows_cim"

// One CIM query serves both CPU and memory within a sample: the
// result is cached for a few seconds so SampleUtilization does not
// spawn PowerShell twice.
var (
	winCacheAt   time.Time
	winCacheText string
)

// Windows CPU and memory come from one CIM query. LoadPercentage
// is an instantaneous reading with no sample window, which is why
// the window is reported as 0 (omitted) rather than invented. A
// metric CIM does not return stays unmeasured and is named
// unsupported by the caller.
func windowsUtilization() (cpuPct float64, cpuOK bool, memPct float64, memTotalMB, memAvailableMB uint64, memOK bool) {
	if time.Since(winCacheAt) < 5*time.Second && winCacheText != "" {
		return parseWindowsUtilization(winCacheText)
	}
	out, err := runCmd("powershell", "-NoProfile", "-Command",
		"$cpu=(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average; "+
			"$os=Get-CimInstance Win32_OperatingSystem; "+
			"\"cpu=$cpu\"; \"mem_total_kb=$($os.TotalVisibleMemorySize)\"; \"mem_free_kb=$($os.FreePhysicalMemory)\"")
	winCacheAt, winCacheText = time.Now(), out
	if err != nil {
		return 0, false, 0, 0, 0, false
	}
	return parseWindowsUtilization(out)
}

func cpuUtilization() (float64, int, bool) {
	cpuPct, cpuOK, _, _, _, _ := windowsUtilization()
	return cpuPct, 0, cpuOK
}

func memoryUtilization() (float64, uint64, uint64, bool) {
	_, _, memPct, totalMB, availableMB, memOK := windowsUtilization()
	return memPct, totalMB, availableMB, memOK
}
