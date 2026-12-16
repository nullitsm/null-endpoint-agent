//go:build linux

package collect

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// batteryReading reads the first BAT* supply under
// /sys/class/power_supply. No BAT directory means the platform
// reports no battery: Present=false, never 0 percent. A BAT
// directory whose capacity cannot be read is not ok, so the caller
// names battery unsupported instead of guessing.
func batteryReading() (BatteryReading, bool) {
	entries, err := os.ReadDir("/sys/class/power_supply")
	if err != nil {
		return BatteryReading{}, false
	}
	var batteries []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "BAT") {
			batteries = append(batteries, entry.Name())
		}
	}
	if len(batteries) == 0 {
		return BatteryReading{Present: false}, true
	}
	sort.Strings(batteries)
	dir := filepath.Join("/sys/class/power_supply", batteries[0])
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return ""
		}
		return string(data)
	}
	full, design := read("charge_full"), read("charge_full_design")
	if strings.TrimSpace(full) == "" || strings.TrimSpace(design) == "" {
		full, design = read("energy_full"), read("energy_full_design")
	}
	return parseLinuxBattery(
		read("capacity"), read("status"), full, design, read("cycle_count"),
	)
}
