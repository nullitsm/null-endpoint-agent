package collect

import (
	"strconv"
	"strings"
)

// BatteryReading is one battery measurement taken with the DEX-lite
// utilization sample on the heartbeat (late-audit candidate 11).
//
// Honesty rules, same as the rest of the sample:
//   - Present=false means the platform reported no battery (a
//     desktop, a VM). That is a measurement result, not a failure,
//     and it is never reported as 0 percent.
//   - A battery that exists but could not be read leaves the whole
//     reading not-ok; the caller names "battery" in Unsupported.
//   - HealthPercent is set only when the platform reports both a
//     current full-charge capacity and a design capacity. It is
//     never estimated from cycle count or age.
//   - State is the platform's own word, normalized to charging,
//     discharging, full, not_charging, or unknown. Unknown is used
//     only when the platform itself reports an undefined state.
//
// Per platform:
//   - macOS: `pmset -g batt` for percent and state; health and
//     cycle count from `ioreg -rn AppleSmartBattery`
//     (AppleRawMaxCapacity or MaxCapacity against DesignCapacity).
//     Health is omitted when ioreg does not report both capacities.
//   - Linux: /sys/class/power_supply/BAT* capacity, status,
//     charge_full(_design) or energy_full(_design), cycle_count.
//     The first battery directory alphabetically is reported.
//   - Windows: CIM Win32_Battery EstimatedChargeRemaining and
//     BatteryStatus; health only when FullChargeCapacity and
//     DesignCapacity are both non-zero (often absent).
type BatteryReading struct {
	Present       bool
	Percent       *float64
	State         string
	HealthPercent *float64
	CycleCount    *int
}

// --- Parsers (shared so every platform's parsing is unit tested) ---

// parsePMSetBattery parses `pmset -g batt` output. ok=false means
// the output could not be understood at all. A machine with no
// battery prints only the "Now drawing from" line and no
// InternalBattery line: that is Present=false, ok=true.
func parsePMSetBattery(text string) (BatteryReading, bool) {
	if !strings.Contains(text, "drawing from") && !strings.Contains(text, "InternalBattery") {
		return BatteryReading{}, false
	}
	for _, line := range strings.Split(text, "\n") {
		if !strings.Contains(line, "InternalBattery") {
			continue
		}
		reading := BatteryReading{Present: true, State: "unknown"}
		// "-InternalBattery-0 (id=1234567)	87%; discharging; 3:21 remaining present: true"
		parts := strings.Split(line, ";")
		if len(parts) < 2 {
			return BatteryReading{}, false
		}
		pctText := strings.TrimSpace(parts[0])
		if idx := strings.LastIndex(pctText, "\t"); idx >= 0 {
			pctText = strings.TrimSpace(pctText[idx+1:])
		} else if fields := strings.Fields(pctText); len(fields) > 0 {
			pctText = fields[len(fields)-1]
		}
		pctText = strings.TrimSuffix(pctText, "%")
		pct, err := strconv.ParseFloat(pctText, 64)
		if err != nil || pct < 0 || pct > 100 {
			return BatteryReading{}, false
		}
		reading.Percent = &pct
		switch strings.TrimSpace(parts[1]) {
		case "charging":
			reading.State = "charging"
		case "discharging":
			reading.State = "discharging"
		case "charged":
			reading.State = "full"
		case "not charging", "AC attached; not charging":
			reading.State = "not_charging"
		}
		if reading.State == "full" && pct < 100 {
			// pmset says "charged" at the charge limit; keep the
			// platform state, do not rewrite the percent.
		}
		return reading, true
	}
	return BatteryReading{Present: false}, true
}

// parseIOregBatteryHealth extracts health percent and cycle count
// from `ioreg -rn AppleSmartBattery` output. Either value is nil
// when the platform does not report it; nothing is estimated.
func parseIOregBatteryHealth(text string) (health *float64, cycles *int) {
	var maxCap, designCap float64
	for _, line := range strings.Split(text, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		key = strings.Trim(strings.TrimSpace(key), "\"")
		n, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil {
			continue
		}
		switch key {
		case "AppleRawMaxCapacity":
			maxCap = n
		case "MaxCapacity":
			if maxCap == 0 {
				maxCap = n
			}
		case "DesignCapacity":
			designCap = n
		case "CycleCount":
			c := int(n)
			if c >= 0 {
				cycles = &c
			}
		}
	}
	if maxCap > 0 && designCap > 0 {
		h := roundPercent(maxCap / designCap * 100)
		health = &h
	}
	return health, cycles
}

// parseLinuxBattery builds a reading from /sys/class/power_supply
// file contents. capacity is required; status maps to the shared
// state words; health needs full and design capacities in the same
// unit (charge_* microamp-hours or energy_* microwatt-hours).
func parseLinuxBattery(capacity, status, full, design, cycleCount string) (BatteryReading, bool) {
	pct, err := strconv.ParseFloat(strings.TrimSpace(capacity), 64)
	if err != nil || pct < 0 || pct > 100 {
		return BatteryReading{}, false
	}
	reading := BatteryReading{Present: true, Percent: &pct, State: "unknown"}
	switch strings.TrimSpace(status) {
	case "Charging":
		reading.State = "charging"
	case "Discharging":
		reading.State = "discharging"
	case "Full":
		reading.State = "full"
	case "Not charging":
		reading.State = "not_charging"
	}
	fullN, fullErr := strconv.ParseFloat(strings.TrimSpace(full), 64)
	designN, designErr := strconv.ParseFloat(strings.TrimSpace(design), 64)
	if fullErr == nil && designErr == nil && fullN > 0 && designN > 0 {
		h := roundPercent(fullN / designN * 100)
		reading.HealthPercent = &h
	}
	if c, err := strconv.Atoi(strings.TrimSpace(cycleCount)); err == nil && c >= 0 {
		reading.CycleCount = &c
	}
	return reading, true
}

// parseWindowsBattery parses the key=value lines the Windows CIM
// query prints: battery_present (0 or 1), battery_percent,
// battery_status (Win32_Battery BatteryStatus code),
// battery_full_mwh, battery_design_mwh. No battery instance is
// Present=false; a present battery with no percent is not ok.
func parseWindowsBattery(text string) (BatteryReading, bool) {
	values := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		values[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	present, seen := values["battery_present"]
	if !seen {
		return BatteryReading{}, false
	}
	if present == "0" {
		return BatteryReading{Present: false}, true
	}
	if present != "1" {
		return BatteryReading{}, false
	}
	pct, err := strconv.ParseFloat(values["battery_percent"], 64)
	if err != nil || pct < 0 || pct > 100 {
		return BatteryReading{}, false
	}
	reading := BatteryReading{Present: true, Percent: &pct, State: "unknown"}
	// Win32_Battery BatteryStatus: 1 discharging, 2 AC power,
	// 3 fully charged, 4 low, 5 critical, 6 charging,
	// 7 charging and high, 8 charging and low,
	// 9 charging and critical, 10 undefined, 11 partially charged.
	switch values["battery_status"] {
	case "1", "4", "5":
		reading.State = "discharging"
	case "2":
		reading.State = "not_charging"
	case "3":
		reading.State = "full"
	case "6", "7", "8", "9":
		reading.State = "charging"
	case "11":
		reading.State = "not_charging"
	}
	fullN, fullErr := strconv.ParseFloat(values["battery_full_mwh"], 64)
	designN, designErr := strconv.ParseFloat(values["battery_design_mwh"], 64)
	if fullErr == nil && designErr == nil && fullN > 0 && designN > 0 {
		h := roundPercent(fullN / designN * 100)
		reading.HealthPercent = &h
	}
	return reading, true
}
