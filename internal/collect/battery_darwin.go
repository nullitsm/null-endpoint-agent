//go:build darwin

package collect

// batteryReading measures the internal battery with pmset. Health
// and cycle count come from ioreg when it reports them; an ioreg
// failure omits health only, it does not discard the percent.
func batteryReading() (BatteryReading, bool) {
	out, err := runCmd("pmset", "-g", "batt")
	if err != nil {
		return BatteryReading{}, false
	}
	reading, ok := parsePMSetBattery(out)
	if !ok || !reading.Present {
		return reading, ok
	}
	if ioregOut, err := runCmd("ioreg", "-rn", "AppleSmartBattery"); err == nil {
		reading.HealthPercent, reading.CycleCount = parseIOregBatteryHealth(ioregOut)
	}
	return reading, true
}
