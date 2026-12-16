//go:build windows

package collect

// batteryReading queries CIM Win32_Battery. No instance means the
// platform reports no battery: Present=false, never 0 percent.
// FullChargeCapacity and DesignCapacity are frequently absent on
// Windows; health is then omitted, not estimated.
func batteryReading() (BatteryReading, bool) {
	out, err := runCmd("powershell", "-NoProfile", "-Command",
		"$b=Get-CimInstance Win32_Battery | Select-Object -First 1; "+
			"if($null -eq $b){ 'battery_present=0' } else { "+
			"'battery_present=1'; "+
			"\"battery_percent=$($b.EstimatedChargeRemaining)\"; "+
			"\"battery_status=$($b.BatteryStatus)\"; "+
			"\"battery_full_mwh=$($b.FullChargeCapacity)\"; "+
			"\"battery_design_mwh=$($b.DesignCapacity)\" }")
	if err != nil {
		return BatteryReading{}, false
	}
	return parseWindowsBattery(out)
}
