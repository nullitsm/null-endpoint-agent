package collect

import "testing"

// Parser fixtures below are synthetic strings shaped like the real
// OS outputs; they test parsing only and are never reported as
// measurements.

func TestParsePMSetBatteryDischarging(t *testing.T) {
	text := "Now drawing from 'Battery Power'\n" +
		" -InternalBattery-0 (id=1234567)\t87%; discharging; 3:21 remaining present: true\n"
	reading, ok := parsePMSetBattery(text)
	if !ok || !reading.Present || reading.Percent == nil || *reading.Percent != 87 ||
		reading.State != "discharging" {
		t.Fatalf("pmset discharging: %+v ok=%v", reading, ok)
	}
}

func TestParsePMSetBatteryChargedAndNoBattery(t *testing.T) {
	charged := "Now drawing from 'AC Power'\n" +
		" -InternalBattery-0 (id=1234567)\t100%; charged; 0:00 remaining present: true\n"
	reading, ok := parsePMSetBattery(charged)
	if !ok || !reading.Present || reading.State != "full" || *reading.Percent != 100 {
		t.Fatalf("pmset charged: %+v ok=%v", reading, ok)
	}
	none, ok := parsePMSetBattery("Now drawing from 'AC Power'\n")
	if !ok || none.Present || none.Percent != nil {
		t.Fatalf("pmset no battery must be present=false, never 0 percent: %+v ok=%v", none, ok)
	}
	if _, ok := parsePMSetBattery("garbage\n"); ok {
		t.Fatal("unrecognized pmset output must not be ok")
	}
}

func TestParseIOregBatteryHealth(t *testing.T) {
	text := "    \"CycleCount\" = 412\n" +
		"    \"DesignCapacity\" = 6249\n" +
		"    \"AppleRawMaxCapacity\" = 5624\n" +
		"    \"MaxCapacity\" = 100\n"
	health, cycles := parseIOregBatteryHealth(text)
	if health == nil || *health != 90 || cycles == nil || *cycles != 412 {
		t.Fatalf("ioreg health: health=%v cycles=%v", health, cycles)
	}
	health, cycles = parseIOregBatteryHealth("    \"CycleCount\" = 10\n")
	if health != nil || cycles == nil || *cycles != 10 {
		t.Fatal("health must be omitted when capacities are not reported, never estimated")
	}
}

func TestParseLinuxBattery(t *testing.T) {
	reading, ok := parseLinuxBattery("64\n", "Discharging\n", "4500000\n", "5000000\n", "231\n")
	if !ok || !reading.Present || *reading.Percent != 64 || reading.State != "discharging" ||
		reading.HealthPercent == nil || *reading.HealthPercent != 90 ||
		reading.CycleCount == nil || *reading.CycleCount != 231 {
		t.Fatalf("linux battery: %+v ok=%v", reading, ok)
	}
	if _, ok := parseLinuxBattery("", "Charging", "", "", ""); ok {
		t.Fatal("missing capacity must not be ok")
	}
	reading, ok = parseLinuxBattery("100", "Full", "", "", "")
	if !ok || reading.State != "full" || reading.HealthPercent != nil {
		t.Fatalf("linux full without capacities: %+v ok=%v", reading, ok)
	}
}

func TestParseWindowsBattery(t *testing.T) {
	text := "battery_present=1\nbattery_percent=42\nbattery_status=6\n" +
		"battery_full_mwh=\nbattery_design_mwh=\n"
	reading, ok := parseWindowsBattery(text)
	if !ok || !reading.Present || *reading.Percent != 42 || reading.State != "charging" ||
		reading.HealthPercent != nil {
		t.Fatalf("windows battery: %+v ok=%v", reading, ok)
	}
	none, ok := parseWindowsBattery("battery_present=0\n")
	if !ok || none.Present || none.Percent != nil {
		t.Fatalf("windows no battery: %+v ok=%v", none, ok)
	}
	if _, ok := parseWindowsBattery("battery_present=1\nbattery_percent=\n"); ok {
		t.Fatal("present battery with no percent must not be ok")
	}
	if _, ok := parseWindowsBattery(""); ok {
		t.Fatal("empty output must not be ok")
	}
}
