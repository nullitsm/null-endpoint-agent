package collect

import (
	"encoding/json"
	"testing"
)

func TestCollectReturnsRealData(t *testing.T) {
	inv, err := Collect()
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if inv.OS.Name == "" || inv.OS.Family == "" {
		t.Fatalf("OS section incomplete: %+v", inv.OS)
	}
	if inv.Hardware.CPU.Cores < 1 {
		t.Fatalf("CPU cores must be >= 1, got %d", inv.Hardware.CPU.Cores)
	}
	if len(inv.Network.Interfaces) == 0 {
		t.Fatal("expected at least one network interface (loopback)")
	}
	if inv.Software == nil || inv.Services == nil || inv.Hardware.Disks == nil {
		t.Fatal("software/services/disks must be non-nil lists, never nil")
	}
	// The inventory must serialise to exactly the six sections the
	// backend accepts (extra sections are rejected with 422).
	data, err := json.Marshal(inv)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(m) != 6 {
		t.Fatalf("inventory must have exactly 6 top-level sections, got %d: %v", len(m), keys(m))
	}
	for _, k := range []string{"collected_at", "os", "hardware", "network", "software", "services"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("missing inventory section %q", k)
		}
	}
}

func keys(m map[string]interface{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestDeviceIdentity(t *testing.T) {
	hostname, osName, osVersion, arch, _ := DeviceIdentity()
	if hostname == "" || hostname == "unknown" {
		t.Fatalf("hostname must be real, got %q", hostname)
	}
	if osName == "" || arch == "" {
		t.Fatalf("os/arch must be real, got %q/%q", osName, arch)
	}
	_ = osVersion
}

func TestPrimaryIPv4(t *testing.T) {
	// Must be empty or a plausible IPv4 address; never invented.
	ip := PrimaryIPv4()
	if ip == "" {
		t.Log("no non-loopback IPv4 address on this host")
		return
	}
	parts := 0
	for _, c := range ip {
		if c == '.' {
			parts++
		}
	}
	if parts != 3 {
		t.Fatalf("PrimaryIPv4 returned %q, not an IPv4 address", ip)
	}
}

func TestIsPlaceholderSerial(t *testing.T) {
	for _, s := range []string{"", "None", "To be filled by O.E.M.", "Not Applicable", "0"} {
		if !isPlaceholderSerial(s) {
			t.Errorf("%q should be a placeholder serial", s)
		}
	}
	if isPlaceholderSerial("PF1ABC23") {
		t.Error("a real-looking serial must not be a placeholder")
	}
}
