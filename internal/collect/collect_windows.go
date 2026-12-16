//go:build windows

package collect

import (
	"strconv"
	"strings"
)

// OSName returns the Windows product name via PowerShell/CIM.
func OSName() string {
	if out, err := runCmd("powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_OperatingSystem).Caption"); err == nil {
		if s := strings.TrimSpace(out); s != "" {
			return s
		}
	}
	return "Windows"
}

// OSVersion returns the Windows version string via PowerShell/CIM.
func OSVersion() string {
	if out, err := runCmd("powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_OperatingSystem).Version"); err == nil {
		return strings.TrimSpace(out)
	}
	return ""
}

func kernelVersion() string { return OSVersion() }

// SerialNumber reads the BIOS serial via wmic.
func SerialNumber() string {
	out, err := runCmd("wmic", "bios", "get", "serialnumber")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.EqualFold(s, "SerialNumber") {
			continue
		}
		if !isPlaceholderSerial(s) {
			return s
		}
	}
	return ""
}

func cpuModel() string {
	out, err := runCmd("wmic", "cpu", "get", "name")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.EqualFold(s, "Name") {
			continue
		}
		return s
	}
	return ""
}

func totalMemoryMB() uint64 {
	out, err := runCmd("wmic", "computersystem", "get", "totalphysicalmemory")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(out, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.EqualFold(s, "TotalPhysicalMemory") {
			continue
		}
		if n, err := strconv.ParseUint(s, 10, 64); err == nil {
			return n / (1024 * 1024)
		}
	}
	return 0
}

// disks reports fixed local drives via wmic logicaldisk.
func disks() []Disk {
	out, err := runCmd("wmic", "logicaldisk", "where", "drivetype=3", "get", "deviceid,size,freespace")
	if err != nil {
		return nil
	}
	list := []Disk{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 3 || fields[0] == "DeviceID" {
			continue
		}
		size, err1 := strconv.ParseUint(fields[2], 10, 64)
		free, err2 := strconv.ParseUint(fields[1], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		list = append(list, Disk{
			Device:     fields[0],
			MountPoint: fields[0] + "\\",
			Filesystem: "NTFS",
			TotalMB:    size / (1024 * 1024),
			FreeMB:     free / (1024 * 1024),
		})
	}
	return list
}

// SoftwareCap is the Windows software collection cap (CIM product
// enumeration is slow on some hosts, so the cap stays low and is
// disclosed through the completeness record). ServicesCap caps the
// services list. Both sit below the backend ingest limit (5000).
const (
	SoftwareCap = 500
	ServicesCap = 500
)

// softwareList lists installed products via CIM, capped at
// SoftwareCap. It requests one entry past the cap: when that probe
// entry exists the list is truncated with an unknown observed total
// (recorded as such, never as the cap), and when it does not the
// list is complete with an exact total.
func softwareList() ([]Software, SectionCompleteness) {
	out, err := runCmd("powershell", "-NoProfile", "-Command",
		"Get-CimInstance Win32_Product | Select-Object -First 501 Name,Version,Vendor | ForEach-Object { \"$($_.Name)`t$($_.Version)`t$($_.Vendor)\" }")
	if err != nil {
		return nil, unavailableSection(SoftwareCap)
	}
	list, observed := parseWindowsSoftware(out, SoftwareCap)
	return list, sectionCompleteness(len(list), observed, SoftwareCap)
}

// parseWindowsSoftware parses tab-separated product rows. It returns
// the exact observed total when it fits the cap, or -1 when a probe
// entry past the cap proves truncation without an exact total.
func parseWindowsSoftware(out string, capN int) ([]Software, int) {
	list := []Software{}
	observed := 0
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 1 || strings.TrimSpace(parts[0]) == "" {
			continue
		}
		observed++
		if len(list) >= capN {
			continue
		}
		sw := Software{Name: strings.TrimSpace(parts[0])}
		if len(parts) > 1 {
			sw.Version = strings.TrimSpace(parts[1])
		}
		if len(parts) > 2 {
			sw.Vendor = strings.TrimSpace(parts[2])
		}
		list = append(list, sw)
	}
	if observed > capN {
		return list, -1
	}
	return list, observed
}

// servicesList lists Windows services and their state via sc query,
// capped at ServicesCap with the exact observed total recorded.
func servicesList() ([]Service, SectionCompleteness) {
	out, err := runCmd("sc", "query", "type=", "service", "state=", "all", "bufsize=", "8192")
	if err != nil {
		return nil, unavailableSection(ServicesCap)
	}
	list, observed := parseWindowsServices(out, ServicesCap)
	return list, sectionCompleteness(len(list), observed, ServicesCap)
}

func parseWindowsServices(out string, capN int) ([]Service, int) {
	list := []Service{}
	observed := 0
	var current string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "SERVICE_NAME:") {
			current = strings.TrimSpace(strings.TrimPrefix(line, "SERVICE_NAME:"))
			continue
		}
		if strings.HasPrefix(line, "STATE") && current != "" {
			// "STATE : 4 RUNNING"
			fields := strings.Fields(line)
			status := "unknown"
			if len(fields) >= 3 {
				status = strings.ToLower(fields[3])
			}
			observed++
			if len(list) < capN {
				list = append(list, Service{Name: current, Status: status})
			}
			current = ""
		}
	}
	return list, observed
}
