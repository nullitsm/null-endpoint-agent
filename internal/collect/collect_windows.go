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

// softwareList lists installed products via CIM. This is slow on some
// hosts; it is capped at 500 entries.
func softwareList() []Software {
	out, err := runCmd("powershell", "-NoProfile", "-Command",
		"Get-CimInstance Win32_Product | Select-Object -First 500 Name,Version,Vendor | ForEach-Object { \"$($_.Name)`t$($_.Version)`t$($_.Vendor)\" }")
	if err != nil {
		return nil
	}
	list := []Software{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 1 || strings.TrimSpace(parts[0]) == "" {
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
	return list
}

// servicesList lists Windows services and their state via sc query.
func servicesList() []Service {
	out, err := runCmd("sc", "query", "type=", "service", "state=", "all", "bufsize=", "8192")
	if err != nil {
		return nil
	}
	list := []Service{}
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
			list = append(list, Service{Name: current, Status: status})
			current = ""
			if len(list) >= 500 {
				break
			}
		}
	}
	return list
}
