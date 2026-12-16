//go:build darwin

package collect

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// OSName returns the macOS product name (e.g. "macOS").
func OSName() string {
	if out, err := runCmd("sw_vers", "-productName"); err == nil {
		if s := strings.TrimSpace(out); s != "" {
			return s
		}
	}
	return "macOS"
}

// OSVersion returns the macOS product version (e.g. "14.5").
func OSVersion() string {
	if out, err := runCmd("sw_vers", "-productVersion"); err == nil {
		return strings.TrimSpace(out)
	}
	return ""
}

func kernelVersion() string {
	if out, err := runCmd("sysctl", "-n", "kern.osrelease"); err == nil {
		return strings.TrimSpace(out)
	}
	return ""
}

// SerialNumber reads the hardware serial via ioreg.
func SerialNumber() string {
	out, err := runCmd("ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "IOPlatformSerialNumber") {
			_, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			s := strings.Trim(strings.TrimSpace(v), `"`)
			if !isPlaceholderSerial(s) {
				return s
			}
		}
	}
	return ""
}

func cpuModel() string {
	if out, err := runCmd("sysctl", "-n", "machdep.cpu.brand_string"); err == nil {
		return strings.TrimSpace(out)
	}
	return ""
}

func totalMemoryMB() uint64 {
	out, err := runCmd("sysctl", "-n", "hw.memsize")
	if err != nil {
		return 0
	}
	if n, err := strconv.ParseUint(strings.TrimSpace(out), 10, 64); err == nil {
		return n / (1024 * 1024)
	}
	return 0
}

// disks reports mounted volumes from df. Network and pseudo volumes are
// skipped; usage comes from df itself.
func disks() []Disk {
	out, err := runCmd("df", "-P", "-k")
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	list := []Disk{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		// "Filesystem 1024-blocks Used Available Capacity Mounted on"
		if len(fields) < 6 || fields[0] == "Filesystem" {
			continue
		}
		mount := fields[5]
		if seen[mount] || !strings.HasPrefix(mount, "/") {
			continue
		}
		totalKB, err1 := strconv.ParseUint(fields[1], 10, 64)
		availKB, err2 := strconv.ParseUint(fields[3], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		seen[mount] = true
		list = append(list, Disk{
			Device:     fields[0],
			MountPoint: mount,
			TotalMB:    totalKB / 1024,
			FreeMB:     availKB / 1024,
		})
	}
	return list
}

// SoftwareCap is the macOS software collection cap (bundle version
// reads are one subprocess per app, so the cap stays low and is
// disclosed through the completeness record). ServicesCap caps the
// services list. Both sit below the backend ingest limit (5000).
const (
	SoftwareCap = 200
	ServicesCap = 500
)

// softwareList lists .app bundles in /Applications with their bundle
// version when the Info.plist reports one, capped at SoftwareCap.
// Every bundle is counted, so a truncated list records its exact
// observed total; version reads run only for reported entries.
func softwareList() ([]Software, SectionCompleteness) {
	entries, err := os.ReadDir("/Applications")
	if err != nil {
		return nil, unavailableSection(SoftwareCap)
	}
	list := []Software{}
	observed := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".app") {
			continue
		}
		observed++
		if len(list) >= SoftwareCap {
			continue
		}
		app := strings.TrimSuffix(name, ".app")
		version := ""
		plist := filepath.Join("/Applications", name, "Contents", "Info.plist")
		if out, err := runCmd("defaults", "read", plist, "CFBundleShortVersionString"); err == nil {
			version = strings.TrimSpace(out)
		}
		list = append(list, Software{Name: app, Version: version, Vendor: "Apple App Store / installed app"})
	}
	return list, sectionCompleteness(len(list), observed, SoftwareCap)
}

// servicesList lists launchd jobs and whether they are currently
// running (a PID column of "-" means not running), capped at
// ServicesCap with the exact observed total recorded.
func servicesList() ([]Service, SectionCompleteness) {
	out, err := runCmd("launchctl", "list")
	if err != nil {
		return nil, unavailableSection(ServicesCap)
	}
	list, observed := parseLaunchctlList(out, ServicesCap)
	return list, sectionCompleteness(len(list), observed, ServicesCap)
}

func parseLaunchctlList(out string, capN int) ([]Service, int) {
	list := []Service{}
	observed := 0
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		// "PID Status Label"
		if len(fields) < 3 || fields[0] == "PID" {
			continue
		}
		observed++
		if len(list) >= capN {
			continue
		}
		status := "stopped"
		if fields[0] != "-" {
			status = "running"
		}
		list = append(list, Service{Name: fields[2], Status: status})
	}
	return list, observed
}
