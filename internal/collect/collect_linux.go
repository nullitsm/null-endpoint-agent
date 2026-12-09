//go:build linux

package collect

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// OSName returns the distribution name from /etc/os-release.
func OSName() string {
	if v := osReleaseValue("NAME"); v != "" {
		return v
	}
	return "Linux"
}

// OSVersion returns the distribution version from /etc/os-release.
func OSVersion() string {
	if v := osReleaseValue("VERSION_ID"); v != "" {
		return v
	}
	if v := osReleaseValue("PRETTY_NAME"); v != "" {
		return v
	}
	return ""
}

func osReleaseValue(key string) string {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		k, v, ok := strings.Cut(line, "=")
		if !ok || k != key {
			continue
		}
		return strings.Trim(v, `"'`)
	}
	return ""
}

func kernelVersion() string {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// SerialNumber reads the DMI product serial. Empty when unavailable or
// a placeholder (common in VMs).
func SerialNumber() string {
	for _, p := range []string{"/sys/class/dmi/id/product_serial", "/sys/class/dmi/id/board_serial"} {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if s := strings.TrimSpace(string(data)); !isPlaceholderSerial(s) {
			return s
		}
	}
	return ""
}

func cpuModel() string {
	f, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "model name") {
			if _, v, ok := strings.Cut(line, ":"); ok {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

func totalMemoryMB() uint64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					return kb / 1024
				}
			}
		}
	}
	return 0
}

// disks reports mounted filesystems with real usage from statfs.
// Pseudo-filesystems and duplicates are skipped.
func disks() []Disk {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	out := []Disk{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		device, mount, fstype := fields[0], fields[1], fields[2]
		if seen[mount] {
			continue
		}
		switch fstype {
		case "proc", "sysfs", "devpts", "tmpfs", "cgroup", "cgroup2",
			"devtmpfs", "mqueue", "shm", "fuse", "fuse.lxcfs", "overlay",
			"autofs", "tracefs", "debugfs", "securityfs", "pstore", "configfs":
			continue
		}
		var st syscall.Statfs_t
		if err := syscall.Statfs(mount, &st); err != nil {
			continue
		}
		seen[mount] = true
		out = append(out, Disk{
			Device:     device,
			MountPoint: mount,
			Filesystem: fstype,
			TotalMB:    st.Blocks * uint64(st.Bsize) / (1024 * 1024),
			FreeMB:     st.Bavail * uint64(st.Bsize) / (1024 * 1024),
		})
	}
	return out
}

// softwareList lists installed packages via dpkg (Debian/Ubuntu) or rpm
// (RHEL/Fedora). Output is capped at 10,000 entries.
func softwareList() []Software {
	if out, err := runCmd("dpkg-query", "-W", "-f=${Package}\t${Version}\n"); err == nil {
		return parseTabSeparated(out, 10000)
	}
	if out, err := runCmd("rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\n"); err == nil {
		return parseTabSeparated(out, 10000)
	}
	return nil
}

func parseTabSeparated(out string, capN int) []Software {
	list := []Software{}
	for _, line := range strings.Split(out, "\n") {
		if len(list) >= capN {
			break
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, version, ok := strings.Cut(line, "\t")
		if !ok {
			continue // not a "name\tversion" row; skip rather than guess
		}
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		list = append(list, Software{Name: name, Version: strings.TrimSpace(version)})
	}
	return list
}

// servicesList lists systemd services and their state. Empty when
// systemd is not present (e.g. containers).
func servicesList() []Service {
	out, err := runCmd("systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain")
	if err != nil {
		return nil
	}
	list := []Service{}
	for _, line := range strings.Split(out, "\n") {
		if len(list) >= 500 {
			break
		}
		fields := strings.Fields(line)
		// "name.service loaded active running Description..."
		if len(fields) < 4 || !strings.HasSuffix(fields[0], ".service") {
			continue
		}
		list = append(list, Service{Name: strings.TrimSuffix(fields[0], ".service"), Status: fields[3]})
	}
	return list
}
