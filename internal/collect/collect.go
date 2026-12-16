// Package collect gathers real inventory data from the host OS using
// the Go standard library and OS facilities. It never invents values:
// a fact that cannot be observed is left out (or reported as an empty
// list), never fabricated.
package collect

import (
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

// OSInfo is the "os" section of an inventory submission.
type OSInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Family  string `json:"family"`
	Arch    string `json:"arch"`
	Kernel  string `json:"kernel,omitempty"`
}

// CPUInfo describes the processor.
type CPUInfo struct {
	Model string `json:"model,omitempty"`
	Cores int    `json:"cores"`
	Arch  string `json:"arch"`
}

// Disk describes one mounted filesystem.
type Disk struct {
	Device     string `json:"device"`
	MountPoint string `json:"mount_point"`
	Filesystem string `json:"filesystem,omitempty"`
	TotalMB    uint64 `json:"total_mb"`
	FreeMB     uint64 `json:"free_mb"`
}

// Hardware is the "hardware" section of an inventory submission.
type Hardware struct {
	CPU      CPUInfo `json:"cpu"`
	MemoryMB uint64  `json:"memory_mb"`
	Disks    []Disk  `json:"disks"`
}

// NetworkInterface is one interface entry.
type NetworkInterface struct {
	Name        string   `json:"name"`
	MACAddress  string   `json:"mac_address,omitempty"`
	IPAddresses []string `json:"ip_addresses,omitempty"`
	Status      string   `json:"status"`
}

// Network is the "network" section of an inventory submission.
type Network struct {
	Interfaces   []NetworkInterface `json:"interfaces"`
	MACAddresses []string           `json:"mac_addresses"`
}

// Software is one installed-software entry. Version is omitted when the
// OS does not report one: an unknown version is reported as unknown,
// never guessed.
type Software struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Vendor  string `json:"vendor,omitempty"`
}

// Service is one service entry.
type Service struct {
	Name   string `json:"name"`
	Status string `json:"status"`
}

// SectionCompleteness is one section's collection record. State is
// "complete" (the collector enumerated the whole section),
// "truncated" (the cap cut the list; ObservedTotal is the exact
// count when the collector could count past the cap, nil when it
// only probed one past the cap), or "unavailable" (collection
// failed; the empty list means nothing could be read, never that
// nothing exists). Caps are aligned at or below the backend ingest
// limit (5000 per section) so a capped list can never reject the
// whole submission.
type SectionCompleteness struct {
	State         string `json:"state"`
	Reported      int    `json:"reported"`
	ObservedTotal *int   `json:"observed_total"`
	Cap           int    `json:"cap"`
}

// Completeness carries the software and services collection records.
type Completeness struct {
	Software SectionCompleteness `json:"software"`
	Services SectionCompleteness `json:"services"`
}

// completeSection, truncatedSection, and unavailableSection build
// the record for a collected list. observed is the exact total the
// collector counted, or -1 when only a cap-plus-one probe ran.
func sectionCompleteness(reported, observed, capN int) SectionCompleteness {
	rec := SectionCompleteness{Reported: reported, Cap: capN}
	switch {
	case observed < 0:
		// Probe found at least one entry past the cap.
		rec.State = "truncated"
	case observed > reported:
		rec.State = "truncated"
		rec.ObservedTotal = &observed
	default:
		rec.State = "complete"
		rec.ObservedTotal = &observed
	}
	return rec
}

func unavailableSection(capN int) SectionCompleteness {
	return SectionCompleteness{State: "unavailable", Reported: 0, Cap: capN}
}

// Inventory is the full §9.4 submission: exactly the top-level
// sections the backend accepts (extra sections are rejected with 422).
type Inventory struct {
	CollectedAt  time.Time    `json:"collected_at"`
	OS           OSInfo       `json:"os"`
	Hardware     Hardware     `json:"hardware"`
	Network      Network      `json:"network"`
	Software     []Software   `json:"software"`
	Services     []Service    `json:"services"`
	Completeness Completeness `json:"completeness"`
}

// DeviceIdentity returns the device description used at enrollment:
// hostname, OS, OS version, arch, and serial when observable.
func DeviceIdentity() (hostname, osName, osVersion, arch, serial string) {
	hostname, _ = os.Hostname()
	if hostname == "" {
		hostname = "unknown"
	}
	return hostname, runtime.GOOS, OSVersion(), runtime.GOARCH, SerialNumber()
}

// Collect gathers a full inventory snapshot from this host. Individual
// sections degrade gracefully (empty list / zero value) when their OS
// facility is unavailable; the error is returned only when nothing at
// all could be collected.
func Collect() (*Inventory, error) {
	ifaces, macs := networkInterfaces()
	software, softwareCompleteness := softwareList()
	services, servicesCompleteness := servicesList()
	inv := &Inventory{
		CollectedAt: time.Now().UTC(),
		OS: OSInfo{
			Name:    OSName(),
			Version: OSVersion(),
			Family:  runtime.GOOS,
			Arch:    runtime.GOARCH,
			Kernel:  kernelVersion(),
		},
		Hardware: Hardware{
			CPU: CPUInfo{
				Model: cpuModel(),
				Cores: runtime.NumCPU(),
				Arch:  runtime.GOARCH,
			},
			MemoryMB: totalMemoryMB(),
			Disks:    disks(),
		},
		Network: Network{
			Interfaces:   ifaces,
			MACAddresses: macs,
		},
		Software: software,
		Services: services,
		Completeness: Completeness{
			Software: softwareCompleteness,
			Services: servicesCompleteness,
		},
	}
	if inv.Software == nil {
		inv.Software = []Software{}
	}
	if inv.Services == nil {
		inv.Services = []Service{}
	}
	if inv.Hardware.Disks == nil {
		inv.Hardware.Disks = []Disk{}
	}
	if inv.Network.Interfaces == nil {
		inv.Network.Interfaces = []NetworkInterface{}
	}
	if inv.Network.MACAddresses == nil {
		inv.Network.MACAddresses = []string{}
	}
	return inv, nil
}

// networkInterfaces lists interfaces via the stdlib only. It never
// invents addresses: only addresses the kernel reports are included.
func networkInterfaces() ([]NetworkInterface, []string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	out := make([]NetworkInterface, 0, len(ifaces))
	macs := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		ni := NetworkInterface{Name: iface.Name, Status: "down"}
		if iface.Flags&net.FlagUp != 0 {
			ni.Status = "up"
		}
		if mac := iface.HardwareAddr.String(); mac != "" {
			ni.MACAddress = mac
			macs = append(macs, mac)
		}
		addrs, err := iface.Addrs()
		if err == nil {
			for _, a := range addrs {
				ni.IPAddresses = append(ni.IPAddresses, a.String())
			}
		}
		out = append(out, ni)
	}
	return out, macs
}

// PrimaryIPv4 returns the first non-loopback IPv4 address, or "".
func PrimaryIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
				return ipnet.IP.String()
			}
		}
	}
	return ""
}

// runCmd runs a command with an argument list (never a shell) and
// returns its stdout. A missing binary or non-zero exit is an error.
func runCmd(name string, args ...string) (string, error) {
	return runCmdWithStdin(name, nil, args...)
}

// isPlaceholderSerial reports serials that are not real values.
func isPlaceholderSerial(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return true
	}
	lower := strings.ToLower(s)
	for _, p := range []string{"none", "to be filled", "to be filled by o.e.m.", "not applicable", "n/a", "unknown", "default string", "0"} {
		if lower == p || strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}
