package jobs

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// VulnResult is one entry of a vuln_scan output
// (agent_service.py: {"results": [{host, cve_id?, plugin_name?,
// plugin_output?, severity}]}).
type VulnResult struct {
	Host         string `json:"host"`
	CVEID        string `json:"cve_id,omitempty"`
	PluginName   string `json:"plugin_name,omitempty"`
	PluginOutput string `json:"plugin_output,omitempty"`
	Severity     string `json:"severity"`
}

// VulnScanOutput is the vuln_scan job output.
type VulnScanOutput struct {
	Results []VulnResult `json:"results"`
}

// RunVulnScan performs lightweight REAL local checks only (see
// docs/VULN_CHECKS.md for the explicit check list):
//
//   - operating-system end-of-life (Ubuntu / Windows releases with
//     vendor-published EOL dates),
//   - end-of-life interpreters / libraries actually present on the
//     host (Python 2, OpenSSL 1.0.2 / 1.1.1),
//   - listening TCP ports (observed sockets, reported as info).
//
// It deliberately reports NO CVE findings in v0.1.0: distro package
// versions (e.g. "1:8.9p1-3ubuntu0.10") carry backported security fixes
// that an upstream version comparison cannot see, so mapping a version
// to a CVE would fabricate findings on patched hosts. An empty results
// list is a valid honest result.
func RunVulnScan(ctx context.Context, hostname string) (*VulnScanOutput, error) {
	if hostname == "" {
		hostname = "localhost"
	}
	results := []VulnResult{}
	results = append(results, checkOSEOL(hostname)...)
	results = append(results, checkPython2(hostname)...)
	results = append(results, checkOpenSSLEOL(ctx, hostname)...)
	ports, err := listeningPorts(ctx)
	if err == nil {
		for _, p := range ports {
			results = append(results, VulnResult{
				Host:         hostname,
				PluginName:   "listening-port",
				PluginOutput: fmt.Sprintf("TCP port %d listening on %s", p.port, p.addr),
				Severity:     "info",
			})
		}
	}
	return &VulnScanOutput{Results: results}, nil
}

// --- version helpers -------------------------------------------------------

// parseVersion splits "1.2.3f" into [1 2 3], ignoring non-digit suffixes
// on each segment. Returns nil when nothing parses.
func parseVersion(s string) []int {
	parts := []int{}
	for _, seg := range strings.Split(s, ".") {
		digits := ""
		for _, r := range seg {
			if r >= '0' && r <= '9' {
				digits += string(r)
			} else {
				break
			}
		}
		if digits == "" {
			continue
		}
		n, err := strconv.Atoi(digits)
		if err != nil {
			continue
		}
		parts = append(parts, n)
	}
	if len(parts) == 0 {
		return nil
	}
	return parts
}

// compareVersions compares two dotted versions: -1, 0, or 1.
func compareVersions(a, b []int) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		av, bv := 0, 0
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

// --- OS end-of-life --------------------------------------------------------

// osEOL maps (family, version) to the vendor end-of-life date. Only
// releases with a vendor-published EOL date are listed. macOS is
// deliberately absent: Apple publishes no fixed EOL dates.
var osEOL = map[string]map[string]time.Time{
	"ubuntu": {
		"18.04": time.Date(2023, 5, 31, 0, 0, 0, 0, time.UTC),
		"20.04": time.Date(2025, 5, 31, 0, 0, 0, 0, time.UTC),
		"21.04": time.Date(2022, 1, 20, 0, 0, 0, 0, time.UTC),
		"21.10": time.Date(2022, 7, 14, 0, 0, 0, 0, time.UTC),
		"22.10": time.Date(2023, 7, 20, 0, 0, 0, 0, time.UTC),
		"23.04": time.Date(2024, 1, 25, 0, 0, 0, 0, time.UTC),
		"23.10": time.Date(2024, 7, 11, 0, 0, 0, 0, time.UTC),
		"24.10": time.Date(2025, 7, 10, 0, 0, 0, 0, time.UTC),
		"25.04": time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC),
	},
	"windows": {
		// Windows 10 22H2 / Windows 11 23H2, by Microsoft lifecycle.
		"10.0.19045": time.Date(2025, 10, 14, 0, 0, 0, 0, time.UTC), // Win10 22H2
		"10.0.22631": time.Date(2025, 11, 11, 0, 0, 0, 0, time.UTC), // Win11 23H2
		"10.0.22000": time.Date(2023, 10, 10, 0, 0, 0, 0, time.UTC), // Win11 21H2
		"10.0.22621": time.Date(2024, 10, 8, 0, 0, 0, 0, time.UTC),  // Win11 22H2
	},
}

func checkOSEOL(hostname string) []VulnResult {
	now := time.Now().UTC()
	switch runtime.GOOS {
	case "linux":
		ver := linuxDistroVersion()
		if ver == "" {
			return nil
		}
		// Match the longest table key that is a prefix of the version.
		for release, eol := range osEOL["ubuntu"] {
			if ver == release && now.After(eol) {
				return []VulnResult{{
					Host:         hostname,
					PluginName:   "os-eol",
					PluginOutput: fmt.Sprintf("Ubuntu %s reached end of life on %s and no longer receives security updates", release, eol.Format("2006-01-02")),
					Severity:     "high",
				}}
			}
		}
	case "windows":
		ver := windowsBuildVersion()
		if ver == "" {
			return nil
		}
		for build, eol := range osEOL["windows"] {
			if ver == build && now.After(eol) {
				return []VulnResult{{
					Host:         hostname,
					PluginName:   "os-eol",
					PluginOutput: fmt.Sprintf("Windows build %s reached end of life on %s and no longer receives security updates", build, eol.Format("2006-01-02")),
					Severity:     "high",
				}}
			}
		}
	}
	return nil
}

func linuxDistroVersion() string {
	data, err := readFileBytes("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "VERSION_ID=") {
			return strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), `"'`)
		}
	}
	return ""
}

func readFileBytes(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func windowsBuildVersion() string {
	out, err := exec.Command("powershell", "-NoProfile", "-Command",
		"(Get-CimInstance Win32_OperatingSystem).Version").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// --- end-of-life software --------------------------------------------------

func checkPython2(hostname string) []VulnResult {
	for _, bin := range []string{"python2", "python2.7"} {
		out, err := exec.Command(bin, "--version").CombinedOutput()
		if err != nil {
			continue
		}
		// "Python 2.7.18"
		fields := strings.Fields(strings.TrimSpace(string(out)))
		ver := ""
		if len(fields) >= 2 {
			ver = fields[1]
		}
		return []VulnResult{{
			Host:         hostname,
			PluginName:   "python2-eol",
			PluginOutput: fmt.Sprintf("Python 2 (%s) is installed; Python 2 reached end of life on 2020-01-01 and receives no security fixes", ver),
			Severity:     "medium",
		}}
	}
	return nil
}

func checkOpenSSLEOL(ctx context.Context, hostname string) []VulnResult {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "openssl", "version").Output()
	if err != nil {
		return nil
	}
	// "OpenSSL 1.1.1f  31 Mar 2020" / "OpenSSL 3.0.2 15 Mar 2022"
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) < 2 {
		return nil
	}
	v := parseVersion(fields[1])
	if v == nil {
		return nil
	}
	eol := ""
	switch {
	case compareVersions(v, []int{1, 0, 2}) >= 0 && compareVersions(v, []int{1, 0, 3}) < 0:
		eol = "2019-12-31"
	case compareVersions(v, []int{1, 1, 1}) >= 0 && compareVersions(v, []int{1, 1, 2}) < 0:
		eol = "2023-09-11"
	}
	if eol == "" {
		return nil
	}
	return []VulnResult{{
		Host:         hostname,
		PluginName:   "openssl-eol",
		PluginOutput: fmt.Sprintf("OpenSSL %s is installed; OpenSSL %s reached end of life on %s and receives no security fixes", fields[1], fields[1], eol),
		Severity:     "medium",
	}}
}

// --- listening ports -------------------------------------------------------

type listenPort struct {
	addr string
	port int
}

func listeningPorts(ctx context.Context) ([]listenPort, error) {
	switch runtime.GOOS {
	case "linux":
		if out, err := runCmdOutput(ctx, "ss", "-tln"); err == nil {
			return parseSSListening(string(out)), nil
		}
		return parseProcNetTCP(), nil
	case "darwin":
		out, err := runCmdOutput(ctx, "netstat", "-an", "-p", "tcp")
		if err != nil {
			return nil, err
		}
		return parseNetstatListening(string(out)), nil
	case "windows":
		out, err := runCmdOutput(ctx, "netstat", "-an")
		if err != nil {
			return nil, err
		}
		return parseNetstatListening(string(out)), nil
	default:
		return nil, fmt.Errorf("listening-port check not supported on %s", runtime.GOOS)
	}
}

func runCmdOutput(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// parseSSListening parses `ss -tln` output. Lines look like:
// "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*".
func parseSSListening(out string) []listenPort {
	seen := map[int]string{}
	ports := []listenPort{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 || fields[0] != "LISTEN" {
			continue
		}
		addr, port := splitHostPort(fields[3])
		if port == 0 || seen[port] != "" {
			continue
		}
		seen[port] = addr
		ports = append(ports, listenPort{addr: addr, port: port})
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].port < ports[j].port })
	return ports
}

// parseNetstatListening parses `netstat -an` LISTENING lines:
// "tcp4  0  0  *.22  *.*  LISTEN" (macOS) or
// "TCP  0.0.0.0:22  0.0.0.0:0  LISTENING" (Windows).
func parseNetstatListening(out string) []listenPort {
	seen := map[int]string{}
	ports := []listenPort{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		last := fields[len(fields)-1]
		if last != "LISTEN" && last != "LISTENING" {
			continue
		}
		// Local address is the first field after the protocol column
		// that parses as an address with a port.
		local := ""
		for _, f := range fields[1:] {
			if a, p := splitHostPort(f); p != 0 {
				_ = a
				local = f
				break
			}
		}
		addr, port := splitHostPort(local)
		if port == 0 || seen[port] != "" {
			continue
		}
		seen[port] = addr
		ports = append(ports, listenPort{addr: addr, port: port})
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].port < ports[j].port })
	return ports
}

// splitHostPort splits "0.0.0.0:22", "[::]:22", "*.22", "127.0.0.1.8080".
func splitHostPort(s string) (string, int) {
	if s == "" {
		return "", 0
	}
	// macOS netstat uses "addr.port" with a dot separator.
	if strings.Contains(s, ".") && !strings.Contains(s, ":") {
		if i := strings.LastIndex(s, "."); i >= 0 {
			if p, err := strconv.Atoi(s[i+1:]); err == nil {
				return s[:i], p
			}
		}
		return "", 0
	}
	// Strip brackets, then split on the last colon.
	s = strings.ReplaceAll(strings.ReplaceAll(s, "[", ""), "]", "")
	if i := strings.LastIndex(s, ":"); i >= 0 {
		if p, err := strconv.Atoi(s[i+1:]); err == nil {
			return s[:i], p
		}
	}
	return "", 0
}

// parseProcNetTCP reads /proc/net/tcp and /proc/net/tcp6 directly
// (fallback when `ss` is unavailable). Listening sockets have state 0A.
func parseProcNetTCP() []listenPort {
	seen := map[int]bool{}
	ports := []listenPort{}
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := readFileBytes(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) < 4 || fields[0] == "sl" {
				continue
			}
			if fields[3] != "0A" {
				continue
			}
			local := fields[1]
			parts := strings.Split(local, ":")
			if len(parts) != 2 {
				continue
			}
			n, err := strconv.ParseUint(parts[1], 16, 32)
			if err != nil || n == 0 || seen[int(n)] {
				continue
			}
			seen[int(n)] = true
			ports = append(ports, listenPort{addr: "0.0.0.0", port: int(n)})
		}
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].port < ports[j].port })
	return ports
}
