//go:build linux

package edr

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Linux collector, validated live in the local VM. Processes come from
// /proc (stat, comm, exe symlink; never cmdline, never environ, never
// the owning username). Connections come from /proc/net with socket
// inode to PID attribution through /proc/*/fd where readable;
// attribution that cannot be read is reported unavailable, not guessed.

const platformName = "linux"
const platformVerified = true

func bootTime() time.Time {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "btime ") {
			if sec, err := strconv.ParseInt(strings.TrimSpace(line[6:]), 10, 64); err == nil {
				return time.Unix(sec, 0).UTC()
			}
		}
	}
	return time.Time{}
}

func snapshotProcesses() ([]Process, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("read /proc: %w", err)
	}
	boot := bootTime()
	var out []Process
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		base := filepath.Join("/proc", entry.Name())
		stat, err := os.ReadFile(filepath.Join(base, "stat"))
		if err != nil {
			continue // process exited mid-snapshot; polling limit, not an error
		}
		proc, ok := parseProcStat(string(stat), pid, boot)
		if !ok {
			continue
		}
		if exe, err := os.Readlink(filepath.Join(base, "exe")); err == nil {
			proc.ExecutablePath = strings.TrimSuffix(exe, " (deleted)")
		}
		if proc.Name == "" {
			if comm, err := os.ReadFile(filepath.Join(base, "comm")); err == nil {
				proc.Name = strings.TrimSpace(string(comm))
			}
		}
		if proc.Name == "" && proc.ExecutablePath != "" {
			proc.Name = filepath.Base(proc.ExecutablePath)
		}
		out = append(out, proc)
	}
	return out, nil
}

// parseProcStat parses /proc/<pid>/stat. The comm field in
// parentheses may contain spaces and parentheses, so fields after the
// last closing parenthesis are positional: state, ppid, then starttime
// at overall field 22.
func parseProcStat(stat string, pid int, boot time.Time) (Process, bool) {
	open := strings.Index(stat, "(")
	closeIdx := strings.LastIndex(stat, ")")
	if open < 0 || closeIdx < 0 || closeIdx < open {
		return Process{}, false
	}
	name := stat[open+1 : closeIdx]
	rest := strings.Fields(stat[closeIdx+1:])
	// rest[0]=state(3) rest[1]=ppid(4) ... rest[19]=starttime(22)
	if len(rest) < 20 {
		return Process{}, false
	}
	ppid, err := strconv.Atoi(rest[1])
	if err != nil {
		return Process{}, false
	}
	proc := Process{PID: pid, ParentPID: ppid, Name: name}
	if !boot.IsZero() {
		if ticks, err := strconv.ParseInt(rest[19], 10, 64); err == nil {
			// USER_HZ is 100 on Linux platforms NULL targets.
			proc.StartedAt = boot.Add(time.Duration(ticks) * 10 * time.Millisecond)
		}
	}
	return proc, true
}

var tcpStates = map[string]string{
	"01": "established",
	"02": "syn_sent",
	"03": "syn_recv",
	"04": "fin_wait1",
	"05": "fin_wait2",
	"06": "time_wait",
	"07": "close",
	"08": "close_wait",
	"09": "last_ack",
	"0A": "listening",
	"0B": "closing",
}

func parseHexAddress(raw string, v6 bool) (string, int, bool) {
	host, portHex, ok := strings.Cut(raw, ":")
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseInt(portHex, 16, 32)
	if err != nil {
		return "", 0, false
	}
	rawIP, err := hex.DecodeString(host)
	if err != nil {
		return "", 0, false
	}
	if !v6 {
		if len(rawIP) != 4 {
			return "", 0, false
		}
		// /proc/net stores IPv4 little-endian.
		ip := net.IPv4(rawIP[3], rawIP[2], rawIP[1], rawIP[0])
		return ip.String(), int(port), true
	}
	if len(rawIP) != 16 {
		return "", 0, false
	}
	// Each 32-bit word is little-endian.
	ip := make(net.IP, 16)
	for word := 0; word < 4; word++ {
		for i := 0; i < 4; i++ {
			ip[word*4+i] = rawIP[word*4+3-i]
		}
	}
	return ip.String(), int(port), true
}

// parseProcNet parses /proc/net/{tcp,tcp6,udp,udp6} content into
// connections keyed by socket inode for attribution.
func parseProcNet(content, protocol string) map[string]Connection {
	v6 := strings.HasSuffix(protocol, "6")
	out := map[string]Connection{}
	lines := strings.Split(content, "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		localAddr, localPort, ok1 := parseHexAddress(fields[1], v6)
		remoteAddr, remotePort, ok2 := parseHexAddress(fields[2], v6)
		if !ok1 || !ok2 {
			continue
		}
		state := "other"
		if strings.HasPrefix(protocol, "tcp") {
			if mapped, ok := tcpStates[strings.ToUpper(fields[3])]; ok {
				state = mapped
			}
		} else if remotePort == 0 {
			state = "listening"
		} else {
			state = "established"
		}
		// Only established and listening sockets become telemetry;
		// transient states would flood the spool with noise.
		if state != "established" && state != "listening" {
			continue
		}
		inode := fields[9]
		out[inode] = Connection{
			Protocol:      protocol,
			LocalAddress:  localAddr,
			LocalPort:     localPort,
			RemoteAddress: remoteAddr,
			RemotePort:    remotePort,
			State:         state,
		}
	}
	return out
}

func socketOwners() map[string]int {
	owners := map[string]int{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return owners
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join("/proc", entry.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue // other users' processes: attribution unavailable
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
				inode := target[len("socket:[") : len(target)-1]
				owners[inode] = pid
			}
		}
	}
	return owners
}

func snapshotConnections(processes []Process) ([]Connection, error) {
	byPID := map[int]Process{}
	for _, p := range processes {
		byPID[p.PID] = p
	}
	owners := socketOwners()
	var out []Connection
	for _, protocol := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, err := os.ReadFile("/proc/net/" + protocol)
		if err != nil {
			continue
		}
		for inode, conn := range parseProcNet(string(data), protocol) {
			if pid, ok := owners[inode]; ok {
				conn.PID = pid
				if proc, ok := byPID[pid]; ok {
					conn.ProcessName = proc.Name
					conn.ExecutablePath = proc.ExecutablePath
				}
			}
			out = append(out, conn)
		}
	}
	return out, nil
}

// signerStatus: Linux executables have no platform signer concept in
// Phase 1, reported unavailable rather than guessed.
func signerStatus(path string) string {
	return "unavailable"
}
