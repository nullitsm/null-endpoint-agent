package edr

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Pure parsers for macOS and Windows collector output. They carry no
// build tag so fixture tests run on Linux CI. Fixtures are labelled
// synthetic; macOS real validation is pending Miah running the agent
// on her Mac, and Windows is unverified until real hardware runs it.

// parsePSComm parses `ps -axww -o pid=,ppid=,comm=` output. comm is
// the executable path (never the argument list), so no command line
// is collected. Lines are "pid ppid /path/to/executable".
func parsePSComm(output string) []Process {
	var out []Process
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil || pid <= 0 {
			continue
		}
		path := strings.Join(fields[2:], " ")
		name := filepath.Base(path)
		out = append(out, Process{
			PID:            pid,
			ParentPID:      ppid,
			Name:           name,
			ExecutablePath: path,
		})
	}
	return out
}

// parseLsof parses `lsof -nP -iTCP -iUDP -F pcnPT` field output.
// Records start with p<pid>, then c<command>, then per-fd n<name>,
// P<protocol>, T<state info>. Only established and listening sockets
// become telemetry.
func parseLsof(output string, processes []Process) []Connection {
	byPID := map[int]Process{}
	for _, p := range processes {
		byPID[p.PID] = p
	}
	var out []Connection
	var pid int
	var command string
	var protocol string
	var name string
	var state string
	flush := func() {
		if name == "" || protocol == "" {
			return
		}
		conn, ok := parseLsofName(name, strings.ToLower(protocol), state)
		if !ok {
			return
		}
		conn.PID = pid
		conn.ProcessName = command
		if proc, ok := byPID[pid]; ok {
			conn.ExecutablePath = proc.ExecutablePath
			if conn.ProcessName == "" {
				conn.ProcessName = proc.Name
			}
		}
		out = append(out, conn)
	}
	for _, line := range strings.Split(output, "\n") {
		if line == "" {
			continue
		}
		tag, value := line[0], line[1:]
		switch tag {
		case 'p':
			flush()
			name, protocol, state = "", "", ""
			pid, _ = strconv.Atoi(value)
			command = ""
		case 'c':
			command = value
		case 'f':
			flush()
			name, protocol, state = "", "", ""
		case 'P':
			protocol = value
		case 'n':
			name = value
		case 'T':
			// TST=ESTABLISHED / TST=LISTEN / TQR=... etc.
			if strings.HasPrefix(value, "ST=") {
				state = strings.ToLower(strings.TrimPrefix(value, "ST="))
			}
		}
	}
	flush()
	return out
}

func parseLsofName(name, protocol, state string) (Connection, bool) {
	// name forms: "127.0.0.1:8001->127.0.0.1:51000", "*:22",
	// "[::1]:8001->[::1]:51000", "192.168.1.5:53" (UDP).
	local, remote, hasRemote := strings.Cut(name, "->")
	localAddr, localPort, ok := splitHostPort(local)
	if !ok {
		return Connection{}, false
	}
	conn := Connection{
		Protocol:     protocol,
		LocalAddress: localAddr,
		LocalPort:    localPort,
	}
	if hasRemote {
		remoteAddr, remotePort, ok := splitHostPort(remote)
		if !ok {
			return Connection{}, false
		}
		conn.RemoteAddress = remoteAddr
		conn.RemotePort = remotePort
	}
	switch state {
	case "established":
		conn.State = "established"
	case "listen":
		conn.State = "listening"
	case "":
		if hasRemote {
			conn.State = "established"
		} else {
			conn.State = "listening"
		}
	default:
		return Connection{}, false
	}
	return conn, true
}

func splitHostPort(raw string) (string, int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, false
	}
	idx := strings.LastIndex(raw, ":")
	if idx < 0 {
		return "", 0, false
	}
	host := strings.Trim(raw[:idx], "[]")
	port, err := strconv.Atoi(raw[idx+1:])
	if err != nil {
		return "", 0, false
	}
	if host == "*" {
		host = "0.0.0.0"
	}
	return host, port, true
}

// windowsProcess is one Win32_Process JSON record. CommandLine is
// deliberately not selected by the collector query and has no field
// here, so it cannot be collected.
type windowsProcess struct {
	ProcessID       int    `json:"ProcessId"`
	ParentProcessID int    `json:"ParentProcessId"`
	Name            string `json:"Name"`
	ExecutablePath  string `json:"ExecutablePath"`
	CreationDate    string `json:"CreationDate"`
}

// parseWindowsProcesses parses ConvertTo-Json output (object or array).
func parseWindowsProcesses(output string) []Process {
	output = strings.TrimSpace(output)
	if output == "" {
		return nil
	}
	var many []windowsProcess
	if err := json.Unmarshal([]byte(output), &many); err != nil {
		var one windowsProcess
		if err := json.Unmarshal([]byte(output), &one); err != nil {
			return nil
		}
		many = []windowsProcess{one}
	}
	var out []Process
	for _, wp := range many {
		if wp.ProcessID <= 0 {
			continue
		}
		proc := Process{
			PID:            wp.ProcessID,
			ParentPID:      wp.ParentProcessID,
			Name:           wp.Name,
			ExecutablePath: wp.ExecutablePath,
		}
		if wp.CreationDate != "" {
			// CIM JSON dates arrive as /Date(1700000000000)/ or ISO.
			if t, err := time.Parse(time.RFC3339, wp.CreationDate); err == nil {
				proc.StartedAt = t.UTC()
			} else if strings.HasPrefix(wp.CreationDate, "/Date(") {
				inner := strings.TrimSuffix(strings.TrimPrefix(wp.CreationDate, "/Date("), ")/")
				if ms, err := strconv.ParseInt(inner, 10, 64); err == nil {
					proc.StartedAt = time.UnixMilli(ms).UTC()
				}
			}
		}
		out = append(out, proc)
	}
	return out
}

// windowsConnection is one Get-NetTCPConnection / Get-NetUDPEndpoint
// JSON record.
type windowsConnection struct {
	LocalAddress  string `json:"LocalAddress"`
	LocalPort     int    `json:"LocalPort"`
	RemoteAddress string `json:"RemoteAddress"`
	RemotePort    int    `json:"RemotePort"`
	State         string `json:"State"`
	OwningProcess int    `json:"OwningProcess"`
}

// parseWindowsConnections parses TCP connection JSON. UDP endpoints
// have no State or remote; pass protocol "udp" for those.
func parseWindowsConnections(output, protocol string, processes []Process) []Connection {
	output = strings.TrimSpace(output)
	if output == "" {
		return nil
	}
	var many []windowsConnection
	if err := json.Unmarshal([]byte(output), &many); err != nil {
		var one windowsConnection
		if err := json.Unmarshal([]byte(output), &one); err != nil {
			return nil
		}
		many = []windowsConnection{one}
	}
	byPID := map[int]Process{}
	for _, p := range processes {
		byPID[p.PID] = p
	}
	var out []Connection
	for _, wc := range many {
		state := strings.ToLower(wc.State)
		if protocol == "udp" {
			state = "listening"
		}
		if state == "listen" {
			state = "listening"
		}
		if state != "established" && state != "listening" {
			continue
		}
		conn := Connection{
			Protocol:      protocol,
			LocalAddress:  wc.LocalAddress,
			LocalPort:     wc.LocalPort,
			RemoteAddress: wc.RemoteAddress,
			RemotePort:    wc.RemotePort,
			State:         state,
			PID:           wc.OwningProcess,
		}
		if proc, ok := byPID[wc.OwningProcess]; ok {
			conn.ProcessName = proc.Name
			conn.ExecutablePath = proc.ExecutablePath
		}
		out = append(out, conn)
	}
	return out
}
