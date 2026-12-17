//go:build windows

package edr

import (
	"context"
	"os/exec"
	"time"
)

// Windows collector. Parser-fixture-tested only and labelled
// unverified until it runs on a real Windows endpoint. The CIM query
// deliberately does not select CommandLine, and no username is read.

const platformName = "windows"
const platformVerified = false

func runCollectorCmd(script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", script)
	out, err := cmd.Output()
	return string(out), err
}

func snapshotProcesses() ([]Process, error) {
	out, err := runCollectorCmd(
		"Get-CimInstance Win32_Process | " +
			"Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CreationDate | " +
			"ConvertTo-Json -Depth 2",
	)
	if err != nil {
		return nil, err
	}
	return parseWindowsProcesses(out), nil
}

func snapshotConnections(processes []Process) ([]Connection, error) {
	var out []Connection
	tcpOut, err := runCollectorCmd(
		"Get-NetTCPConnection | " +
			"Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | " +
			"ConvertTo-Json -Depth 2",
	)
	if err != nil {
		return nil, err
	}
	out = append(out, parseWindowsConnections(tcpOut, "tcp", processes)...)
	udpOut, err := runCollectorCmd(
		"Get-NetUDPEndpoint | " +
			"Select-Object LocalAddress,LocalPort,OwningProcess | " +
			"ConvertTo-Json -Depth 2",
	)
	if err == nil {
		out = append(out, parseWindowsConnections(udpOut, "udp", processes)...)
	}
	return out, nil
}

// signerStatus: Authenticode verification is not wired in Phase 1 and
// Windows is unverified, so this reports unavailable, never guessed.
func signerStatus(path string) string {
	return "unavailable"
}
