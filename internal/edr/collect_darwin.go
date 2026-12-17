//go:build darwin

package edr

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// macOS user-mode collector. Cross-compiled and fixture-tested in the
// Linux VM; real Mac validation is pending Miah running it on her
// MacBook Air, and nothing here claims otherwise. No Endpoint
// Security entitlement, no sudo, no command lines (ps comm only,
// never args), no usernames.

const platformName = "darwin"
const platformVerified = false

func runCollectorCmd(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.Output()
	return string(out), err
}

func snapshotProcesses() ([]Process, error) {
	out, err := runCollectorCmd("ps", "-axww", "-o", "pid=,ppid=,comm=")
	if err != nil {
		return nil, err
	}
	return parsePSComm(out), nil
}

func snapshotConnections(processes []Process) ([]Connection, error) {
	out, err := runCollectorCmd("lsof", "-nP", "-iTCP", "-iUDP", "-F", "pcnPT")
	if err != nil && out == "" {
		return nil, err
	}
	// lsof exits non-zero when some processes are unreadable; the
	// readable output is still real observation.
	return parseLsof(out, processes), nil
}

// signerStatus uses codesign verification display. Signed means
// codesign reports an authority; unsigned means it reports the file
// is not signed; anything else is unavailable, never guessed.
func signerStatus(path string) string {
	if path == "" {
		return "unavailable"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "codesign", "-dv", path)
	out, err := cmd.CombinedOutput()
	text := string(out)
	if strings.Contains(text, "not signed") || strings.Contains(text, "code object is not signed") {
		return "unsigned"
	}
	if err == nil && strings.Contains(text, "Authority=") {
		return "signed"
	}
	if err == nil && strings.Contains(text, "Signature=adhoc") {
		return "unsigned"
	}
	return "unavailable"
}
