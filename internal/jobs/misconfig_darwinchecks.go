package jobs

// macOS (darwin) misconfiguration checks.
//
// This file has NO build tag on purpose, matching the Linux and
// Windows check files: the check logic and its parsers are pure
// functions over command output, so they compile and are unit-tested
// on Linux with fixture output. They only RUN on macOS
// (RunMisconfigScan dispatches on runtime.GOOS).
//
// Detection only: the FileVault check reports the state fdesetup
// reports. NULL does not enable FileVault and does not manage or
// escrow recovery keys. There is no macOS USB mass-storage posture
// check: macOS has no built-in read-only signal for a USB storage
// restriction policy (system_profiler lists attached devices, not
// policy, and restrictions arrive via MDM profiles), so no check is
// invented for it.
import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// darwinMisconfigChecks returns the macOS misconfiguration checks.
func darwinMisconfigChecks() []misconfigCheck {
	env := defaultDarwinEnv()
	return []misconfigCheck{
		{"darwin-filevault-off", func(ctx context.Context) *MisconfigFinding { return env.checkFileVault(ctx) }},
	}
}

// darwinEnv bundles the OS interactions the macOS checks need.
type darwinEnv struct {
	// run executes a command and returns its combined stdout.
	run func(ctx context.Context, name string, args ...string) (string, error)
}

func defaultDarwinEnv() *darwinEnv {
	return &darwinEnv{
		run: func(ctx context.Context, name string, args ...string) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, name, args...).Output()
			return string(out), err
		},
	}
}

func darwinFinding(checkID, title, severity, category, evidence, remediation string) *MisconfigFinding {
	return &MisconfigFinding{
		CheckID:     checkID,
		Title:       title,
		Severity:    severity,
		Category:    category,
		OSFamily:    "darwin",
		Evidence:    evidence,
		Remediation: remediation,
	}
}

// --- FileVault ---------------------------------------------------------------

type fileVaultState int

const (
	fileVaultUnknown fileVaultState = iota
	fileVaultOn
	fileVaultOff
	fileVaultEncrypting
)

// parseFileVaultStatus parses `fdesetup status` output, which looks
// like "FileVault is On." or "FileVault is Off." (a deferred
// enablement still reports Off until the next restart, so the disk
// is not encrypted yet and Off wins). While initial encryption runs
// it also prints an "Encryption in progress" line. Anything else is
// unknown, never assumed on. The second return value is the matched
// status line, for evidence.
func parseFileVaultStatus(out string) (fileVaultState, string) {
	onLine, progressLine := "", ""
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		switch {
		case strings.Contains(lower, "filevault is off"):
			return fileVaultOff, trimmed
		case strings.Contains(lower, "encryption in progress"):
			progressLine = trimmed
		case strings.Contains(lower, "filevault is on"):
			onLine = trimmed
		}
	}
	if progressLine != "" {
		return fileVaultEncrypting, progressLine
	}
	if onLine != "" {
		return fileVaultOn, onLine
	}
	return fileVaultUnknown, ""
}

// checkFileVault flags FileVault being off, per `fdesetup status`
// (read-only, no privileges required). Detection only: NULL does
// not enable FileVault or manage recovery keys. When fdesetup
// cannot run or its output cannot be parsed, the state is reported
// as unknown with a "could not be verified" finding, never as
// compliant.
func (e *darwinEnv) checkFileVault(ctx context.Context) *MisconfigFinding {
	const remediation = "Enable FileVault in System Settings > Privacy & Security > FileVault (or via your MDM), and escrow the recovery key in your existing key-management system. NULL only detects this state; it does not enable FileVault or manage recovery keys."
	out, err := e.run(ctx, "fdesetup", "status")
	if err != nil {
		return darwinFinding("darwin-filevault-off", "FileVault state could not be verified", "medium",
			"data-security", "fdesetup status could not be run ("+firstLine(err.Error())+"); whether FileVault is on is unknown, not compliant",
			"Run fdesetup status on the Mac to confirm the FileVault state. "+remediation)
	}
	state, line := parseFileVaultStatus(out)
	switch state {
	case fileVaultOn:
		return nil
	case fileVaultOff:
		return darwinFinding("darwin-filevault-off", "FileVault disk encryption is off", "high",
			"data-security", "fdesetup status reports: "+line,
			remediation)
	case fileVaultEncrypting:
		return darwinFinding("darwin-filevault-off", "FileVault encryption is still in progress", "medium",
			"data-security", "fdesetup status reports encryption is not complete: "+line,
			"Leave the Mac powered and signed in until FileVault encryption completes, then rescan. "+remediation)
	default:
		return darwinFinding("darwin-filevault-off", "FileVault state could not be verified", "medium",
			"data-security", "fdesetup status output could not be parsed; whether FileVault is on is unknown, not compliant",
			"Run fdesetup status on the Mac to confirm the FileVault state. "+remediation)
	}
}
