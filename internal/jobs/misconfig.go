// Package jobs: misconfiguration scanning (Phase 2).
//
// RunMisconfigScan performs REAL, local, read-only configuration checks
// and reports each misconfiguration as a finding with a stable check
// id, severity, evidence, and remediation. It changes nothing on the
// host: every check reads files, runs read-only commands, or inspects
// listening sockets. Enforcement ("Deploy Secure Configuration") is a
// server-side concept that issues a config_apply job; the agent
// applies the allowlisted settings in that job and verifies each one
// (see configapply.go), and only a verification scan can mark the
// finding verified.
//
// Linux checks run on Linux (see misconfig_linux.go); Windows checks
// run on Windows (see misconfig_windows.go). Each check's parsing is
// factored into a pure function over fixture text so the checks are
// unit-testable on any OS; see docs/MISCONFIG_CHECKS.md for the list.
package jobs

import (
	"context"
	"runtime"
	"time"
)

// MisconfigFinding is one entry of a misconfig_scan output.
type MisconfigFinding struct {
	CheckID     string `json:"check_id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"` // critical | high | medium | low
	Category    string `json:"category"`
	OSFamily    string `json:"os_family"` // linux | windows
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
}

// MisconfigScanOutput is the misconfig_scan job output.
type MisconfigScanOutput struct {
	Hostname  string             `json:"hostname"`
	OS        string             `json:"os"`
	ScannedAt string             `json:"scanned_at"`
	ChecksRun int                `json:"checks_run"`
	Findings  []MisconfigFinding `json:"findings"`
	Note      string             `json:"note,omitempty"`
}

// misconfigCheck is one check: a stable id plus a function that
// returns a finding when the host is misconfigured, or nil when the
// host passes or the check does not apply (e.g. the software the
// check inspects is not installed). A nil return is never a finding.
type misconfigCheck struct {
	id  string
	run func(ctx context.Context) *MisconfigFinding
}

// RunMisconfigScan runs every check applicable to this OS and returns
// the findings. It never returns an error for a host with no findings
// or for an unsupported OS: an empty findings list is an honest
// result. Individual check failures (a file that cannot be read, a
// command that is missing) are treated as "check does not apply" so
// one unreadable file cannot fail the whole scan; the scan output
// carries the number of checks that actually ran.
func RunMisconfigScan(ctx context.Context, hostname string) (*MisconfigScanOutput, error) {
	if hostname == "" {
		hostname = "localhost"
	}
	out := &MisconfigScanOutput{
		Hostname:  hostname,
		OS:        runtime.GOOS,
		ScannedAt: time.Now().UTC().Format(time.RFC3339),
		Findings:  []MisconfigFinding{},
	}
	var checks []misconfigCheck
	switch runtime.GOOS {
	case "linux":
		checks = linuxMisconfigChecks()
	case "windows":
		checks = windowsMisconfigChecks()
	default:
		out.Note = "misconfig_scan has no checks for " + runtime.GOOS + "; no findings reported"
		return out, nil
	}
	for _, c := range checks {
		out.ChecksRun++
		if f := c.run(ctx); f != nil {
			out.Findings = append(out.Findings, *f)
		}
	}
	return out, nil
}
