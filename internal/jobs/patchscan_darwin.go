//go:build darwin

package jobs

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// scanPatchesDarwin parses `softwareupdate -l` output. Entries look like:
//
//   - Label: macOS Sonoma 14.5-23F79
//     Title: macOS Sonoma 14.5, Version: 14.5, Size: 1234567K, Recommended: YES, Action: restart,
//
// Only the Label line is used for the title; the following Title line
// is not needed. Entries without a Label are skipped.
func scanPatches(ctx context.Context) ([]MissingPatch, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "softwareupdate", "-l")
	out, err := cmd.Output()
	if err != nil {
		// softwareupdate exits non-zero with "No new software available."
		// on stdout when the host is fully patched.
		if strings.Contains(string(out), "No new software available") {
			return []MissingPatch{}, "", nil
		}
		return nil, "", &scanError{"softwareupdate -l failed: " + err.Error()}
	}
	return parseSoftwareUpdateList(string(out)), "", nil
}

// parseSoftwareUpdateList extracts Label entries from softwareupdate -l.
func parseSoftwareUpdateList(out string) []MissingPatch {
	patches := []MissingPatch{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "* Label:") {
			continue
		}
		title := strings.TrimSpace(strings.TrimPrefix(line, "* Label:"))
		if title == "" {
			continue
		}
		patches = append(patches, MissingPatch{
			Title:    title,
			Vendor:   "Apple",
			Severity: "unknown",
			Category: "os-update",
			OSFamily: "darwin",
		})
	}
	return patches
}
