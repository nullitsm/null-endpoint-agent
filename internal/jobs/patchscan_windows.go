//go:build windows

package jobs

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// scanPatchesWindows queries the Windows Update Agent through the COM
// UpdateSearcher (IsInstalled=0). PowerShell is invoked with an
// argument list, never a shell. Output lines are "Title|KB1234567"
// (KB list may be empty). This path is untested on a real Windows host
// in this VM; see README.
func scanPatches(ctx context.Context) ([]MissingPatch, string, error) {
	script := `$s = New-Object -ComObject Microsoft.Update.Session; ` +
		`$r = $s.CreateUpdateSearcher().Search('IsInstalled=0'); ` +
		`foreach ($u in $r.Updates) { $kb = ($u.KBArticleIDs -join ','); Write-Output ($u.Title + '|' + $kb) }`
	ctx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := cmd.Output()
	if err != nil {
		return nil, "", &scanError{"Windows Update search failed: " + err.Error()}
	}
	return parseWindowsUpdateSearch(string(out)), "", nil
}

// parseWindowsUpdateSearch parses "Title|KB1,KB2" lines.
func parseWindowsUpdateSearch(out string) []MissingPatch {
	patches := []MissingPatch{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		title, kb, _ := strings.Cut(line, "|")
		title = strings.TrimSpace(title)
		if title == "" {
			continue
		}
		kb = strings.TrimSpace(kb)
		kbID := ""
		if kb != "" {
			// Keep the first KB article as kb_id; the rest stay in
			// the title only implicitly (the server keys on kb_id).
			if first, _, ok := strings.Cut(kb, ","); ok {
				kbID = "KB" + strings.TrimSpace(first)
			}
		}
		patches = append(patches, MissingPatch{
			Title:    title,
			Vendor:   "Microsoft",
			KBID:     kbID,
			Severity: "unknown",
			Category: "os-update",
			OSFamily: "windows",
		})
	}
	return patches
}
