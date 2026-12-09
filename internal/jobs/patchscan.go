package jobs

import (
	"context"
	"time"
)

// scanError is a scan failure (missing tool, unreadable package state).
// It is distinct from "no patches found", which is a successful scan
// with an empty list.
type scanError struct{ msg string }

func (e *scanError) Error() string { return e.msg }

// MissingPatch is one entry of a patch_scan output
// (agent_service.py: {"missing_patches": [{title, vendor?, kb_id?,
// severity, category?, cve_ids?, os_family?}], "scanned_at": iso}).
// Severity is "unknown" when the OS package source does not report one:
// the agent does not guess a severity it cannot observe.
type MissingPatch struct {
	Title    string   `json:"title"`
	Vendor   string   `json:"vendor,omitempty"`
	KBID     string   `json:"kb_id,omitempty"`
	Severity string   `json:"severity"`
	Category string   `json:"category,omitempty"`
	CVEIDs   []string `json:"cve_ids,omitempty"`
	OSFamily string   `json:"os_family,omitempty"`
}

// PatchScanOutput is the patch_scan job output.
type PatchScanOutput struct {
	MissingPatches []MissingPatch `json:"missing_patches"`
	ScannedAt      string         `json:"scanned_at"`
	Note           string         `json:"note,omitempty"`
}

// ScanPatches runs a real missing-patch scan for the host OS and
// returns only patches actually found missing. An empty list is a
// valid honest result (a fully patched host). The OS implementation
// lives in patchscan_<os>.go (build-tagged).
func ScanPatches(ctx context.Context) (*PatchScanOutput, error) {
	patches, note, err := scanPatches(ctx)
	if err != nil {
		return nil, err
	}
	if patches == nil {
		patches = []MissingPatch{}
	}
	return &PatchScanOutput{
		MissingPatches: patches,
		ScannedAt:      time.Now().UTC().Format(time.RFC3339),
		Note:           note,
	}, nil
}
