//go:build windows

package jobs

import "testing"

func TestParseWindowsUpdateSearch(t *testing.T) {
	out := "Security Update for Windows (KB5034441)|5034441\r\nCumulative Update for Windows 11|5034123,5034441\r\n"
	patches := parseWindowsUpdateSearch(out)
	if len(patches) != 2 {
		t.Fatalf("expected 2 patches, got %d: %+v", len(patches), patches)
	}
	if patches[0].KBID != "KB5034441" {
		t.Fatalf("unexpected kb_id: %q", patches[0].KBID)
	}
	if patches[1].KBID != "KB5034123" {
		t.Fatalf("expected first KB kept, got %q", patches[1].KBID)
	}
}
