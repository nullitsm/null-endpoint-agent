//go:build darwin

package jobs

import "testing"

func TestParseSoftwareUpdateList(t *testing.T) {
	out := `Software Update Tool

Finding available software
	* Label: macOS Sonoma 14.5-23F79
		Title: macOS Sonoma 14.5, Version: 14.5, Size: 1234567K, Recommended: YES, Action: restart,
	* Label: Safari-17.5
		Title: Safari, Version: 17.5, Size: 123456K, Recommended: YES,
`
	patches := parseSoftwareUpdateList(out)
	if len(patches) != 2 {
		t.Fatalf("expected 2 patches, got %d: %+v", len(patches), patches)
	}
	if patches[0].Title != "macOS Sonoma 14.5-23F79" || patches[0].Vendor != "Apple" {
		t.Fatalf("unexpected patch: %+v", patches[0])
	}
}
