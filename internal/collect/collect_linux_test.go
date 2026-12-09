//go:build linux

package collect

import "testing"

func TestParseTabSeparated(t *testing.T) {
	out := "openssl\t3.0.2-0ubuntu1.18\ncurl\t8.5.0-2ubuntu10.6\nbadline-without-tab\n"
	list := parseTabSeparated(out, 10000)
	if len(list) != 2 {
		t.Fatalf("expected 2 entries, got %+v", list)
	}
	if list[0].Name != "openssl" || list[0].Version != "3.0.2-0ubuntu1.18" {
		t.Fatalf("unexpected entry: %+v", list[0])
	}
}
