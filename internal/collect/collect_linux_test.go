//go:build linux

package collect

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseTabSeparated(t *testing.T) {
	out := "openssl\t3.0.2-0ubuntu1.18\ncurl\t8.5.0-2ubuntu10.6\nbadline-without-tab\n"
	list, observed := parseTabSeparated(out, SoftwareCap)
	if len(list) != 2 || observed != 2 {
		t.Fatalf("expected 2 entries observed 2, got %+v observed %d", list, observed)
	}
	if list[0].Name != "openssl" || list[0].Version != "3.0.2-0ubuntu1.18" {
		t.Fatalf("unexpected entry: %+v", list[0])
	}
}

func TestParseTabSeparatedTruncationCountsObserved(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 7; i++ {
		fmt.Fprintf(&b, "pkg%d\t1.0\n", i)
	}
	list, observed := parseTabSeparated(b.String(), 3)
	if len(list) != 3 || observed != 7 {
		t.Fatalf("expected 3 reported of 7 observed, got %d of %d", len(list), observed)
	}
	rec := sectionCompleteness(len(list), observed, 3)
	if rec.State != "truncated" || rec.ObservedTotal == nil || *rec.ObservedTotal != 7 {
		t.Fatalf("expected truncated with observed 7, got %+v", rec)
	}
}

func TestParseSystemdServicesTruncation(t *testing.T) {
	out := "a.service loaded active running A\n" +
		"b.service loaded inactive dead B\n" +
		"c.service loaded active running C\n" +
		"not-a-service line here\n"
	list, observed := parseSystemdServices(out, 2)
	if len(list) != 2 || observed != 3 {
		t.Fatalf("expected 2 reported of 3 observed, got %d of %d", len(list), observed)
	}
	if list[0].Name != "a" || list[0].Status != "running" {
		t.Fatalf("unexpected entry: %+v", list[0])
	}
}

func TestSectionCompletenessStates(t *testing.T) {
	complete := sectionCompleteness(2, 2, 500)
	if complete.State != "complete" || complete.ObservedTotal == nil || *complete.ObservedTotal != 2 {
		t.Fatalf("complete: %+v", complete)
	}
	probe := sectionCompleteness(500, -1, 500)
	if probe.State != "truncated" || probe.ObservedTotal != nil {
		t.Fatalf("probe truncated must keep observed unknown: %+v", probe)
	}
	unavailable := unavailableSection(500)
	if unavailable.State != "unavailable" || unavailable.Reported != 0 {
		t.Fatalf("unavailable: %+v", unavailable)
	}
	if SoftwareCap > 5000 || ServicesCap > 5000 {
		t.Fatalf("caps must align at or below the backend ingest limit: %d %d", SoftwareCap, ServicesCap)
	}
}
