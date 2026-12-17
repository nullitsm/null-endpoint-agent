package edr

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fixtures in this file are labelled synthetic. macOS real validation
// is pending Miah running the agent on her Mac; Windows is unverified
// until real hardware runs it.

func TestDiffProcessesAndConnections(t *testing.T) {
	prev := []Process{{PID: 1, Name: "init"}, {PID: 2, Name: "gone", ExecutablePath: "/usr/bin/gone"}}
	cur := []Process{{PID: 1, Name: "init"}, {PID: 3, ParentPID: 1, Name: "new", ExecutablePath: "/tmp/new"}}
	started, stopped := diffProcesses(prev, cur)
	if len(started) != 1 || started[0].PID != 3 {
		t.Fatalf("started = %+v", started)
	}
	if len(stopped) != 1 || stopped[0].PID != 2 {
		t.Fatalf("stopped = %+v", stopped)
	}
	prevC := []Connection{{Protocol: "tcp", LocalAddress: "127.0.0.1", LocalPort: 1, RemoteAddress: "127.0.0.1", RemotePort: 2, State: "established", PID: 3}}
	curC := []Connection{{Protocol: "tcp", LocalAddress: "0.0.0.0", LocalPort: 4444, State: "listening", PID: 3}}
	appeared, disappeared := diffConnections(prevC, curC)
	if len(appeared) != 1 || appeared[0].State != "listening" {
		t.Fatalf("appeared = %+v", appeared)
	}
	if len(disappeared) != 1 || disappeared[0].RemotePort != 2 {
		t.Fatalf("disappeared = %+v", disappeared)
	}
}

func TestSpoolBoundGapAndPermissions(t *testing.T) {
	dir := t.TempDir()
	spool, err := OpenSpool(dir, 1200, 100)
	if err != nil {
		t.Fatal(err)
	}
	var events []Event
	for i := 0; i < 20; i++ {
		events = append(events, Event{
			EventType: "process_started", SchemaVersion: 1, Collector: CollectorVersion,
			ObservedAt:     time.Now().UTC().Format(time.RFC3339),
			ProcessName:    "synthetic-process-with-a-long-name",
			ExecutablePath: "/tmp/synthetic-process-with-a-long-name",
			Attributes:     map[string]interface{}{},
		})
	}
	if err := spool.Append(events); err != nil {
		t.Fatal(err)
	}
	if spool.Report().DroppedTotal == 0 {
		t.Fatal("bounded spool dropped nothing at a 1200 byte cap")
	}
	gap := spool.TakeGap()
	if gap == nil || gap.Count == 0 || gap.From != 1 {
		t.Fatalf("gap = %+v", gap)
	}
	if spool.TakeGap() != nil {
		t.Fatal("gap marker must clear after being taken")
	}
	for _, name := range []string{"edr-state.json", "edr-spool.jsonl"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 600", name, info.Mode().Perm())
		}
	}
	// Sequences survive reopen and keep increasing.
	before := spool.Peek(1)[0].Sequence
	reopened, err := OpenSpool(dir, 1200, 100)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.InstanceID() != spool.InstanceID() {
		t.Fatal("collector instance id must persist across restarts")
	}
	if err := reopened.Append([]Event{{
		EventType: "collector_started", SchemaVersion: 1,
		ObservedAt: time.Now().UTC().Format(time.RFC3339),
		Attributes: map[string]interface{}{},
	}}); err != nil {
		t.Fatal(err)
	}
	last := reopened.Peek(reopened.Len())[reopened.Len()-1]
	if last.Sequence <= before {
		t.Fatalf("sequence did not increase: before %d last %d", before, last.Sequence)
	}
}

func TestDiffFilesRenameModifiedDeleted(t *testing.T) {
	now := time.Now().UTC()
	prev := map[string]FileState{
		"/dl/a.txt": {Path: "/dl/a.txt", Size: 3, ModTime: now, Label: "Downloads"},
		"/dl/b.txt": {Path: "/dl/b.txt", Size: 4, ModTime: now, Label: "Downloads"},
		"/dl/c.txt": {Path: "/dl/c.txt", Size: 5, ModTime: now, Label: "Downloads"},
	}
	cur := map[string]FileState{
		"/dl/a-renamed.txt": {Path: "/dl/a-renamed.txt", Size: 3, ModTime: now, Label: "Downloads"},
		"/dl/b.txt":         {Path: "/dl/b.txt", Size: 9, ModTime: now.Add(time.Second), Label: "Downloads"},
		"/dl/d.txt":         {Path: "/dl/d.txt", Size: 1, ModTime: now, Label: "Downloads"},
	}
	kinds := map[string]string{}
	for _, change := range diffFiles(prev, cur) {
		kinds[change.State.Path] = change.Kind
		if change.Kind == "file_renamed" && change.PreviousPath != "/dl/a.txt" {
			t.Fatalf("rename previous = %q", change.PreviousPath)
		}
	}
	if kinds["/dl/a-renamed.txt"] != "file_renamed" ||
		kinds["/dl/b.txt"] != "file_modified" ||
		kinds["/dl/c.txt"] != "file_deleted" ||
		kinds["/dl/d.txt"] != "file_created" {
		t.Fatalf("kinds = %+v", kinds)
	}
}

func TestParsePSCommFixture(t *testing.T) {
	// Synthetic macOS ps comm fixture. No arguments, no usernames.
	out := "    1     0 /sbin/launchd\n  501     1 /Applications/Example App.app/Contents/MacOS/Example\n  777   501 /Users/test/Downloads/harmless\n"
	procs := parsePSComm(out)
	if len(procs) != 3 {
		t.Fatalf("procs = %+v", procs)
	}
	if procs[1].ExecutablePath != "/Applications/Example App.app/Contents/MacOS/Example" {
		t.Fatalf("path with spaces = %q", procs[1].ExecutablePath)
	}
	if procs[2].ParentPID != 501 || procs[2].Name != "harmless" {
		t.Fatalf("proc = %+v", procs[2])
	}
}

func TestParseLsofFixture(t *testing.T) {
	// Synthetic macOS lsof field fixture.
	out := "p777\ncharmless\nf3\nn127.0.0.1:51000->127.0.0.1:8001\nPTCP\nTST=ESTABLISHED\nf4\nn*:4444\nPTCP\nTST=LISTEN\np888\ncother\nf5\nn192.168.1.5:5353\nPUDP\n"
	procs := []Process{{PID: 777, Name: "harmless", ExecutablePath: "/Users/test/Downloads/harmless"}}
	conns := parseLsof(out, procs)
	if len(conns) != 3 {
		t.Fatalf("conns = %+v", conns)
	}
	if conns[0].RemoteAddress != "127.0.0.1" || conns[0].RemotePort != 8001 ||
		conns[0].ExecutablePath != "/Users/test/Downloads/harmless" {
		t.Fatalf("conn0 = %+v", conns[0])
	}
	if conns[1].State != "listening" || conns[1].LocalPort != 4444 {
		t.Fatalf("conn1 = %+v", conns[1])
	}
}

func TestParseWindowsFixtures(t *testing.T) {
	// Synthetic Windows CIM fixtures, unverified on real hardware.
	procs := parseWindowsProcesses(`[
		{"ProcessId": 4242, "ParentProcessId": 1000, "Name": "harmless.exe",
		 "ExecutablePath": "C:\\Users\\test\\Downloads\\harmless.exe",
		 "CreationDate": "/Date(1700000000000)/"},
		{"ProcessId": 4, "ParentProcessId": 0, "Name": "System", "ExecutablePath": ""}
	]`)
	if len(procs) != 2 || procs[0].ParentPID != 1000 || procs[0].StartedAt.IsZero() {
		t.Fatalf("procs = %+v", procs)
	}
	conns := parseWindowsConnections(`[
		{"LocalAddress": "192.168.1.5", "LocalPort": 51000,
		 "RemoteAddress": "203.0.113.10", "RemotePort": 443,
		 "State": "Established", "OwningProcess": 4242},
		{"LocalAddress": "0.0.0.0", "LocalPort": 4444,
		 "RemoteAddress": "0.0.0.0", "RemotePort": 0,
		 "State": "Listen", "OwningProcess": 4242},
		{"LocalAddress": "192.168.1.5", "LocalPort": 51001,
		 "RemoteAddress": "203.0.113.11", "RemotePort": 80,
		 "State": "TimeWait", "OwningProcess": 4242}
	]`, "tcp", procs)
	if len(conns) != 2 {
		t.Fatalf("conns = %+v", conns)
	}
	if conns[0].ProcessName != "harmless.exe" || conns[1].State != "listening" {
		t.Fatalf("conns = %+v", conns)
	}
}

func TestEventJSONHasNoForbiddenFields(t *testing.T) {
	event := Event{
		ClientEventID: newUUID(), Sequence: 1, EventType: "process_started",
		SchemaVersion: 1, Collector: CollectorVersion,
		ObservedAt:  time.Now().UTC().Format(time.RFC3339),
		ProcessName: "x", ExecutablePath: "/tmp/x",
		Attributes: map[string]interface{}{},
	}
	data, err := json.Marshal(Batch{
		BatchID: newUUID(), CollectorInstanceID: newUUID(),
		CollectorVersion: CollectorVersion, Platform: "linux",
		SentAt: time.Now().UTC().Format(time.RFC3339),
		Events: []Event{event},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"command_line", "username", "file_content", "browser_history",
		"dns_query", "payload", "keystrokes", "screenshot",
	} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("batch JSON contains forbidden field %q", forbidden)
		}
	}
}

func TestUploadBackoffCaps(t *testing.T) {
	if uploadBackoff(0) != 0 || uploadBackoff(1) != 2*time.Second {
		t.Fatal("backoff start wrong")
	}
	if uploadBackoff(50) != 5*time.Minute {
		t.Fatal("backoff must cap at five minutes")
	}
}
