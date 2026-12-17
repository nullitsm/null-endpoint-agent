//go:build linux

package edr

import (
	"os"
	"testing"
	"time"
)

// Linux live snapshot checks against the real /proc of the test
// machine, plus synthetic /proc/net fixtures.

func TestLinuxLiveSnapshotSeesOwnProcess(t *testing.T) {
	procs, err := snapshotProcesses()
	if err != nil {
		t.Fatal(err)
	}
	if len(procs) == 0 {
		t.Fatal("no processes observed in live /proc snapshot")
	}
	found := false
	for _, p := range procs {
		if p.PID == os.Getpid() {
			found = true
			if p.ExecutablePath == "" {
				t.Fatal("own process has no executable path")
			}
		}
	}
	if !found {
		t.Fatal("own pid missing from live snapshot")
	}
	conns, err := snapshotConnections(procs)
	if err != nil {
		t.Fatal(err)
	}
	// Zero connections is a valid honest result on a quiet host; any
	// observed connection must carry a real state.
	for _, c := range conns {
		if c.State != "established" && c.State != "listening" {
			t.Fatalf("unexpected connection state %+v", c)
		}
	}
}

func TestParseProcStatFixture(t *testing.T) {
	// Synthetic stat line with spaces and parentheses in comm.
	stat := "4242 (my (odd) proc) S 1000 4242 4242 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 1 0 123456 1000000"
	boot := time.Unix(1700000000, 0).UTC()
	proc, ok := parseProcStat(stat, 4242, boot)
	if !ok {
		t.Fatal("parse failed")
	}
	if proc.ParentPID != 1000 || proc.Name != "my (odd) proc" {
		t.Fatalf("proc = %+v", proc)
	}
	if proc.StartedAt.IsZero() {
		t.Fatal("start time not derived")
	}
}

func TestParseProcNetFixture(t *testing.T) {
	// Synthetic /proc/net/tcp fixture: 127.0.0.1:8001 established to
	// 127.0.0.1:51000, plus a listening 0.0.0.0:4444, plus a
	// time_wait row that must be filtered out.
	content := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0100007F:1F41 0100007F:C738 01 00000000:00000000 00:00000000 00000000  1000        0 11111 1 00000000 100 0 0 10 0\n" +
		"   1: 00000000:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 00000000 100 0 0 10 0\n" +
		"   2: 0100007F:1F42 0100007F:C739 06 00000000:00000000 00:00000000 00000000  1000        0 33333 1 00000000 100 0 0 10 0\n"
	conns := parseProcNet(content, "tcp")
	if len(conns) != 2 {
		t.Fatalf("conns = %+v", conns)
	}
	est := conns["11111"]
	if est.LocalAddress != "127.0.0.1" || est.LocalPort != 8001 ||
		est.RemotePort != 51000 || est.State != "established" {
		t.Fatalf("established = %+v", est)
	}
	if conns["22222"].State != "listening" || conns["22222"].LocalPort != 4444 {
		t.Fatalf("listening = %+v", conns["22222"])
	}
}
