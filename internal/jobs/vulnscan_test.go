package jobs

import (
	"testing"
)

func TestParseVersionAndCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.1.1", "1.1.1", 0},
		{"1.1.1f", "1.1.1", 0},
		{"1.0.2", "1.1.1", -1},
		{"3.0.2", "1.1.1", 1},
		{"8.9", "8.9.1", -1},
		{"10.0", "9.9.9", 1},
	}
	for _, c := range cases {
		if got := compareVersions(parseVersion(c.a), parseVersion(c.b)); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
	if parseVersion("not-a-version") != nil {
		t.Error("unparsable version should return nil")
	}
}

func TestParseSSListening(t *testing.T) {
	out := `State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*
LISTEN 0 4096 [::]:22 [::]:*
LISTEN 0 4096 127.0.0.1:8001 0.0.0.0:*
LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*
`
	ports := parseSSListening(out)
	if len(ports) != 3 {
		t.Fatalf("expected 3 distinct ports (22 deduped across v4/v6), got %+v", ports)
	}
	if ports[0].port != 22 || ports[1].port != 53 || ports[2].port != 8001 {
		t.Fatalf("ports must be sorted and deduped, got %+v", ports)
	}
}

func TestParseNetstatListening(t *testing.T) {
	// macOS form.
	mac := `Active Internet connections
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  *.22                   *.*                    LISTEN
tcp4       0      0  127.0.0.1.8080         *.*                    LISTEN
tcp4       0      0  10.0.0.5.12345         10.0.0.6.443           ESTABLISHED
`
	ports := parseNetstatListening(mac)
	if len(ports) != 2 {
		t.Fatalf("expected 2 listening ports, got %+v", ports)
	}
	// Windows form.
	win := `Active Connections
  Proto  Local Address          Foreign Address        State
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING
  TCP    127.0.0.1:8080         0.0.0.0:0              LISTENING
  TCP    192.168.1.2:50000      93.184.216.34:443      ESTABLISHED
`
	ports = parseNetstatListening(win)
	if len(ports) != 2 {
		t.Fatalf("expected 2 listening ports, got %+v", ports)
	}
	if ports[0].port != 135 || ports[1].port != 8080 {
		t.Fatalf("unexpected ports: %+v", ports)
	}
}

func TestParseProcNetTCP(t *testing.T) {
	// Synthesised /proc/net/tcp content is covered by the live fallback
	// path; here we check the parser handles the real file on Linux.
	ports := parseProcNetTCP()
	// On this VM at least one listening socket (or none) is possible;
	// the invariant is sorted, deduped, non-zero ports.
	for i, p := range ports {
		if p.port == 0 {
			t.Fatalf("port 0 reported: %+v", ports)
		}
		if i > 0 && ports[i-1].port >= p.port {
			t.Fatalf("ports not sorted/deduped: %+v", ports)
		}
	}
}

func TestSplitHostPort(t *testing.T) {
	cases := []struct {
		in   string
		port int
	}{
		{"0.0.0.0:22", 22},
		{"[::]:443", 443},
		{"127.0.0.1.8080", 8080},
		{"*.22", 22},
		{"0.0.0.0:*", 0},
		{"", 0},
		{"no-port", 0},
	}
	for _, c := range cases {
		if _, p := splitHostPort(c.in); p != c.port {
			t.Errorf("splitHostPort(%q) = %d, want %d", c.in, p, c.port)
		}
	}
}

func TestOSEOLTableHasOnlyPastOrFutureDates(t *testing.T) {
	// The table must not flag a supported release: Ubuntu 24.04 (the
	// VM's release) must not be in it, and 22.04 must not be either.
	if _, ok := osEOL["ubuntu"]["24.04"]; ok {
		t.Error("24.04 must not be in the EOL table (supported until 2029)")
	}
	if _, ok := osEOL["ubuntu"]["22.04"]; ok {
		t.Error("22.04 must not be in the EOL table (supported until 2027)")
	}
	if _, ok := osEOL["ubuntu"]["20.04"]; !ok {
		t.Error("20.04 (EOL 2025-05-31) must be in the EOL table")
	}
}
