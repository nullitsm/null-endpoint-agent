// Package edr is the NULL agent observe-only EDR telemetry collector
// (Phase 1, approved Dec 17, 2026).
//
// It snapshot-diffs processes and network connections every 15
// seconds, polls scoped watched folders (Downloads plus an optional
// validation test folder) for file metadata changes, spools events in
// a bounded 0600 local file with sequence numbers and explicit gap
// markers, and batch-uploads every 60 seconds or at an event ceiling.
// The loop is independent of the 30-minute heartbeat.
//
// Privacy defaults are structural: there is no field for command
// lines, usernames, file contents, keystrokes, screenshots, browser
// history, DNS contents, or network payloads, and collectors never
// read them. Executable paths and remote addresses are collected
// because investigation needs them.
//
// Observe-only: this package never kills a process, quarantines a
// file, isolates the endpoint, or claims prevention or a clean
// verdict. Snapshot polling can miss short-lived activity; the
// backend and UI label that limit.
//
// Platform state: Linux is validated live in the local VM. macOS is
// cross-compiled and fixture-tested here; real Mac validation is
// pending Miah running it. Windows parsers are fixture-tested and
// labelled unverified until they run on a real Windows endpoint.
package edr

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CollectorVersion is reported with every batch and health event.
const CollectorVersion = "edr-phase1-1"

// SchemaVersion is the event schema version sent to the backend.
const SchemaVersion = 1

// Event is one telemetry event, matching the backend strict schema.
// Pointer fields are omitted when not observed, never sent as zero
// guesses.
type Event struct {
	ClientEventID     string                 `json:"client_event_id"`
	Sequence          int64                  `json:"sequence"`
	EventType         string                 `json:"event_type"`
	SchemaVersion     int                    `json:"schema_version"`
	Collector         string                 `json:"collector"`
	ObservedAt        string                 `json:"observed_at"`
	PID               *int                   `json:"pid,omitempty"`
	ParentPID         *int                   `json:"parent_pid,omitempty"`
	ProcessName       string                 `json:"process_name,omitempty"`
	ParentProcessName string                 `json:"parent_process_name,omitempty"`
	ExecutablePath    string                 `json:"executable_path,omitempty"`
	ExecutableSHA256  string                 `json:"executable_sha256,omitempty"`
	SignerStatus      string                 `json:"signer_status,omitempty"`
	ProcessStartedAt  string                 `json:"process_started_at,omitempty"`
	Protocol          string                 `json:"protocol,omitempty"`
	LocalAddress      string                 `json:"local_address,omitempty"`
	LocalPort         *int                   `json:"local_port,omitempty"`
	RemoteAddress     string                 `json:"remote_address,omitempty"`
	RemotePort        *int                   `json:"remote_port,omitempty"`
	ConnectionState   string                 `json:"connection_state,omitempty"`
	FilePath          string                 `json:"file_path,omitempty"`
	FileSizeBytes     *int64                 `json:"file_size_bytes,omitempty"`
	FileExtension     string                 `json:"file_extension,omitempty"`
	FileSHA256        string                 `json:"file_sha256,omitempty"`
	FileModifiedAt    string                 `json:"file_modified_at,omitempty"`
	Attributes        map[string]interface{} `json:"attributes"`
}

// SpoolReport is the spool state carried with each batch.
type SpoolReport struct {
	Bytes        int64 `json:"bytes"`
	Events       int64 `json:"events"`
	DroppedTotal int64 `json:"dropped_total"`
}

// Batch is one upload to POST /api/v1/agents/{device_id}/edr/events.
type Batch struct {
	BatchID             string      `json:"batch_id"`
	CollectorInstanceID string      `json:"collector_instance_id"`
	CollectorVersion    string      `json:"collector_version"`
	AgentVersion        string      `json:"agent_version"`
	Platform            string      `json:"platform"`
	SentAt              string      `json:"sent_at"`
	Spool               SpoolReport `json:"spool"`
	Events              []Event     `json:"events"`
}

// Process is one observed process in a snapshot. No command line and
// no username are ever collected.
type Process struct {
	PID            int
	ParentPID      int
	Name           string
	ExecutablePath string
	StartedAt      time.Time // zero when the platform did not report it
}

// Connection is one observed network socket in a snapshot. No payload
// or DNS content is ever collected.
type Connection struct {
	Protocol       string
	LocalAddress   string
	LocalPort      int
	RemoteAddress  string
	RemotePort     int
	State          string // established | listening | other platform state
	PID            int    // 0 when attribution is unavailable
	ProcessName    string
	ExecutablePath string
}

// FileState is the metadata of one file in a watched folder. Contents
// are never read for upload; executable and script files may be
// hashed locally and only the hash is sent.
type FileState struct {
	Path    string
	Size    int64
	ModTime time.Time
	Label   string // watched folder label, for example Downloads
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is effectively impossible; fall back to
		// a time-derived value rather than crashing the collector.
		n := time.Now().UnixNano()
		for i := range b {
			b[i] = byte(n >> (8 * (i % 8)))
		}
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func intPtr(v int) *int { return &v }

func int64Ptr(v int64) *int64 { return &v }

// hashFile streams a SHA-256 of a readable file up to a size cap.
// It returns a short reason instead of a hash when hashing is not
// possible, so the event states hash-unavailable honestly.
func hashFile(path string, maxBytes int64) (string, string) {
	info, err := os.Stat(path)
	if err != nil {
		return "", "not_readable"
	}
	if !info.Mode().IsRegular() {
		return "", "not_regular_file"
	}
	if info.Size() > maxBytes {
		return "", "too_large_to_hash"
	}
	f, err := os.Open(path)
	if err != nil {
		return "", "not_readable"
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxBytes+1)); err != nil {
		return "", "read_failed"
	}
	return hex.EncodeToString(h.Sum(nil)), ""
}

// isUserWritablePath mirrors the backend documented heuristic. It
// bounds baseline hashing cost and is never presented as proof.
func isUserWritablePath(path string) bool {
	lowered := strings.ToLower(path)
	if strings.HasPrefix(lowered, "/applications/") || strings.HasPrefix(lowered, "/system/") {
		return false
	}
	for _, marker := range []string{
		"/downloads/", "/tmp/", "/var/tmp/", "/appdata/", "/users/", "/home/",
		`\downloads\`, `\appdata\`, `\users\`, `\temp\`,
	} {
		if strings.Contains(lowered, marker) {
			return true
		}
	}
	return false
}

var executableExtensions = map[string]bool{
	".exe": true, ".dll": true, ".dylib": true, ".so": true, ".app": true,
	".sh": true, ".bash": true, ".zsh": true, ".ps1": true, ".bat": true,
	".cmd": true, ".py": true, ".js": true, ".jar": true, ".msi": true,
	".dmg": true, ".pkg": true, ".com": true, ".scr": true, ".vbs": true,
}

// isExecutableOrScript reports whether a watched-folder file gets a
// local hash. Extensionless files with an execute bit also count.
func isExecutableOrScript(path string, mode os.FileMode) bool {
	if executableExtensions[strings.ToLower(filepath.Ext(path))] {
		return true
	}
	return mode&0o111 != 0 && filepath.Ext(path) == ""
}

func processKey(p Process) string {
	started := ""
	if !p.StartedAt.IsZero() {
		started = p.StartedAt.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf("%d|%s|%s", p.PID, started, p.ExecutablePath)
}

func connectionKey(c Connection) string {
	return fmt.Sprintf("%s|%s:%d|%s:%d|%s|%d",
		c.Protocol, c.LocalAddress, c.LocalPort, c.RemoteAddress, c.RemotePort, c.State, c.PID)
}

// diffProcesses returns started and stopped processes between two
// snapshots. Pure and fixture-tested.
func diffProcesses(prev, cur []Process) (started, stopped []Process) {
	prevKeys := map[string]Process{}
	for _, p := range prev {
		prevKeys[processKey(p)] = p
	}
	curKeys := map[string]bool{}
	for _, p := range cur {
		k := processKey(p)
		curKeys[k] = true
		if _, ok := prevKeys[k]; !ok {
			started = append(started, p)
		}
	}
	for k, p := range prevKeys {
		if !curKeys[k] {
			stopped = append(stopped, p)
		}
	}
	return started, stopped
}

// diffConnections returns appeared and disappeared connections.
func diffConnections(prev, cur []Connection) (appeared, disappeared []Connection) {
	prevKeys := map[string]Connection{}
	for _, c := range prev {
		prevKeys[connectionKey(c)] = c
	}
	curKeys := map[string]bool{}
	for _, c := range cur {
		k := connectionKey(c)
		curKeys[k] = true
		if _, ok := prevKeys[k]; !ok {
			appeared = append(appeared, c)
		}
	}
	for k, c := range prevKeys {
		if !curKeys[k] {
			disappeared = append(disappeared, c)
		}
	}
	return appeared, disappeared
}

// fileChange is one watched-folder metadata change.
type fileChange struct {
	Kind         string // file_created | file_modified | file_renamed | file_deleted
	State        FileState
	PreviousPath string
}

// diffFiles compares watched-folder metadata snapshots. A deleted and
// a created file with the same size and modification time in the same
// folder are reported as a rename; directory polling cannot prove a
// rename, so the event carries the previous path as an observation.
func diffFiles(prev, cur map[string]FileState) []fileChange {
	var changes []fileChange
	var deleted, created []FileState
	for path, state := range cur {
		old, ok := prev[path]
		if !ok {
			created = append(created, state)
			continue
		}
		if old.Size != state.Size || !old.ModTime.Equal(state.ModTime) {
			changes = append(changes, fileChange{Kind: "file_modified", State: state})
		}
	}
	for path, state := range prev {
		if _, ok := cur[path]; !ok {
			deleted = append(deleted, state)
		}
	}
	usedDeleted := map[string]bool{}
	for _, c := range created {
		renamedFrom := ""
		for _, d := range deleted {
			if usedDeleted[d.Path] || d.Label != c.Label {
				continue
			}
			if d.Size == c.Size && d.ModTime.Equal(c.ModTime) {
				renamedFrom = d.Path
				usedDeleted[d.Path] = true
				break
			}
		}
		if renamedFrom != "" {
			changes = append(changes, fileChange{
				Kind: "file_renamed", State: c, PreviousPath: renamedFrom,
			})
		} else {
			changes = append(changes, fileChange{Kind: "file_created", State: c})
		}
	}
	for _, d := range deleted {
		if !usedDeleted[d.Path] {
			changes = append(changes, fileChange{Kind: "file_deleted", State: d})
		}
	}
	return changes
}
