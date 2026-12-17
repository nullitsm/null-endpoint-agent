package edr

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// spoolState persists collector identity and sequence across restarts
// so retries stay idempotent and gaps stay visible.
type spoolState struct {
	InstanceID   string `json:"instance_id"`
	NextSequence int64  `json:"next_sequence"`
	DroppedTotal int64  `json:"dropped_total"`
}

// gapRecord is a pending explicit gap marker: events the bounded
// spool forced out before upload.
type gapRecord struct {
	From  int64
	To    int64
	Count int64
}

// Spool is a bounded local event queue persisted as JSON lines in a
// 0600 file inside a 0700 directory. When the cap forces old events
// out, the drop is counted and a collector_gap event is emitted
// before the next upload; events are never silently lost.
type Spool struct {
	mu         sync.Mutex
	dir        string
	maxBytes   int64
	maxEvents  int
	state      spoolState
	events     []Event
	bytes      int64
	pendingGap *gapRecord
}

// OpenSpool loads or creates the spool in dir.
func OpenSpool(dir string, maxBytes int64, maxEvents int) (*Spool, error) {
	if maxBytes <= 0 {
		maxBytes = 5 << 20
	}
	if maxEvents <= 0 {
		maxEvents = 10000
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create spool dir: %w", err)
	}
	s := &Spool{dir: dir, maxBytes: maxBytes, maxEvents: maxEvents}
	if data, err := os.ReadFile(s.statePath()); err == nil {
		_ = json.Unmarshal(data, &s.state)
	}
	if s.state.InstanceID == "" {
		s.state.InstanceID = newUUID()
	}
	if s.state.NextSequence < 1 {
		s.state.NextSequence = 1
	}
	if data, err := os.ReadFile(s.eventsPath()); err == nil && len(data) > 0 {
		for _, line := range splitLines(data) {
			if len(line) == 0 {
				continue
			}
			var event Event
			if err := json.Unmarshal(line, &event); err == nil {
				s.events = append(s.events, event)
				s.bytes += int64(len(line)) + 1
			}
		}
	}
	if err := s.persistLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

func splitLines(data []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			lines = append(lines, data[start:i])
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}

func (s *Spool) statePath() string  { return filepath.Join(s.dir, "edr-state.json") }
func (s *Spool) eventsPath() string { return filepath.Join(s.dir, "edr-spool.jsonl") }

// InstanceID is the stable collector instance identifier.
func (s *Spool) InstanceID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.InstanceID
}

// Append assigns sequence numbers and client event ids, enforces the
// bound, and persists. Dropped oldest events are counted and queued
// as an explicit gap marker.
func (s *Spool) Append(events []Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range events {
		events[i].ClientEventID = newUUID()
		events[i].Sequence = s.state.NextSequence
		s.state.NextSequence++
		if events[i].Attributes == nil {
			events[i].Attributes = map[string]interface{}{}
		}
		data, err := json.Marshal(events[i])
		if err != nil {
			return fmt.Errorf("marshal event: %w", err)
		}
		s.events = append(s.events, events[i])
		s.bytes += int64(len(data)) + 1
	}
	s.enforceBoundLocked()
	return s.persistLocked()
}

func (s *Spool) enforceBoundLocked() {
	for len(s.events) > 0 && (s.bytes > s.maxBytes || len(s.events) > s.maxEvents) {
		dropped := s.events[0]
		data, _ := json.Marshal(dropped)
		s.bytes -= int64(len(data)) + 1
		if s.bytes < 0 {
			s.bytes = 0
		}
		s.events = s.events[1:]
		s.state.DroppedTotal++
		if s.pendingGap == nil {
			s.pendingGap = &gapRecord{From: dropped.Sequence, To: dropped.Sequence}
		}
		if dropped.Sequence < s.pendingGap.From {
			s.pendingGap.From = dropped.Sequence
		}
		if dropped.Sequence > s.pendingGap.To {
			s.pendingGap.To = dropped.Sequence
		}
		s.pendingGap.Count++
	}
}

// TakeGap returns and clears the pending gap marker, if any. The
// caller emits it as a collector_gap event before uploading.
func (s *Spool) TakeGap() *gapRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	gap := s.pendingGap
	s.pendingGap = nil
	return gap
}

// Peek returns up to n oldest events without removing them.
func (s *Spool) Peek(n int) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > len(s.events) {
		n = len(s.events)
	}
	out := make([]Event, n)
	copy(out, s.events[:n])
	return out
}

// Ack removes the first n events after a successful upload.
func (s *Spool) Ack(n int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > len(s.events) {
		n = len(s.events)
	}
	for _, event := range s.events[:n] {
		data, _ := json.Marshal(event)
		s.bytes -= int64(len(data)) + 1
	}
	if s.bytes < 0 {
		s.bytes = 0
	}
	s.events = append([]Event{}, s.events[n:]...)
	return s.persistLocked()
}

// Len is the queued event count.
func (s *Spool) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events)
}

// Report is the spool state sent with each batch.
func (s *Spool) Report() SpoolReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	return SpoolReport{
		Bytes:        s.bytes,
		Events:       int64(len(s.events)),
		DroppedTotal: s.state.DroppedTotal,
	}
}

func (s *Spool) persistLocked() error {
	stateData, err := json.Marshal(s.state)
	if err != nil {
		return err
	}
	if err := writePrivateFile(s.statePath(), stateData); err != nil {
		return err
	}
	var buf []byte
	for _, event := range s.events {
		data, err := json.Marshal(event)
		if err != nil {
			return err
		}
		buf = append(buf, data...)
		buf = append(buf, '\n')
	}
	return writePrivateFile(s.eventsPath(), buf)
}

// writePrivateFile writes atomically with 0600 permissions from the
// start, never a world-readable window.
func writePrivateFile(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
