package edr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Uploader sends one batch to the backend. Implemented by the agent
// runner over the device-authenticated client.
type Uploader func(ctx context.Context, batch Batch) error

// ErrUnauthorized mirrors the client 401 so the loop can stop instead
// of retrying a revoked credential forever.
var ErrUnauthorized = errors.New("edr upload rejected (401)")

// WatchedFolder is one scoped file-telemetry location. Defaults are
// Downloads plus an optional validation test folder only; broader
// collection needs a separate privacy decision.
type WatchedFolder struct {
	Path  string
	Label string
}

// Options configures the collector. Zero values take Phase 1 defaults:
// collect every 15s, upload every 60s or at 200 queued events, spool
// capped at 5 MiB / 10000 events, batches capped at 500 events.
type Options struct {
	AgentVersion   string
	CollectEvery   time.Duration
	UploadEvery    time.Duration
	UploadCeiling  int
	BatchMax       int
	SpoolMaxBytes  int64
	SpoolMaxEvents int
	WatchedFolders []WatchedFolder
	Logf           func(format string, args ...interface{})
}

// Collector owns the telemetry loop state.
type Collector struct {
	opts     Options
	spool    *Spool
	uploader Uploader

	prevProcesses   []Process
	prevConnections []Connection
	prevFiles       map[string]FileState
	baselineDone    bool
	hashCache       map[string]hashEntry
	uploadFailures  int
	lastUpload      time.Time
}

type hashEntry struct {
	size    int64
	modTime time.Time
	hash    string
	reason  string
	signer  string
}

// New opens the spool under configDir and returns a collector.
func New(configDir string, opts Options, uploader Uploader) (*Collector, error) {
	if opts.CollectEvery <= 0 {
		opts.CollectEvery = 15 * time.Second
	}
	if opts.UploadEvery <= 0 {
		opts.UploadEvery = 60 * time.Second
	}
	if opts.UploadCeiling <= 0 {
		opts.UploadCeiling = 200
	}
	if opts.BatchMax <= 0 || opts.BatchMax > 500 {
		opts.BatchMax = 500
	}
	spool, err := OpenSpool(filepath.Join(configDir, "edr"), opts.SpoolMaxBytes, opts.SpoolMaxEvents)
	if err != nil {
		return nil, err
	}
	return &Collector{
		opts:      opts,
		spool:     spool,
		uploader:  uploader,
		prevFiles: map[string]FileState{},
		hashCache: map[string]hashEntry{},
	}, nil
}

func (c *Collector) logf(format string, args ...interface{}) {
	if c.opts.Logf != nil {
		c.opts.Logf(format, args...)
	}
}

// DefaultWatchedFolders is Downloads plus the optional validation
// test folder. Nothing else is watched by default.
func DefaultWatchedFolders(testFolder string) []WatchedFolder {
	var folders []WatchedFolder
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		folders = append(folders, WatchedFolder{
			Path:  filepath.Join(home, "Downloads"),
			Label: "Downloads",
		})
	}
	if testFolder != "" {
		folders = append(folders, WatchedFolder{Path: testFolder, Label: "NULL test folder"})
	}
	return folders
}

func (c *Collector) healthEvent(eventType string, attrs map[string]interface{}) Event {
	if attrs == nil {
		attrs = map[string]interface{}{}
	}
	attrs["poll_interval_seconds"] = int(c.opts.CollectEvery / time.Second)
	attrs["platform_verified"] = platformVerified
	return Event{
		EventType:     eventType,
		SchemaVersion: SchemaVersion,
		Collector:     CollectorVersion,
		ObservedAt:    time.Now().UTC().Format(time.RFC3339),
		Attributes:    attrs,
	}
}

// CollectOnce takes one snapshot diff and spools the events. The
// first call emits collector_started plus the baseline process,
// network, and file observations. Baseline hashing is limited to
// user-writable executables to bound startup cost; processes started
// after baseline are hashed when readable, and every unhashed event
// states the reason.
func (c *Collector) CollectOnce() error {
	now := time.Now().UTC()
	var events []Event
	if !c.baselineDone {
		events = append(events, c.healthEvent("collector_started", map[string]interface{}{
			"collector_detail": "observe-only snapshot polling; short-lived activity can be missed",
		}))
	}
	processes, err := snapshotProcesses()
	if err != nil {
		events = append(events, c.healthEvent("collector_failure", map[string]interface{}{
			"error_code": "process_snapshot_failed",
		}))
		_ = c.spool.Append(events)
		return fmt.Errorf("process snapshot: %w", err)
	}
	connections, err := snapshotConnections(processes)
	if err != nil {
		events = append(events, c.healthEvent("collector_failure", map[string]interface{}{
			"error_code": "network_snapshot_failed",
		}))
		connections = c.prevConnections
	}
	byPID := map[int]Process{}
	for _, p := range processes {
		byPID[p.PID] = p
	}
	started, stopped := diffProcesses(c.prevProcesses, processes)
	for _, proc := range started {
		events = append(events, c.processEvent("process_started", proc, byPID, now, !c.baselineDone))
	}
	for _, proc := range stopped {
		events = append(events, c.processEvent("process_stopped", proc, byPID, now, false))
	}
	appeared, disappeared := diffConnections(c.prevConnections, connections)
	for _, conn := range appeared {
		kind := "network_connected"
		if conn.State == "listening" {
			kind = "network_listening"
		}
		events = append(events, c.connectionEvent(kind, conn, now))
	}
	for _, conn := range disappeared {
		kind := "network_disconnected"
		if conn.State == "listening" {
			kind = "network_closed"
		}
		events = append(events, c.connectionEvent(kind, conn, now))
	}
	events = append(events, c.fileEvents(now)...)
	c.prevProcesses = processes
	c.prevConnections = connections
	c.baselineDone = true
	if len(events) == 0 {
		return nil
	}
	return c.spool.Append(events)
}

func (c *Collector) processEvent(kind string, proc Process, byPID map[int]Process, now time.Time, baseline bool) Event {
	event := Event{
		EventType:      kind,
		SchemaVersion:  SchemaVersion,
		Collector:      CollectorVersion,
		ObservedAt:     now.Format(time.RFC3339),
		PID:            intPtr(proc.PID),
		ProcessName:    proc.Name,
		ExecutablePath: proc.ExecutablePath,
		Attributes:     map[string]interface{}{},
	}
	if proc.ParentPID > 0 {
		event.ParentPID = intPtr(proc.ParentPID)
		if parent, ok := byPID[proc.ParentPID]; ok {
			event.ParentProcessName = parent.Name
		}
	}
	if !proc.StartedAt.IsZero() {
		event.ProcessStartedAt = proc.StartedAt.UTC().Format(time.RFC3339)
	}
	if kind == "process_started" && proc.ExecutablePath != "" {
		if baseline && !isUserWritablePath(proc.ExecutablePath) {
			event.Attributes["hash_unavailable_reason"] = "baseline_deferred"
			event.SignerStatus = "unavailable"
			event.Attributes["signer_unavailable_reason"] = "baseline_deferred"
		} else {
			hash, reason, signer := c.hashAndSigner(proc.ExecutablePath)
			event.ExecutableSHA256 = hash
			event.SignerStatus = signer
			if reason != "" {
				event.Attributes["hash_unavailable_reason"] = reason
			}
			if signer == "unavailable" {
				event.Attributes["signer_unavailable_reason"] = "platform_unavailable"
			}
		}
	}
	return event
}

func (c *Collector) connectionEvent(kind string, conn Connection, now time.Time) Event {
	event := Event{
		EventType:       kind,
		SchemaVersion:   SchemaVersion,
		Collector:       CollectorVersion,
		ObservedAt:      now.Format(time.RFC3339),
		ProcessName:     conn.ProcessName,
		ExecutablePath:  conn.ExecutablePath,
		Protocol:        conn.Protocol,
		LocalAddress:    conn.LocalAddress,
		LocalPort:       intPtr(conn.LocalPort),
		RemoteAddress:   conn.RemoteAddress,
		RemotePort:      intPtr(conn.RemotePort),
		ConnectionState: conn.State,
		Attributes:      map[string]interface{}{},
	}
	if conn.PID > 0 {
		event.PID = intPtr(conn.PID)
	} else {
		event.Attributes["attribution_unavailable_reason"] = "socket_owner_not_readable"
	}
	return event
}

// fileEvents polls watched folders. Directory polling is the Phase 1
// mechanism and its limit is labelled: changes between polls that
// revert are missed, and rename detection is an observation, not proof.
func (c *Collector) fileEvents(now time.Time) []Event {
	cur := map[string]FileState{}
	for _, folder := range c.opts.WatchedFolders {
		entries, err := os.ReadDir(folder.Path)
		if err != nil {
			continue // folder absent: nothing observed, nothing invented
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			info, err := entry.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			path := filepath.Join(folder.Path, entry.Name())
			cur[path] = FileState{
				Path: path, Size: info.Size(), ModTime: info.ModTime(), Label: folder.Label,
			}
		}
	}
	var events []Event
	if c.baselineDone {
		for _, change := range diffFiles(c.prevFiles, cur) {
			event := Event{
				EventType:     change.Kind,
				SchemaVersion: SchemaVersion,
				Collector:     CollectorVersion,
				ObservedAt:    now.Format(time.RFC3339),
				FilePath:      change.State.Path,
				FileSizeBytes: int64Ptr(change.State.Size),
				FileExtension: strings.ToLower(filepath.Ext(change.State.Path)),
				Attributes: map[string]interface{}{
					"watched_folder_label": change.State.Label,
					"collector_detail":     "directory polling; changes between polls can be missed",
				},
			}
			if !change.State.ModTime.IsZero() {
				event.FileModifiedAt = change.State.ModTime.UTC().Format(time.RFC3339)
			}
			if change.PreviousPath != "" {
				event.Attributes["previous_path"] = change.PreviousPath
			}
			if change.Kind != "file_deleted" {
				if info, err := os.Stat(change.State.Path); err == nil &&
					isExecutableOrScript(change.State.Path, info.Mode()) {
					hash, reason, signer := c.hashAndSigner(change.State.Path)
					event.FileSHA256 = hash
					event.SignerStatus = signer
					if reason != "" {
						event.Attributes["hash_unavailable_reason"] = reason
					}
				}
			}
			events = append(events, event)
		}
	}
	c.prevFiles = cur
	return events
}

func (c *Collector) hashAndSigner(path string) (string, string, string) {
	info, err := os.Stat(path)
	if err != nil {
		return "", "not_readable", "unavailable"
	}
	if cached, ok := c.hashCache[path]; ok &&
		cached.size == info.Size() && cached.modTime.Equal(info.ModTime()) {
		return cached.hash, cached.reason, cached.signer
	}
	hash, reason := hashFile(path, 256<<20)
	signer := signerStatus(path)
	c.hashCache[path] = hashEntry{
		size: info.Size(), modTime: info.ModTime(),
		hash: hash, reason: reason, signer: signer,
	}
	return hash, reason, signer
}

// UploadOnce sends queued batches until the spool drains or an upload
// fails. A pending gap marker is emitted first so dropped events are
// explicit in the timeline. Failures keep events spooled for retry
// with the same batch content under a new batch id; event ids and
// sequences are stable, so the backend dedupes.
func (c *Collector) UploadOnce(ctx context.Context) error {
	if gap := c.spool.TakeGap(); gap != nil {
		event := c.healthEvent("collector_gap", map[string]interface{}{
			"dropped_count":     int(gap.Count),
			"gap_from_sequence": int(gap.From),
			"gap_to_sequence":   int(gap.To),
			"collector_detail":  "bounded spool forced oldest events out before upload",
		})
		if err := c.spool.Append([]Event{event}); err != nil {
			return err
		}
	}
	for c.spool.Len() > 0 {
		events := c.spool.Peek(c.opts.BatchMax)
		batch := Batch{
			BatchID:             newUUID(),
			CollectorInstanceID: c.spool.InstanceID(),
			CollectorVersion:    CollectorVersion,
			AgentVersion:        c.opts.AgentVersion,
			Platform:            platformName,
			SentAt:              time.Now().UTC().Format(time.RFC3339),
			Spool:               c.spool.Report(),
			Events:              events,
		}
		if err := c.uploader(ctx, batch); err != nil {
			c.uploadFailures++
			if errors.Is(err, ErrUnauthorized) {
				return ErrUnauthorized
			}
			// Record the failure for the next successful upload,
			// without looping on it now.
			_ = c.spool.Append([]Event{c.healthEvent("collector_upload_failure", map[string]interface{}{
				"error_code": "upload_failed",
			})})
			return err
		}
		c.uploadFailures = 0
		c.lastUpload = time.Now()
		if err := c.spool.Ack(len(events)); err != nil {
			return err
		}
	}
	return nil
}

// Run is the telemetry loop, independent of the heartbeat. It stops
// on context cancel (emitting collector_stopped and a final upload
// attempt) or on a 401 from the backend.
func (c *Collector) Run(ctx context.Context) error {
	if err := c.CollectOnce(); err != nil {
		c.logf("edr collect: %v", err)
	}
	if err := c.UploadOnce(ctx); err != nil {
		if errors.Is(err, ErrUnauthorized) {
			return ErrUnauthorized
		}
		c.logf("edr upload: %v (events stay spooled)", err)
	}
	collectTicker := time.NewTicker(c.opts.CollectEvery)
	defer collectTicker.Stop()
	uploadTicker := time.NewTicker(c.opts.UploadEvery)
	defer uploadTicker.Stop()
	backoff := time.Duration(0)
	for {
		select {
		case <-ctx.Done():
			_ = c.spool.Append([]Event{c.healthEvent("collector_stopped", nil)})
			uploadCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = c.UploadOnce(uploadCtx)
			cancel()
			return nil
		case <-collectTicker.C:
			if err := c.CollectOnce(); err != nil {
				c.logf("edr collect: %v", err)
			}
			if c.spool.Len() >= c.opts.UploadCeiling {
				if err := c.UploadOnce(ctx); err != nil {
					if errors.Is(err, ErrUnauthorized) {
						return ErrUnauthorized
					}
					c.logf("edr upload: %v (events stay spooled)", err)
				}
			}
		case <-uploadTicker.C:
			if backoff > 0 {
				select {
				case <-ctx.Done():
					continue
				case <-time.After(backoff):
				}
			}
			if err := c.UploadOnce(ctx); err != nil {
				if errors.Is(err, ErrUnauthorized) {
					return ErrUnauthorized
				}
				c.logf("edr upload: %v (events stay spooled)", err)
				backoff = uploadBackoff(c.uploadFailures)
			} else {
				backoff = 0
			}
		}
	}
}

// uploadBackoff is exponential with a five-minute cap.
func uploadBackoff(failures int) time.Duration {
	if failures <= 0 {
		return 0
	}
	backoff := time.Duration(1<<min(failures, 9)) * time.Second
	if backoff > 5*time.Minute {
		return 5 * time.Minute
	}
	return backoff
}

// SpoolLen exposes the queued count for tests and logging.
func (c *Collector) SpoolLen() int { return c.spool.Len() }
