// Package agent is the agent's run loop: heartbeat, inventory, job
// polling/execution, and update checks against the NULL backend
// (API_CONTRACT.md §9). It never invents data and never executes a job
// the jobs package has not validated.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/nullitsm/null-endpoint-agent/internal/client"
	"github.com/nullitsm/null-endpoint-agent/internal/collect"
	"github.com/nullitsm/null-endpoint-agent/internal/config"
	"github.com/nullitsm/null-endpoint-agent/internal/edr"
	"github.com/nullitsm/null-endpoint-agent/internal/jobs"
	"github.com/nullitsm/null-endpoint-agent/internal/update"
)

// ErrUnenrolled is returned when the server answers 401: the device
// credential was revoked. The agent stops retrying.
var ErrUnenrolled = errors.New("unenrolled: device credential was rejected by the server (401)")

// ErrUpdated is returned after a verified update was installed: the
// process should exit so the new binary starts.
var ErrUpdated = errors.New("agent updated: restart to run the new version")

// Runner holds the agent's runtime state.
type Runner struct {
	Client          *client.Client
	ConfigDir       string
	AllowPower      bool
	AllowSelfUpdate bool
	// EDR Phase 1 observe-only telemetry. On by default; the loop is
	// independent of the 30-minute heartbeat. EDRTestFolder is the
	// optional validation watched folder beside Downloads.
	EDREnabled    bool
	EDRTestFolder string

	HeartbeatEvery   time.Duration // default 30m
	InventoryEvery   time.Duration // default 1h
	UpdateCheckEvery time.Duration // default 24h

	cfg     *config.Config
	creds   *config.Credentials
	lastInv time.Time
	lastUpd time.Time
	logf    func(format string, args ...interface{})
}

// New loads local config + credentials and returns a Runner.
func New(client *client.Client, configDir string, allowPower, allowSelfUpdate bool) (*Runner, error) {
	cfg, err := config.Load(configDir)
	if err != nil {
		return nil, fmt.Errorf("not enrolled: %w (run `null-agent enroll` first)", err)
	}
	creds, err := config.LoadCredentials(configDir)
	if err != nil {
		return nil, fmt.Errorf("not enrolled: %w (run `null-agent enroll` first)", err)
	}
	return &Runner{
		Client:           client,
		ConfigDir:        configDir,
		AllowPower:       allowPower,
		AllowSelfUpdate:  allowSelfUpdate,
		EDREnabled:       true,
		HeartbeatEvery:   30 * time.Minute,
		InventoryEvery:   time.Hour,
		UpdateCheckEvery: 24 * time.Hour,
		cfg:              cfg,
		creds:            creds,
		logf:             log.Printf,
	}, nil
}

// DeviceID returns the enrolled device ID.
func (r *Runner) DeviceID() string { return r.cfg.DeviceID }

// Run loops until ctx is cancelled, the device is unenrolled, or an
// update is installed. Heartbeat at start and every 30 minutes;
// inventory at start and at most hourly; jobs polled after each
// heartbeat.
func (r *Runner) Run(ctx context.Context) error {
	edrCtx, stopEDR := context.WithCancel(ctx)
	edrDone := make(chan struct{})
	if r.EDREnabled {
		go func() {
			defer close(edrDone)
			if err := r.runEDR(edrCtx); err != nil {
				r.logf("edr telemetry stopped: %v", err)
			}
		}()
		// On shutdown, wait for the telemetry loop to emit
		// collector_stopped and attempt a final upload instead of
		// exiting under it and stranding spooled events.
		defer func() {
			stopEDR()
			select {
			case <-edrDone:
			case <-time.After(15 * time.Second):
				r.logf("edr telemetry did not stop within 15s; events stay spooled")
			}
		}()
	} else {
		close(edrDone)
		defer stopEDR()
	}
	if err := r.cycle(ctx, true); err != nil {
		return err
	}
	ticker := time.NewTicker(r.HeartbeatEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			r.logf("agent stopping")
			return nil
		case <-ticker.C:
			if err := r.cycle(ctx, false); err != nil {
				return err
			}
		}
	}
}

// RunOnce performs a single heartbeat + inventory + job-poll cycle,
// plus one EDR collect and upload so validation can run a single
// pass without waiting for the telemetry intervals.
func (r *Runner) RunOnce(ctx context.Context) error {
	if err := r.cycle(ctx, true); err != nil {
		return err
	}
	if r.EDREnabled {
		collector, err := r.newEDRCollector()
		if err != nil {
			return fmt.Errorf("edr collector: %w", err)
		}
		if err := collector.CollectOnce(); err != nil {
			r.logf("edr collect: %v", err)
		}
		if err := collector.UploadOnce(ctx); err != nil {
			if errors.Is(err, edr.ErrUnauthorized) {
				return ErrUnenrolled
			}
			r.logf("edr upload: %v (events stay spooled)", err)
		}
	}
	return nil
}

func (r *Runner) newEDRCollector() (*edr.Collector, error) {
	uploader := func(ctx context.Context, batch edr.Batch) error {
		err := r.Client.SubmitEDRBatch(ctx, r.cfg.DeviceID, r.creds.DeviceToken, batch)
		if errors.Is(err, client.ErrUnauthorized) {
			return edr.ErrUnauthorized
		}
		return err
	}
	return edr.New(r.ConfigDir, edr.Options{
		AgentVersion:   config.Version,
		WatchedFolders: edr.DefaultWatchedFolders(r.EDRTestFolder),
		Logf:           r.logf,
	}, uploader)
}

func (r *Runner) runEDR(ctx context.Context) error {
	collector, err := r.newEDRCollector()
	if err != nil {
		return err
	}
	r.logf("edr observe-only telemetry starting (15s collect, 60s upload)")
	if err := collector.Run(ctx); err != nil {
		if errors.Is(err, edr.ErrUnauthorized) {
			return ErrUnenrolled
		}
		return err
	}
	return nil
}

// cycle is one heartbeat + inventory (when due) + job poll + update
// check (when due).
func (r *Runner) cycle(ctx context.Context, first bool) error {
	if r.logf == nil {
		r.logf = log.Printf
	}
	hb, err := r.heartbeat(ctx)
	if err != nil {
		return err
	}
	r.logf("heartbeat ok (pending_jobs=%d)", hb.PendingJobs)
	if first || time.Since(r.lastInv) >= r.InventoryEvery {
		if err := r.submitInventory(ctx); err != nil {
			return err
		}
		r.lastInv = time.Now()
	}
	// Poll jobs until the server says there are none (at-most-once
	// delivery; cap iterations so a broken server cannot loop us).
	for i := 0; i < 10; i++ {
		job, err := r.Client.NextJob(ctx, r.cfg.DeviceID, r.creds.DeviceToken)
		if err != nil {
			if errors.Is(err, client.ErrUnauthorized) {
				return ErrUnenrolled
			}
			return fmt.Errorf("poll jobs: %w", err)
		}
		if job == nil {
			break
		}
		if err := r.executeJob(ctx, job); err != nil {
			return err
		}
	}
	if first || time.Since(r.lastUpd) >= r.UpdateCheckEvery {
		if err := r.checkUpdate(ctx); err != nil {
			return err
		}
		r.lastUpd = time.Now()
	}
	return nil
}

func (r *Runner) heartbeat(ctx context.Context) (*client.HeartbeatResponse, error) {
	req := client.HeartbeatRequest{
		Status:       "online",
		AgentVersion: config.Version,
		LastSeenAt:   time.Now().UTC().Format(time.RFC3339),
		IPAddress:    collect.PrimaryIPv4(),
	}
	// DEX-lite: attach a utilization sample when this platform can
	// genuinely measure at least one metric. A nil sample means
	// nothing could be measured; the heartbeat carries no sample
	// rather than a fabricated one. Sampling failure never blocks
	// the heartbeat itself.
	if sample := collect.SampleUtilization(); sample != nil {
		req.Utilization = &client.UtilizationSample{
			SampledAt:         sample.SampledAt.Format(time.RFC3339),
			CPUPercent:        sample.CPUPercent,
			MemoryPercent:     sample.MemoryPercent,
			MemoryTotalMB:     sample.MemoryTotalMB,
			MemoryAvailableMB: sample.MemoryAvailableMB,
			DiskPercent:       sample.DiskPercent,
			DiskMountPoint:    sample.DiskMountPoint,
			DiskTotalMB:       sample.DiskTotalMB,
			DiskFreeMB:        sample.DiskFreeMB,
			SampleWindowMS:    sample.SampleWindowMS,
			Source:            sample.Source,
			Unsupported:       sample.Unsupported,
		}
	}
	hb, err := r.Client.Heartbeat(ctx, r.cfg.DeviceID, r.creds.DeviceToken, req)
	if err != nil {
		if errors.Is(err, client.ErrUnauthorized) {
			return nil, ErrUnenrolled
		}
		return nil, fmt.Errorf("heartbeat: %w", err)
	}
	return hb, nil
}

func (r *Runner) submitInventory(ctx context.Context) error {
	inv, err := collect.Collect()
	if err != nil {
		return fmt.Errorf("collect inventory: %w", err)
	}
	m, err := inventoryToMap(inv)
	if err != nil {
		return err
	}
	if err := r.Client.SubmitInventory(ctx, r.cfg.DeviceID, r.creds.DeviceToken, m); err != nil {
		if errors.Is(err, client.ErrUnauthorized) {
			return ErrUnenrolled
		}
		return fmt.Errorf("submit inventory: %w", err)
	}
	r.logf("inventory submitted (%d software, %d services)", len(inv.Software), len(inv.Services))
	return nil
}

func (r *Runner) executeJob(ctx context.Context, job *client.Job) error {
	started := time.Now().UTC()
	r.logf("job %s (%s) received", job.JobID, job.Type)
	executor := &jobs.Executor{
		AllowPower:       r.AllowPower,
		Hostname:         hostname(),
		CollectInventory: collect.Collect,
		SubmitInventory: func(inv *collect.Inventory) error {
			m, err := inventoryToMap(inv)
			if err != nil {
				return err
			}
			return r.Client.SubmitInventory(ctx, r.cfg.DeviceID, r.creds.DeviceToken, m)
		},
	}
	// Bound each job to 15 minutes so a hung command cannot stall the
	// agent forever.
	jobCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	res := executor.Execute(jobCtx, job)
	finished := time.Now().UTC()
	r.logf("job %s (%s) -> %s", job.JobID, job.Type, res.Status)
	result := client.JobResultRequest{
		Status:     res.Status,
		Output:     res.Output,
		Error:      res.Error,
		StartedAt:  started.Format(time.RFC3339),
		FinishedAt: finished.Format(time.RFC3339),
	}
	if err := r.Client.SubmitJobResult(ctx, r.cfg.DeviceID, r.creds.DeviceToken, job.JobID, result); err != nil {
		if errors.Is(err, client.ErrUnauthorized) {
			return ErrUnenrolled
		}
		return fmt.Errorf("submit job result for %s: %w", job.JobID, err)
	}
	return nil
}

func (r *Runner) checkUpdate(ctx context.Context) error {
	_, osName, _, _, _ := collect.DeviceIdentity()
	chk, err := r.Client.CheckUpdate(ctx, r.cfg.DeviceID, r.creds.DeviceToken, config.Version, osName, arch())
	if err != nil {
		if errors.Is(err, client.ErrUnauthorized) {
			return ErrUnenrolled
		}
		// An update check is advisory: log and continue.
		r.logf("update check failed (continuing): %v", err)
		return nil
	}
	if !chk.UpdateAvailable {
		return nil
	}
	r.logf("update %s offered", chk.Version)
	if chk.DownloadURL == "" {
		// The backend offers no artifact storage yet (§9.6): an
		// update with no download URL is not installable, and the
		// agent must not claim otherwise.
		r.logf("update %s has no download URL; not installing", chk.Version)
		return nil
	}
	data, err := r.Client.DownloadAuthenticated(ctx, r.cfg.DeviceID, r.creds.DeviceToken, chk.DownloadURL)
	if err != nil {
		r.logf("update download failed: %v", err)
		return nil
	}
	pubKey, err := update.LoadPublicKey(r.ConfigDir)
	if err != nil {
		r.logf("update key load failed: %v", err)
		return nil
	}
	if err := update.VerifyOffered(data, chk.SHA256, chk.Signature, pubKey); err != nil {
		r.logf("update verification FAILED for %s: %v (not installing)", chk.Version, err)
		return nil
	}
	r.logf("update %s downloaded and verified (SHA-256 ok)", chk.Version)
	if !r.AllowSelfUpdate {
		r.logf("self-update not enabled; rerun with --allow-self-update to install %s", chk.Version)
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("self-update: %w", err)
	}
	if err := update.Install(data, exe); err != nil {
		return fmt.Errorf("self-update install: %w", err)
	}
	r.logf("updated to %s; restart the agent to run the new version", chk.Version)
	return ErrUpdated
}

// inventoryToMap converts an Inventory struct to the exact six-section
// map the backend accepts (extra top-level sections are rejected 422).
func inventoryToMap(inv *collect.Inventory) (map[string]interface{}, error) {
	data, err := json.Marshal(inv)
	if err != nil {
		return nil, err
	}
	var m map[string]interface{}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func hostname() string {
	h, _ := os.Hostname()
	return h
}

func arch() string {
	_, _, _, a, _ := collect.DeviceIdentity()
	return a
}
