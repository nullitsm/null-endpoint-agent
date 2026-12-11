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
	"path/filepath"
	"time"

	"github.com/nullitsm/null-endpoint-agent/internal/client"
	"github.com/nullitsm/null-endpoint-agent/internal/collect"
	"github.com/nullitsm/null-endpoint-agent/internal/config"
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
	// AllowDevUpdateKey honors update_pubkey.b64 as a dev trust root,
	// only against a loopback server. Never set in production.
	AllowDevUpdateKey bool
	HeartbeatEvery    time.Duration // default 30m
	InventoryEvery    time.Duration // default 1h
	UpdateCheckEvery  time.Duration // default 24h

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

// RunOnce performs a single heartbeat + inventory + job-poll cycle.
func (r *Runner) RunOnce(ctx context.Context) error {
	return r.cycle(ctx, true)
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

// updateKeyring resolves the trust root for one update check: the
// embedded keyring, or the dev key file when the loopback dev hatch
// is explicitly enabled. The dev hatch is refused against any
// non-loopback server, so a config-dir write cannot become a trust
// root in production.
func (r *Runner) updateKeyring() (update.Keyring, bool, error) {
	if !r.AllowDevUpdateKey {
		return update.EmbeddedKeyring, false, nil
	}
	if !r.Client.IsLoopback() {
		return nil, false, fmt.Errorf(
			"--allow-dev-update-key is honored only against a loopback server; refusing dev update key for %s",
			r.Client.BaseURL(),
		)
	}
	pubKey, err := update.LoadPublicKey(r.ConfigDir)
	if err != nil {
		return nil, false, err
	}
	if pubKey == "" {
		return nil, false, fmt.Errorf("--allow-dev-update-key set but no update_pubkey.b64 in config dir")
	}
	keyring, err := update.DevKeyring(pubKey)
	return keyring, true, err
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
		r.logf("update %s has no download URL; not installing", chk.Version)
		return nil
	}
	keyring, allowPlaceholder, err := r.updateKeyring()
	if err != nil {
		r.logf("update verification FAILED for %s: %v (not installing)", chk.Version, err)
		return nil
	}
	// Judge expiry against server time when offered, not local clock.
	now := time.Now().UTC()
	if chk.ServerTime != "" {
		if parsed, perr := time.Parse(time.RFC3339, chk.ServerTime); perr == nil {
			now = parsed
		}
	}
	state := update.LoadState(r.ConfigDir)
	var lastReleased time.Time
	if state.LastReleasedAt != "" {
		lastReleased, _ = time.Parse(time.RFC3339, state.LastReleasedAt)
	}
	opts := update.VerifyOptions{
		CurrentVersion:   config.Version,
		OS:               osName,
		Arch:             arch(),
		Now:              now,
		LastReleasedAt:   lastReleased,
		AllowPlaceholder: allowPlaceholder,
	}
	offer := update.Offer{
		Version:      chk.Version,
		SHA256:       chk.SHA256,
		Signature:    chk.Signature,
		SignatureAlg: chk.SignatureAlg,
		SigningKID:   chk.SigningKID,
		ManifestJSON: chk.ManifestJSON,
		SizeBytes:    chk.SizeBytes,
	}
	// Fail closed BEFORE downloading: unsigned, unknown kid,
	// placeholder key, platform mismatch, downgrade, and expired
	// offers never reach the download.
	manifest, err := update.VerifyManifestOffer(offer, keyring, opts)
	if err != nil {
		r.logf("update verification FAILED for %s: %v (not installing)", chk.Version, err)
		return nil
	}
	if !r.AllowSelfUpdate {
		r.logf("update %s verified (manifest signature ok); self-update not enabled; rerun with --allow-self-update to install", chk.Version)
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("self-update: %w", err)
	}
	body, err := r.Client.DownloadAuthenticatedStream(ctx, r.cfg.DeviceID, r.creds.DeviceToken, chk.DownloadURL)
	if err != nil {
		r.logf("update download failed: %v", err)
		return nil
	}
	defer body.Close()
	// Exact size + SHA-256 against the signed manifest, while
	// streaming, before anything is staged as installable.
	staged, err := update.StageVerified(body, manifest, filepath.Dir(exe))
	if err != nil {
		r.logf("update verification FAILED for %s: %v (not installing)", chk.Version, err)
		return nil
	}
	defer os.Remove(staged)
	if err := update.InstallStaged(staged, exe, manifest.Version, manifest.ReleasedAt); err != nil {
		return fmt.Errorf("self-update install: %w", err)
	}
	if err := update.SaveState(r.ConfigDir, update.State{
		LastVersion:    manifest.Version,
		LastReleasedAt: manifest.ReleasedAt,
	}); err != nil {
		r.logf("update installed but state record failed (anti-rollback record stale): %v", err)
	}
	r.logf("updated to %s; previous binary kept at %s; restart the agent to run the new version", chk.Version, update.PrevPath(exe))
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
