// Package agent is the agent's run loop: heartbeat, inventory, job
// polling/execution, and update checks against the NULL backend
// (API_CONTRACT.md §9). It never invents data and never executes a job
// the jobs package has not validated.
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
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

// ErrCredentialExpired is returned when the server answers 401
// device_token_expired: the token passed its lifetime after the
// enforcement gate. The agent stops retrying; re-enrollment is the
// only recovery.
var ErrCredentialExpired = errors.New("credential expired: device token passed its lifetime; re-enroll with a fresh enrollment token")

// ErrUpdated is returned after a verified update was installed: the
// process should exit so the new binary starts.
var ErrUpdated = errors.New("agent updated: restart to run the new version")

// Runner holds the agent's runtime state.
type Runner struct {
	Client           *client.Client
	ConfigDir        string
	AllowPower       bool
	AllowSelfUpdate  bool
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
	// Crash recovery first: a persisted-but-unconfirmed rotation
	// candidate is confirmed before anything else, so the promoted
	// token (or the still-valid old one) is what heartbeats use.
	r.confirmPendingIfAny(ctx)
	hb, err := r.heartbeat(ctx)
	if err != nil {
		return err
	}
	r.logf("heartbeat ok (pending_jobs=%d)", hb.PendingJobs)
	r.syncTokenMeta(hb)
	if hb.RotationDue {
		r.maybeRotate(ctx, hb)
	}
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
			if authErr := mapAuthErr(err); authErr != nil {
				return authErr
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

// mapAuthErr converts a client auth failure to the runner error that
// stops the loop, or nil when err is not an auth failure.
func mapAuthErr(err error) error {
	if errors.Is(err, client.ErrTokenExpired) {
		return ErrCredentialExpired
	}
	if errors.Is(err, client.ErrUnauthorized) {
		return ErrUnenrolled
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
		if authErr := mapAuthErr(err); authErr != nil {
			return nil, authErr
		}
		return nil, fmt.Errorf("heartbeat: %w", err)
	}
	return hb, nil
}

// syncTokenMeta records the server-reported token generation/expiry
// locally (backfilled rows, force-rotate shortening) when no rotation
// candidate is in flight.
func (r *Runner) syncTokenMeta(hb *client.HeartbeatResponse) {
	if r.creds.PendingToken != "" {
		return
	}
	changed := false
	if hb.TokenGeneration != 0 && hb.TokenGeneration != r.creds.TokenGeneration {
		if r.creds.TokenGeneration != 0 && hb.TokenGeneration > r.creds.TokenGeneration {
			// The server generation advanced without us: a rotation
			// was confirmed elsewhere, or our confirm landed but the
			// local promotion was lost. The token we hold is now
			// previous-generation (24h grace); surface it loudly.
			r.logf("warning: server token generation %d is ahead of local %d; this credential may stop working after its grace window", hb.TokenGeneration, r.creds.TokenGeneration)
		}
		r.creds.TokenGeneration = hb.TokenGeneration
		changed = true
	}
	if hb.TokenExpiresAt != "" && hb.TokenExpiresAt != r.creds.TokenExpiresAt {
		r.creds.TokenExpiresAt = hb.TokenExpiresAt
		changed = true
	}
	if changed {
		if err := config.SaveCredentials(r.ConfigDir, r.creds); err != nil {
			r.logf("warning: could not persist token metadata: %v", err)
		}
	}
}

// rotationJitter is a deterministic per-device offset in [0, 24h) so a
// fleet that enrolled together does not rotate in the same minute.
// The due time is expiry minus the 30-day rotation lead.
func (r *Runner) rotationJitter() time.Duration {
	sum := sha256.Sum256([]byte(r.cfg.DeviceID + "/" + fmt.Sprint(r.creds.TokenGeneration)))
	return time.Duration(binary.BigEndian.Uint32(sum[:4])%86400) * time.Second
}

// maybeRotate runs one two-phase rotation when the heartbeat says the
// token is due. Failures are logged and retried on a later heartbeat:
// the current token stays valid until a candidate confirms, so a
// failed rotation must never stop the agent. Force-rotate and
// near-expiry tokens skip the jitter.
func (r *Runner) maybeRotate(ctx context.Context, hb *client.HeartbeatResponse) {
	if r.creds.PendingToken != "" {
		return // confirmPendingIfAny owns the in-flight candidate
	}
	serverNow, err := time.Parse(time.RFC3339, hb.ServerTime)
	if err != nil {
		serverNow = time.Now().UTC()
	}
	if !hb.RotationRequired && hb.TokenExpiresAt != "" {
		if expires, err := time.Parse(time.RFC3339, hb.TokenExpiresAt); err == nil {
			dueAt := expires.Add(-30 * 24 * time.Hour)
			if serverNow.Before(dueAt.Add(r.rotationJitter())) && expires.Sub(serverNow) > 7*24*time.Hour {
				return // jitter window has not opened yet
			}
		}
	}
	rotationID, err := client.NewRotationID()
	if err != nil {
		r.logf("token rotation skipped: %v", err)
		return
	}
	candidate, err := r.Client.RotateToken(ctx, r.cfg.DeviceID, r.creds.DeviceToken, rotationID)
	if err != nil {
		if errors.Is(err, client.ErrRotationInProgress) {
			r.logf("token rotation already in progress server-side; will retry after the candidate expires")
			return
		}
		if errors.Is(err, client.ErrRotationTooEarly) {
			r.logf("token rotation not yet eligible; will retry when due")
			return
		}
		r.logf("token rotation start failed (continuing on current token): %v", err)
		return
	}
	// Persist the candidate BEFORE confirming: a crash here recovers
	// by confirming on the next start.
	r.creds.PendingToken = candidate.DeviceToken
	r.creds.PendingRotationID = rotationID
	r.creds.PendingTokenExpiresAt = candidate.TokenExpiresAt
	r.creds.PendingTokenGeneration = candidate.TokenGeneration
	if err := config.SaveCredentials(r.ConfigDir, r.creds); err != nil {
		r.logf("token rotation aborted: could not persist candidate credential: %v", err)
		r.creds.PendingToken = ""
		r.creds.PendingRotationID = ""
		r.creds.PendingTokenExpiresAt = ""
		r.creds.PendingTokenGeneration = 0
		return
	}
	r.confirmPendingIfAny(ctx)
}

// confirmPendingIfAny confirms a persisted rotation candidate. On
// success the candidate becomes the stored credential. A 401 means
// the candidate expired unconfirmed: discard it and keep the old
// token. Any other failure keeps the candidate for the next cycle
// (the old token is still valid, or in its grace window if the
// server already promoted and the response was lost).
func (r *Runner) confirmPendingIfAny(ctx context.Context) {
	if r.creds.PendingToken == "" {
		return
	}
	resp, err := r.Client.ConfirmTokenRotation(ctx, r.cfg.DeviceID, r.creds.PendingToken, r.creds.PendingRotationID)
	if err != nil {
		if errors.Is(err, client.ErrUnauthorized) {
			r.logf("pending token rotation candidate was rejected (expired); discarding it and continuing on the current token")
			r.creds.PendingToken = ""
			r.creds.PendingRotationID = ""
			r.creds.PendingTokenExpiresAt = ""
			r.creds.PendingTokenGeneration = 0
			if saveErr := config.SaveCredentials(r.ConfigDir, r.creds); saveErr != nil {
				r.logf("warning: could not persist discarded candidate: %v", saveErr)
			}
			return
		}
		r.logf("token rotation confirm failed (will retry next cycle): %v", err)
		return
	}
	r.creds.DeviceToken = r.creds.PendingToken
	r.creds.TokenGeneration = resp.TokenGeneration
	r.creds.TokenExpiresAt = resp.TokenExpiresAt
	r.creds.PendingToken = ""
	r.creds.PendingRotationID = ""
	r.creds.PendingTokenExpiresAt = ""
	r.creds.PendingTokenGeneration = 0
	if err := config.SaveCredentials(r.ConfigDir, r.creds); err != nil {
		// The server has promoted the candidate; the in-memory
		// credential is correct for this process, and the on-disk
		// pending candidate will re-confirm (idempotently) on the
		// next start.
		r.logf("warning: rotation confirmed but persisting the new credential failed: %v", err)
		return
	}
	r.logf("device token rotated to generation %d (expires %s)", resp.TokenGeneration, resp.TokenExpiresAt)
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
		if authErr := mapAuthErr(err); authErr != nil {
			return authErr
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
		if authErr := mapAuthErr(err); authErr != nil {
			return authErr
		}
		return fmt.Errorf("submit job result for %s: %w", job.JobID, err)
	}
	return nil
}

func (r *Runner) checkUpdate(ctx context.Context) error {
	_, osName, _, _, _ := collect.DeviceIdentity()
	chk, err := r.Client.CheckUpdate(ctx, r.cfg.DeviceID, r.creds.DeviceToken, config.Version, osName, arch())
	if err != nil {
		if authErr := mapAuthErr(err); authErr != nil {
			return authErr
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
