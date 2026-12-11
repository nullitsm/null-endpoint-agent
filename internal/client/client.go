// Package client is the HTTP client for the NULL agent API
// (API_CONTRACT.md §9). It speaks only to the configured NULL backend,
// authenticates agent calls with X-Device-Id / X-Device-Token, and never
// logs the device token.
//
// Plain HTTP is refused unless the server is a loopback address (local
// development / tests only): device credentials must never travel over
// plain HTTP to a remote host.
package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrUnauthorized is returned when the server answers 401: the device
// credential is unknown or revoked. Callers must stop retrying and
// surface "unenrolled" locally.
var ErrUnauthorized = errors.New("device credential rejected (401): device is unenrolled or revoked")

// ErrTokenExpired is returned when the server answers 401 with detail
// device_token_expired: the token passed its 90-day lifetime after the
// enforcement gate. It wraps ErrUnauthorized; callers must stop
// retrying and surface "credential expired, re-enroll" locally.
var ErrTokenExpired = fmt.Errorf("device credential expired (401 device_token_expired): re-enroll required: %w", ErrUnauthorized)

// ErrRotationInProgress is returned when a rotation candidate is
// already pending server-side (409 rotation_in_progress). The current
// token stays valid; retry after the candidate expires (max 1 hour).
var ErrRotationInProgress = errors.New("token rotation already in progress (409)")

// ErrRotationTooEarly is returned when the token is younger than the
// 7-day eligibility floor (409 device_token_rotation_too_early) and no
// admin force-rotate is in effect.
var ErrRotationTooEarly = errors.New("token rotation not yet eligible (409)")

// Client is an agent API client bound to one server base URL.
type Client struct {
	baseURL    string
	httpClient *http.Client
}

// New validates the server URL and returns a Client. http(s)://host is
// required; plain http is only allowed for loopback hosts.
func New(serverURL string) (*Client, error) {
	serverURL = strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if serverURL == "" {
		return nil, fmt.Errorf("server URL is empty")
	}
	u, err := url.Parse(serverURL)
	if err != nil {
		return nil, fmt.Errorf("invalid server URL: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("server URL must use http or https")
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, fmt.Errorf("refusing plain HTTP to non-loopback host %q: device credentials must not travel over plain HTTP", u.Hostname())
	}
	if u.Host == "" {
		return nil, fmt.Errorf("server URL has no host")
	}
	return &Client{
		baseURL:    serverURL,
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".localhost")
}

// BaseURL returns the configured server base URL.
func (c *Client) BaseURL() string { return c.baseURL }

// DeviceInfo describes the local device for enrollment (§9.1).
type DeviceInfo struct {
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	OSVersion string `json:"os_version"`
	Arch      string `json:"arch"`
	Serial    string `json:"serial,omitempty"`
}

// EnrollRequest is POST /api/v1/agents/enroll.
type EnrollRequest struct {
	EnrollmentToken string     `json:"enrollment_token"`
	Device          DeviceInfo `json:"device"`
}

// EnrollResponse is the 201 enrollment response. The device token is
// returned once and must be stored in the protected credentials file.
type EnrollResponse struct {
	DeviceID               string `json:"device_id"`
	DeviceToken            string `json:"device_token"`
	EnrolledOrganizationID string `json:"enrolled_organization_id"`
	TokenExpiresAt         string `json:"token_expires_at,omitempty"`
	TokenGeneration        int    `json:"token_generation,omitempty"`
}

// HeartbeatRequest is POST /api/v1/agents/{device_id}/heartbeat (§9.3).
type HeartbeatRequest struct {
	Status       string `json:"status"`
	AgentVersion string `json:"agent_version"`
	LastSeenAt   string `json:"last_seen_at,omitempty"`
	IPAddress    string `json:"ip_address,omitempty"`
}

// HeartbeatResponse is the heartbeat reply.
type HeartbeatResponse struct {
	Status           string `json:"status"`
	ServerTime       string `json:"server_time"`
	PendingJobs      int    `json:"pending_jobs"`
	TokenExpiresAt   string `json:"token_expires_at,omitempty"`
	TokenGeneration  int    `json:"token_generation,omitempty"`
	RotationDue      bool   `json:"rotation_due,omitempty"`
	RotationRequired bool   `json:"rotation_required,omitempty"`
}

// RotateResponse is POST /api/v1/agents/{device_id}/token/rotate. The
// candidate device_token is shown once; persist it before confirming.
type RotateResponse struct {
	DeviceToken      string `json:"device_token"`
	TokenExpiresAt   string `json:"token_expires_at"`
	TokenGeneration  int    `json:"token_generation"`
	PendingExpiresAt string `json:"pending_expires_at,omitempty"`
}

// RotateConfirmResponse is POST .../token/rotate/confirm.
// AlreadyConfirmed is true when the candidate had already been
// promoted (a lost confirm response); the token is current either way.
type RotateConfirmResponse struct {
	Status           string `json:"status"`
	AlreadyConfirmed bool   `json:"already_confirmed"`
	TokenGeneration  int    `json:"token_generation"`
	TokenExpiresAt   string `json:"token_expires_at"`
}

// NewRotationID returns a random RFC 4122 version 4 UUID for the
// rotation idempotency key.
func NewRotationID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate rotation id: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// Job is one delivered job (§9.5). Payload is raw JSON; the jobs package
// validates it against the allowlist before anything executes.
type Job struct {
	JobID     string          `json:"job_id"`
	Type      string          `json:"type"`
	Payload   json.RawMessage `json:"payload"`
	IssuedAt  string          `json:"issued_at"`
	ExpiresAt string          `json:"expires_at"`
}

// NextJobResponse is GET /api/v1/agents/{device_id}/jobs/next.
type NextJobResponse struct {
	Job *Job `json:"job"`
}

// JobResultRequest is POST /api/v1/agents/{device_id}/jobs/{job_id}/result.
type JobResultRequest struct {
	Status     string      `json:"status"`
	Output     interface{} `json:"output,omitempty"`
	Error      string      `json:"error,omitempty"`
	StartedAt  string      `json:"started_at"`
	FinishedAt string      `json:"finished_at"`
}

// UpdateCheckResponse is GET /api/v1/agents/updates/check (§9.6).
type UpdateCheckResponse struct {
	UpdateAvailable bool   `json:"update_available"`
	Version         string `json:"version,omitempty"`
	DownloadURL     string `json:"download_url,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
	Signature       string `json:"signature,omitempty"`
	ReleaseNotes    string `json:"release_notes,omitempty"`
}

// do performs one request. deviceID/deviceToken add the §9.2 auth
// headers; they are omitted for enrollment. A 401 maps to
// ErrUnauthorized. Other non-2xx statuses return an error carrying the
// server's detail string when present.
func (c *Client) do(ctx context.Context, method, path string, deviceID, deviceToken string, body interface{}, out interface{}) error {
	var reqBody io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		reqBody = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reqBody)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if deviceID != "" {
		req.Header.Set("X-Device-Id", deviceID)
	}
	if deviceToken != "" {
		req.Header.Set("X-Device-Token", deviceToken)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request to %s %s failed: %w", method, path, err)
	}
	defer resp.Body.Close()
	respData, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		if serverDetail(respData) == "device_token_expired" {
			return ErrTokenExpired
		}
		return ErrUnauthorized
	}
	if resp.StatusCode == http.StatusConflict {
		switch serverDetail(respData) {
		case "rotation_in_progress":
			return ErrRotationInProgress
		case "device_token_rotation_too_early":
			return ErrRotationTooEarly
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("server returned %d for %s %s: %s", resp.StatusCode, method, path, serverDetail(respData))
	}
	if out != nil && len(respData) > 0 {
		if err := json.Unmarshal(respData, out); err != nil {
			return fmt.Errorf("parse response: %w", err)
		}
	}
	return nil
}

func serverDetail(data []byte) string {
	var m struct {
		Detail interface{} `json:"detail"`
	}
	if err := json.Unmarshal(data, &m); err == nil && m.Detail != nil {
		return fmt.Sprint(m.Detail)
	}
	s := strings.TrimSpace(string(data))
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// Enroll exchanges a one-time enrollment token for a device credential.
func (c *Client) Enroll(ctx context.Context, req EnrollRequest) (*EnrollResponse, error) {
	var out EnrollResponse
	if err := c.do(ctx, http.MethodPost, "/api/v1/agents/enroll", "", "", req, &out); err != nil {
		return nil, err
	}
	if out.DeviceID == "" || out.DeviceToken == "" {
		return nil, fmt.Errorf("enrollment response missing device_id or device_token")
	}
	return &out, nil
}

// Heartbeat posts a heartbeat for the device.
func (c *Client) Heartbeat(ctx context.Context, deviceID, deviceToken string, req HeartbeatRequest) (*HeartbeatResponse, error) {
	var out HeartbeatResponse
	path := fmt.Sprintf("/api/v1/agents/%s/heartbeat", deviceID)
	if err := c.do(ctx, http.MethodPost, path, deviceID, deviceToken, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RotateToken starts a two-phase token rotation (§9.2): the server
// mints a pending candidate and returns it once. The caller must
// persist the candidate before calling ConfirmTokenRotation.
func (c *Client) RotateToken(ctx context.Context, deviceID, deviceToken, rotationID string) (*RotateResponse, error) {
	var out RotateResponse
	path := fmt.Sprintf("/api/v1/agents/%s/token/rotate", deviceID)
	body := map[string]string{"rotation_id": rotationID}
	if err := c.do(ctx, http.MethodPost, path, deviceID, deviceToken, body, &out); err != nil {
		return nil, err
	}
	if out.DeviceToken == "" {
		return nil, fmt.Errorf("rotation response missing device_token")
	}
	return &out, nil
}

// ConfirmTokenRotation confirms a rotation, authenticated with the
// pending candidate token itself. On success the candidate is the
// current credential and the old token enters its 24-hour grace.
func (c *Client) ConfirmTokenRotation(ctx context.Context, deviceID, pendingToken, rotationID string) (*RotateConfirmResponse, error) {
	var out RotateConfirmResponse
	path := fmt.Sprintf("/api/v1/agents/%s/token/rotate/confirm", deviceID)
	body := map[string]string{}
	if rotationID != "" {
		body["rotation_id"] = rotationID
	}
	if err := c.do(ctx, http.MethodPost, path, deviceID, pendingToken, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SubmitInventory posts an inventory submission (§9.4). The payload must
// contain only the six top-level sections the backend accepts.
func (c *Client) SubmitInventory(ctx context.Context, deviceID, deviceToken string, inv map[string]interface{}) error {
	path := fmt.Sprintf("/api/v1/agents/%s/inventory", deviceID)
	return c.do(ctx, http.MethodPost, path, deviceID, deviceToken, inv, nil)
}

// NextJob polls for the next pending job (§9.5).
func (c *Client) NextJob(ctx context.Context, deviceID, deviceToken string) (*Job, error) {
	var out NextJobResponse
	path := fmt.Sprintf("/api/v1/agents/%s/jobs/next", deviceID)
	if err := c.do(ctx, http.MethodGet, path, deviceID, deviceToken, nil, &out); err != nil {
		return nil, err
	}
	return out.Job, nil
}

// SubmitJobResult closes a job with its result (§9.5).
func (c *Client) SubmitJobResult(ctx context.Context, deviceID, deviceToken, jobID string, req JobResultRequest) error {
	path := fmt.Sprintf("/api/v1/agents/%s/jobs/%s/result", deviceID, jobID)
	return c.do(ctx, http.MethodPost, path, deviceID, deviceToken, req, nil)
}

// CheckUpdate asks whether a newer agent release is offered (§9.6).
// When an update is available the response carries the version, a
// download URL (absolute or relative to the configured backend base
// URL), the SHA-256 of the artifact, and its signature.
func (c *Client) CheckUpdate(ctx context.Context, deviceID, deviceToken, currentVersion, osName, arch string) (*UpdateCheckResponse, error) {
	q := url.Values{}
	q.Set("current_version", currentVersion)
	q.Set("os", osName)
	q.Set("arch", arch)
	var out UpdateCheckResponse
	path := "/api/v1/agents/updates/check?" + q.Encode()
	if err := c.do(ctx, http.MethodGet, path, deviceID, deviceToken, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Download fetches bytes from an update download URL offered by the
// server. Callers must verify the SHA-256 (and signature, when present)
// before using the bytes. Only URLs served by the configured backend
// origin are accepted: an update offered through this endpoint must not
// redirect the agent to an arbitrary host. The server may offer a
// relative URL ("/api/v1/agents/updates/download/..."); it is resolved
// against the configured backend base URL before the origin check, so
// the check still compares the fully resolved URL against the backend
// origin. A protocol-relative URL ("//other-host/...") resolves to that
// other host and is refused by the same check.
//
// Download sends no device credentials: the backend download route
// requires X-Device-Token auth, so use DownloadAuthenticated for the
// real self-update path. Download is kept for callers that fetch from
// a route that needs no auth.
func (c *Client) Download(ctx context.Context, downloadURL string) ([]byte, error) {
	return c.DownloadAuthenticated(ctx, "", "", downloadURL)
}

// DownloadAuthenticated is Download with the §9.2 device credentials
// attached (X-Device-Id / X-Device-Token), as the backend download
// route requires. deviceID/deviceToken must be the enrolled device's
// own credentials; empty credentials behave exactly like Download.
func (c *Client) DownloadAuthenticated(ctx context.Context, deviceID, deviceToken, downloadURL string) ([]byte, error) {
	u, err := url.Parse(downloadURL)
	if err != nil {
		return nil, fmt.Errorf("invalid download URL: %w", err)
	}
	base, err := url.Parse(c.baseURL)
	if err != nil {
		return nil, err
	}
	if !u.IsAbs() {
		u = base.ResolveReference(u)
	}
	if u.Scheme != base.Scheme || u.Host != base.Host {
		return nil, fmt.Errorf("refusing update download from %q: not the configured backend origin", u.Host)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if deviceID != "" {
		req.Header.Set("X-Device-Id", deviceID)
	}
	if deviceToken != "" {
		req.Header.Set("X-Device-Token", deviceToken)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download update: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download update: server returned %d", resp.StatusCode)
	}
	// 256 MiB cap: an agent binary has no business being larger.
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return nil, fmt.Errorf("download update: %w", err)
	}
	return data, nil
}
