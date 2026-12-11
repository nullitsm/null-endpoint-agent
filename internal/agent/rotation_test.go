package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/nullitsm/null-endpoint-agent/internal/client"
	"github.com/nullitsm/null-endpoint-agent/internal/config"
)

const rotatedToken = "rotated-device-token"

// rotationBackend is a minimal §9.2 rotation mock: one current token,
// rotate mints rotatedToken as the pending candidate, confirm with the
// candidate promotes it. Heartbeat demands rotation when required.
type rotationBackend struct {
	mu              sync.Mutex
	currentToken    string
	pendingToken    string
	rotationDue     bool
	expired         bool
	confirmRejects  bool
	rotateCalls     int
	confirmCalls    int
	heartbeatTokens []string
}

func (m *rotationBackend) handler() http.Handler {
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, code int, v interface{}) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	unauthorized := func(w http.ResponseWriter, detail string) {
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{"detail": detail})
	}
	base := "/api/v1/agents/" + testDeviceID
	mux.HandleFunc(base+"/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.expired {
			unauthorized(w, "device_token_expired")
			return
		}
		tok := r.Header.Get("X-Device-Token")
		m.heartbeatTokens = append(m.heartbeatTokens, tok)
		if tok != m.currentToken {
			unauthorized(w, "Invalid device credentials")
			return
		}
		generation := 1
		if m.currentToken == rotatedToken {
			generation = 2
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "ok", "server_time": "2026-12-11T00:00:00Z", "pending_jobs": 0,
			"token_expires_at": "2027-03-11T00:00:00Z", "token_generation": generation,
			"rotation_due": m.rotationDue, "rotation_required": m.rotationDue,
		})
	})
	mux.HandleFunc(base+"/token/rotate", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if r.Header.Get("X-Device-Token") != m.currentToken {
			unauthorized(w, "Invalid device credentials")
			return
		}
		m.rotateCalls++
		m.pendingToken = rotatedToken
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"device_token": rotatedToken, "token_expires_at": "2027-03-11T00:00:00Z",
			"token_generation": 2, "pending_expires_at": "2026-12-11T01:00:00Z",
		})
	})
	mux.HandleFunc(base+"/token/rotate/confirm", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.confirmCalls++
		tok := r.Header.Get("X-Device-Token")
		if m.confirmRejects || (tok != m.pendingToken && tok != m.currentToken) {
			unauthorized(w, "Invalid device credentials")
			return
		}
		already := tok == m.currentToken && m.pendingToken == ""
		m.currentToken = tok
		m.pendingToken = ""
		m.rotationDue = false
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "ok", "already_confirmed": already,
			"token_generation": 2, "token_expires_at": "2027-03-11T00:00:00Z",
		})
	})
	ok := func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if r.Header.Get("X-Device-Token") != m.currentToken {
			unauthorized(w, "Invalid device credentials")
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "job": nil, "update_available": false})
	}
	mux.HandleFunc(base+"/inventory", ok)
	mux.HandleFunc(base+"/jobs/next", ok)
	mux.HandleFunc("/api/v1/agents/updates/check", ok)
	return mux
}

func rotationRunner(t *testing.T, srv *httptest.Server, creds *config.Credentials) (*Runner, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{ServerURL: srv.URL, DeviceID: testDeviceID, OrganizationID: "org-1"}
	if err := config.Save(dir, cfg, creds); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	cli, err := client.New(srv.URL)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	runner, err := New(cli, dir, false, false)
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	return runner, dir
}

func TestRunOnceRotatesWhenRequired(t *testing.T) {
	backend := &rotationBackend{currentToken: testDeviceToken, rotationDue: true}
	srv := httptest.NewServer(backend.handler())
	defer srv.Close()
	runner, dir := rotationRunner(t, srv, &config.Credentials{
		DeviceToken: testDeviceToken, TokenGeneration: 1,
	})
	if err := runner.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.rotateCalls != 1 || backend.confirmCalls != 1 {
		t.Fatalf("rotate=%d confirm=%d, want 1/1", backend.rotateCalls, backend.confirmCalls)
	}
	creds, err := config.LoadCredentials(dir)
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if creds.DeviceToken != rotatedToken || creds.TokenGeneration != 2 || creds.PendingToken != "" {
		t.Fatalf("credentials after rotation: %+v", creds)
	}
	if creds.CredentialsVersion != config.CredentialsVersion {
		t.Fatalf("credentials_version = %d, want %d", creds.CredentialsVersion, config.CredentialsVersion)
	}
}

func TestRunOnceRecoversPendingCandidate(t *testing.T) {
	// Crash between persist and confirm: the candidate is on disk, the
	// server still has it pending, and the old token is still current
	// server-side until the agent confirms on startup.
	backend := &rotationBackend{currentToken: testDeviceToken, pendingToken: rotatedToken}
	srv := httptest.NewServer(backend.handler())
	defer srv.Close()
	runner, dir := rotationRunner(t, srv, &config.Credentials{
		DeviceToken: testDeviceToken, TokenGeneration: 1,
		PendingToken: rotatedToken, PendingRotationID: "11111111-2222-4333-8444-555555555555",
		PendingTokenGeneration: 2,
	})
	if err := runner.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	creds, err := config.LoadCredentials(dir)
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if creds.DeviceToken != rotatedToken || creds.PendingToken != "" || creds.TokenGeneration != 2 {
		t.Fatalf("credentials after recovery: %+v", creds)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if len(backend.heartbeatTokens) != 1 || backend.heartbeatTokens[0] != rotatedToken {
		t.Fatalf("heartbeat must use the promoted token, got %v", backend.heartbeatTokens)
	}
}

func TestPendingCandidateRejectedIsDiscarded(t *testing.T) {
	backend := &rotationBackend{
		currentToken: testDeviceToken, pendingToken: rotatedToken, confirmRejects: true,
	}
	srv := httptest.NewServer(backend.handler())
	defer srv.Close()
	runner, dir := rotationRunner(t, srv, &config.Credentials{
		DeviceToken: testDeviceToken, TokenGeneration: 1, PendingToken: rotatedToken,
	})
	if err := runner.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce must continue on the old token: %v", err)
	}
	creds, err := config.LoadCredentials(dir)
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if creds.DeviceToken != testDeviceToken || creds.PendingToken != "" {
		t.Fatalf("expired candidate must be discarded: %+v", creds)
	}
}

func TestRunOnceTokenExpiredStops(t *testing.T) {
	backend := &rotationBackend{currentToken: testDeviceToken, expired: true}
	srv := httptest.NewServer(backend.handler())
	defer srv.Close()
	runner, _ := rotationRunner(t, srv, &config.Credentials{DeviceToken: testDeviceToken})
	err := runner.RunOnce(context.Background())
	if !errors.Is(err, ErrCredentialExpired) {
		t.Fatalf("expected ErrCredentialExpired, got %v", err)
	}
}
