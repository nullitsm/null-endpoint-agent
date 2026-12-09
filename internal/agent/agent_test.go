package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/nullitsm/null-endpoint-agent/internal/client"
	"github.com/nullitsm/null-endpoint-agent/internal/config"
)

const (
	testDeviceID    = "11111111-2222-3333-4444-555555555555"
	testDeviceToken = "test-device-token"
)

// mockBackend implements the agent API for one RunOnce cycle: one
// heartbeat, one inventory, one patch_scan job (then null), one job
// result, one update check. It records what the agent sent.
type mockBackend struct {
	mu            sync.Mutex
	heartbeats    int
	inventories   int
	jobsDelivered int
	results       []client.JobResultRequest
	updateChecks  int
	unauthorized  bool
}

func (m *mockBackend) handler() http.Handler {
	mux := http.NewServeMux()
	checkAuth := func(w http.ResponseWriter, r *http.Request) bool {
		if m.unauthorized || r.Header.Get("X-Device-Id") != testDeviceID || r.Header.Get("X-Device-Token") != testDeviceToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"Invalid device credentials"}`))
			return false
		}
		return true
	}
	writeJSON := func(w http.ResponseWriter, code int, v interface{}) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/api/v1/agents/"+testDeviceID+"/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		m.mu.Lock()
		m.heartbeats++
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "server_time": "2026-12-08T00:00:00Z", "pending_jobs": 1})
	})
	mux.HandleFunc("/api/v1/agents/"+testDeviceID+"/inventory", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		m.mu.Lock()
		m.inventories++
		m.mu.Unlock()
		writeJSON(w, http.StatusCreated, map[string]interface{}{"status": "ok", "inventory_id": "inv-1", "received_at": "2026-12-08T00:00:00Z"})
	})
	mux.HandleFunc("/api/v1/agents/"+testDeviceID+"/jobs/next", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.jobsDelivered == 0 {
			m.jobsDelivered++
			writeJSON(w, http.StatusOK, map[string]interface{}{"job": map[string]interface{}{
				"job_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "type": "patch_scan", "payload": map[string]interface{}{},
				"issued_at": "2026-12-08T00:00:00Z", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339),
			}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"job": nil})
	})
	mux.HandleFunc("/api/v1/agents/"+testDeviceID+"/jobs/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/result", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		var req client.JobResultRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		m.results = append(m.results, req)
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok"})
	})
	mux.HandleFunc("/api/v1/agents/updates/check", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		m.mu.Lock()
		m.updateChecks++
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]interface{}{"update_available": false})
	})
	return mux
}

func enrolledDir(t *testing.T, serverURL string) string {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{ServerURL: serverURL, DeviceID: testDeviceID, OrganizationID: "org-1"}
	if err := config.Save(dir, cfg, &config.Credentials{DeviceToken: testDeviceToken}); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
	return dir
}

func TestRunOnceFullCycle(t *testing.T) {
	backend := &mockBackend{}
	srv := httptest.NewServer(backend.handler())
	defer srv.Close()
	dir := enrolledDir(t, srv.URL)
	cli, err := client.New(srv.URL)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	runner, err := New(cli, dir, false, false)
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := runner.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	if backend.heartbeats != 1 {
		t.Errorf("heartbeats = %d, want 1", backend.heartbeats)
	}
	if backend.inventories != 1 {
		t.Errorf("inventories = %d, want 1", backend.inventories)
	}
	if backend.jobsDelivered != 1 {
		t.Errorf("jobs delivered = %d, want 1", backend.jobsDelivered)
	}
	if backend.updateChecks != 1 {
		t.Errorf("update checks = %d, want 1", backend.updateChecks)
	}
	if len(backend.results) != 1 {
		t.Fatalf("job results = %d, want 1", len(backend.results))
	}
	res := backend.results[0]
	if res.Status != "succeeded" {
		t.Fatalf("patch_scan job result status = %q, want succeeded (error: %s)", res.Status, res.Error)
	}
	if res.StartedAt == "" || res.FinishedAt == "" {
		t.Fatal("job result must carry started_at and finished_at")
	}
	// The output must be the real patch_scan shape.
	out, ok := res.Output.(map[string]interface{})
	if !ok {
		t.Fatalf("job output must be an object, got %T", res.Output)
	}
	if _, ok := out["missing_patches"]; !ok {
		t.Fatal("patch_scan output must contain missing_patches")
	}
	if _, ok := out["scanned_at"]; !ok {
		t.Fatal("patch_scan output must contain scanned_at")
	}
}

func TestRunOnceUnauthorizedIsUnenrolled(t *testing.T) {
	backend := &mockBackend{unauthorized: true}
	srv := httptest.NewServer(backend.handler())
	defer srv.Close()
	dir := enrolledDir(t, srv.URL)
	cli, _ := client.New(srv.URL)
	runner, err := New(cli, dir, false, false)
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	err = runner.RunOnce(context.Background())
	if !errors.Is(err, ErrUnenrolled) {
		t.Fatalf("expected ErrUnenrolled, got %v", err)
	}
}
