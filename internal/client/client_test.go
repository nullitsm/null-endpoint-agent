package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// updateArtifact is the fake agent binary the mock download endpoint serves.
const updateArtifact = "null-agent-0.2.0-test-binary-bytes"

func updateArtifactSHA256() string {
	sum := sha256.Sum256([]byte(updateArtifact))
	return hex.EncodeToString(sum[:])
}

// mockServer implements the agent API surface from API_CONTRACT.md §9
// just well enough to test the client: enroll, heartbeat, inventory,
// jobs/next, job result, updates/check. It checks the device auth
// headers on every authenticated call.
func mockServer(t *testing.T) *httptest.Server {
	t.Helper()
	const deviceID = "11111111-2222-3333-4444-555555555555"
	const deviceToken = "test-device-token"
	mux := http.NewServeMux()
	checkAuth := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("X-Device-Id") != deviceID || r.Header.Get("X-Device-Token") != deviceToken {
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
	mux.HandleFunc("/api/v1/agents/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.EnrollmentToken != "good-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"Invalid enrollment token"}`))
			return
		}
		writeJSON(w, http.StatusCreated, EnrollResponse{
			DeviceID:               deviceID,
			DeviceToken:            deviceToken,
			EnrolledOrganizationID: "99999999-8888-7777-6666-555555555555",
		})
	})
	mux.HandleFunc("/api/v1/agents/"+deviceID+"/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		var req HeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Status != "online" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, HeartbeatResponse{Status: "ok", ServerTime: "2026-12-08T00:00:00Z", PendingJobs: 2})
	})
	mux.HandleFunc("/api/v1/agents/"+deviceID+"/inventory", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		var body map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// The backend rejects unknown top-level sections (extra=forbid).
		for k := range body {
			switch k {
			case "collected_at", "os", "hardware", "network", "software", "services":
			default:
				w.WriteHeader(422)
				_, _ = w.Write([]byte(`{"detail":"extra section"}`))
				return
			}
		}
		writeJSON(w, http.StatusCreated, map[string]interface{}{"status": "ok", "inventory_id": "inv-1", "received_at": "2026-12-08T00:00:00Z"})
	})
	mux.HandleFunc("/api/v1/agents/"+deviceID+"/jobs/next", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		writeJSON(w, http.StatusOK, NextJobResponse{Job: &Job{
			JobID:     "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
			Type:      "patch_scan",
			Payload:   json.RawMessage(`{}`),
			IssuedAt:  "2026-12-08T00:00:00Z",
			ExpiresAt: "2026-12-09T00:00:00Z",
		}})
	})
	mux.HandleFunc("/api/v1/agents/"+deviceID+"/jobs/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/result", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		var req JobResultRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Status != "succeeded" && req.Status != "failed" && req.Status != "rejected" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok"})
	})
	mux.HandleFunc("/api/v1/agents/updates/check", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		// An agent on 0.0.1 is offered 0.2.0 with a RELATIVE download
		// URL, exactly as the real backend offers it (§9.6); anything
		// else gets no update.
		if r.URL.Query().Get("current_version") == "0.0.1" {
			writeJSON(w, http.StatusOK, UpdateCheckResponse{
				UpdateAvailable: true,
				Version:         "0.2.0",
				DownloadURL:     "/api/v1/agents/updates/download/test",
				SHA256:          updateArtifactSHA256(),
			})
			return
		}
		writeJSON(w, http.StatusOK, UpdateCheckResponse{UpdateAvailable: false})
	})
	// The download route requires device auth, like the real backend.
	mux.HandleFunc("/api/v1/agents/updates/download/test", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte(updateArtifact))
	})
	return httptest.NewServer(mux)
}

func TestEnrollSuccess(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, err := New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	resp, err := cli.Enroll(context.Background(), EnrollRequest{
		EnrollmentToken: "good-token",
		Device:          DeviceInfo{Hostname: "test-host", OS: "linux", OSVersion: "24.04", Arch: "amd64"},
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if resp.DeviceID == "" || resp.DeviceToken == "" || resp.EnrolledOrganizationID == "" {
		t.Fatalf("incomplete enroll response: %+v", resp)
	}
}

func TestEnrollBadTokenIsUnauthorized(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	_, err := cli.Enroll(context.Background(), EnrollRequest{
		EnrollmentToken: "bad-token",
		Device:          DeviceInfo{Hostname: "h", OS: "linux", OSVersion: "1", Arch: "amd64"},
	})
	if err == nil {
		t.Fatal("expected error for bad enrollment token")
	}
	if !strings.Contains(err.Error(), "401") && err.Error() != ErrUnauthorized.Error() {
		t.Fatalf("expected a 401 error, got: %v", err)
	}
}

func TestHeartbeatSendsAuthHeadersAndParsesPendingJobs(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	hb, err := cli.Heartbeat(context.Background(), "11111111-2222-3333-4444-555555555555", "test-device-token",
		HeartbeatRequest{Status: "online", AgentVersion: "0.1.0"})
	if err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if hb.PendingJobs != 2 || hb.Status != "ok" {
		t.Fatalf("unexpected heartbeat response: %+v", hb)
	}
}

func TestHeartbeatWrongTokenIsErrUnauthorized(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	_, err := cli.Heartbeat(context.Background(), "11111111-2222-3333-4444-555555555555", "wrong-token",
		HeartbeatRequest{Status: "online", AgentVersion: "0.1.0"})
	if err == nil {
		t.Fatal("expected error for wrong device token")
	}
	if !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 error, got: %v", err)
	}
}

func TestInventoryRoundTrip(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	inv := map[string]interface{}{
		"collected_at": "2026-12-08T00:00:00Z",
		"os":           map[string]interface{}{"name": "Ubuntu", "version": "24.04"},
		"hardware":     map[string]interface{}{"cpu": map[string]interface{}{"cores": 2}, "memory_mb": 4096, "disks": []interface{}{}},
		"network":      map[string]interface{}{"interfaces": []interface{}{}, "mac_addresses": []interface{}{}},
		"software":     []interface{}{},
		"services":     []interface{}{},
	}
	if err := cli.SubmitInventory(context.Background(), "11111111-2222-3333-4444-555555555555", "test-device-token", inv); err != nil {
		t.Fatalf("SubmitInventory: %v", err)
	}
}

func TestInventoryExtraSectionRejected(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	inv := map[string]interface{}{
		"collected_at": "2026-12-08T00:00:00Z",
		"os":           map[string]interface{}{},
		"hardware":     map[string]interface{}{},
		"network":      map[string]interface{}{},
		"software":     []interface{}{},
		"services":     []interface{}{},
		"surprise":     "this section must be rejected",
	}
	if err := cli.SubmitInventory(context.Background(), "11111111-2222-3333-4444-555555555555", "test-device-token", inv); err == nil {
		t.Fatal("expected 422 error for unknown inventory section")
	}
}

func TestNextJobAndResult(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	job, err := cli.NextJob(context.Background(), "11111111-2222-3333-4444-555555555555", "test-device-token")
	if err != nil {
		t.Fatalf("NextJob: %v", err)
	}
	if job == nil || job.Type != "patch_scan" {
		t.Fatalf("unexpected job: %+v", job)
	}
	if err := cli.SubmitJobResult(context.Background(), "11111111-2222-3333-4444-555555555555", "test-device-token",
		job.JobID, JobResultRequest{
			Status:     "succeeded",
			Output:     map[string]interface{}{"missing_patches": []interface{}{}, "scanned_at": "2026-12-08T00:00:00Z"},
			StartedAt:  "2026-12-08T00:00:00Z",
			FinishedAt: "2026-12-08T00:00:01Z",
		}); err != nil {
		t.Fatalf("SubmitJobResult: %v", err)
	}
}

func TestCheckUpdateNoUpdate(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	chk, err := cli.CheckUpdate(context.Background(), "11111111-2222-3333-4444-555555555555", "test-device-token", "0.1.0", "linux", "amd64")
	if err != nil {
		t.Fatalf("CheckUpdate: %v", err)
	}
	if chk.UpdateAvailable {
		t.Fatalf("expected no update available, got %+v", chk)
	}
}

func TestNewRefusesPlainHTTPToRemoteHost(t *testing.T) {
	if _, err := New("http://example.com"); err == nil {
		t.Fatal("expected plain HTTP to a remote host to be refused")
	}
	if _, err := New("http://127.0.0.1:8001"); err != nil {
		t.Fatalf("loopback http should be allowed: %v", err)
	}
	if _, err := New("https://null.example.com"); err != nil {
		t.Fatalf("https should be allowed: %v", err)
	}
	if _, err := New("ftp://example.com"); err == nil {
		t.Fatal("expected non-http(s) scheme to be refused")
	}
}

const testDeviceID = "11111111-2222-3333-4444-555555555555"
const testDeviceToken = "test-device-token"

// TestDownloadResolvesRelativeURL is the Bug 1 regression test: the
// server offers a relative download URL ("/api/v1/agents/updates/..."),
// which Download must resolve against the configured backend base URL
// instead of refusing it for having an empty host.
func TestDownloadResolvesRelativeURL(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	data, err := cli.DownloadAuthenticated(context.Background(), testDeviceID, testDeviceToken, "/api/v1/agents/updates/download/test")
	if err != nil {
		t.Fatalf("Download of relative URL: %v", err)
	}
	if string(data) != updateArtifact {
		t.Fatalf("downloaded %q, want %q", string(data), updateArtifact)
	}
}

func TestDownloadAcceptsAbsoluteSameOriginURL(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	data, err := cli.DownloadAuthenticated(context.Background(), testDeviceID, testDeviceToken, srv.URL+"/api/v1/agents/updates/download/test")
	if err != nil {
		t.Fatalf("Download of absolute same-origin URL: %v", err)
	}
	if string(data) != updateArtifact {
		t.Fatalf("downloaded %q, want %q", string(data), updateArtifact)
	}
}

func TestDownloadRefusesForeignHost(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	if _, err := cli.Download(context.Background(), "http://example.com/evil.bin"); err == nil {
		t.Fatal("expected foreign-host download to be refused")
	}
	if _, err := cli.DownloadAuthenticated(context.Background(), testDeviceID, testDeviceToken, "http://example.com/evil.bin"); err == nil {
		t.Fatal("expected foreign-host download to be refused (authenticated)")
	}
}

func TestDownloadRefusesProtocolRelativeForeignHost(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	// A protocol-relative URL inherits the scheme but keeps the foreign
	// host: the origin check must still refuse it.
	if _, err := cli.Download(context.Background(), "//example.com/evil.bin"); err == nil {
		t.Fatal("expected protocol-relative foreign-host download to be refused")
	}
}

func TestDownloadRefusesSchemeMismatch(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	// Same host, different scheme: still not the configured origin.
	u := strings.Replace(srv.URL, "http://", "https://", 1)
	if _, err := cli.Download(context.Background(), u+"/api/v1/agents/updates/download/test"); err == nil {
		t.Fatal("expected scheme-mismatched download to be refused")
	}
}

func TestDownloadAuthenticatedSendsDeviceAuth(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	// No credentials: the mock download route (like the real backend)
	// answers 401.
	if _, err := cli.Download(context.Background(), "/api/v1/agents/updates/download/test"); err == nil {
		t.Fatal("expected unauthenticated download to fail with 401")
	}
	// Wrong token: also 401.
	if _, err := cli.DownloadAuthenticated(context.Background(), testDeviceID, "wrong-token", "/api/v1/agents/updates/download/test"); err == nil {
		t.Fatal("expected wrong-token download to fail with 401")
	}
	// Right credentials: 200 with the artifact bytes.
	data, err := cli.DownloadAuthenticated(context.Background(), testDeviceID, testDeviceToken, "/api/v1/agents/updates/download/test")
	if err != nil {
		t.Fatalf("authenticated download: %v", err)
	}
	if string(data) != updateArtifact {
		t.Fatalf("downloaded %q, want %q", string(data), updateArtifact)
	}
}

// TestCheckUpdateThenDownload exercises the exact path the agent's
// self-update takes: CheckUpdate returns a relative download URL, the
// client downloads it, and the bytes match the offered SHA-256.
func TestCheckUpdateThenDownload(t *testing.T) {
	srv := mockServer(t)
	defer srv.Close()
	cli, _ := New(srv.URL)
	chk, err := cli.CheckUpdate(context.Background(), testDeviceID, testDeviceToken, "0.0.1", "linux", "amd64")
	if err != nil {
		t.Fatalf("CheckUpdate: %v", err)
	}
	if !chk.UpdateAvailable || chk.Version != "0.2.0" {
		t.Fatalf("expected update 0.2.0 to be offered, got %+v", chk)
	}
	if !strings.HasPrefix(chk.DownloadURL, "/") {
		t.Fatalf("expected a relative download URL, got %q", chk.DownloadURL)
	}
	data, err := cli.DownloadAuthenticated(context.Background(), testDeviceID, testDeviceToken, chk.DownloadURL)
	if err != nil {
		t.Fatalf("Download of offered URL %q: %v", chk.DownloadURL, err)
	}
	if got := sha256Hex(data); got != chk.SHA256 {
		t.Fatalf("downloaded bytes SHA-256 = %s, offered %s", got, chk.SHA256)
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
