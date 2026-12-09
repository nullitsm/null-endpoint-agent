//go:build live

// Live end-to-end test for the agent self-update path (Phase 1 Bug 1).
//
// Run against a running backend with a real enrolled test device:
//
//	NULL_AGENT_E2E_BASE_URL=http://127.0.0.1:8001 \
//	NULL_AGENT_E2E_DEVICE_ID=<test device id> \
//	NULL_AGENT_E2E_DEVICE_TOKEN=<test device token> \
//	NULL_AGENT_E2E_PUBKEY_B64=<base64 Ed25519 public key> \
//	NULL_AGENT_E2E_VERSION=0.2.1 \
//	go test -tags live -run TestLiveUpdate ./internal/client/ -v
//
// It exercises the exact path the agent takes: CheckUpdate returns a
// relative download URL, DownloadAuthenticated fetches it, and the
// downloaded bytes must verify against the offered SHA-256 and (when
// a public key is configured) the offered Ed25519 signature.
//
// NOTE on the signature: the backend's register script signs releases
// with an HMAC ("sha256=<hex>"), which the agent's Ed25519 verifier
// cannot verify. A test release whose signature was replaced with a
// real Ed25519 signature (test data only, see the verification notes)
// is needed for the Ed25519 step to pass; with the stock HMAC
// signature this test fails at VerifyOffered, which is the expected
// evidence of that backend/agent contract mismatch.
package client

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/nullitsm/null-endpoint-agent/internal/update"
)

func liveEnv(t *testing.T) (baseURL, deviceID, deviceToken, pubKey, wantVersion string) {
	t.Helper()
	baseURL = os.Getenv("NULL_AGENT_E2E_BASE_URL")
	deviceID = os.Getenv("NULL_AGENT_E2E_DEVICE_ID")
	deviceToken = os.Getenv("NULL_AGENT_E2E_DEVICE_TOKEN")
	pubKey = os.Getenv("NULL_AGENT_E2E_PUBKEY_B64")
	wantVersion = os.Getenv("NULL_AGENT_E2E_VERSION")
	if wantVersion == "" {
		wantVersion = "0.2.1"
	}
	if baseURL == "" || deviceID == "" || deviceToken == "" {
		t.Skip("live E2E test needs NULL_AGENT_E2E_BASE_URL, NULL_AGENT_E2E_DEVICE_ID and NULL_AGENT_E2E_DEVICE_TOKEN")
	}
	return baseURL, deviceID, deviceToken, pubKey, wantVersion
}

func TestLiveUpdateEndToEnd(t *testing.T) {
	baseURL, deviceID, deviceToken, pubKey, wantVersion := liveEnv(t)
	cli, err := New(baseURL)
	if err != nil {
		t.Fatalf("New(%q): %v", baseURL, err)
	}
	ctx := context.Background()

	chk, err := cli.CheckUpdate(ctx, deviceID, deviceToken, "0.1.0", "linux", "amd64")
	if err != nil {
		t.Fatalf("CheckUpdate: %v", err)
	}
	if !chk.UpdateAvailable {
		t.Fatalf("expected update %s to be offered, got %+v", wantVersion, chk)
	}
	if chk.Version != wantVersion {
		t.Fatalf("offered version %q, want %q", chk.Version, wantVersion)
	}
	if chk.DownloadURL == "" || !strings.HasPrefix(chk.DownloadURL, "/") {
		t.Fatalf("expected a relative download URL, got %q", chk.DownloadURL)
	}
	t.Logf("check offered %s with relative download URL %s", chk.Version, chk.DownloadURL)

	data, err := cli.DownloadAuthenticated(ctx, deviceID, deviceToken, chk.DownloadURL)
	if err != nil {
		t.Fatalf("DownloadAuthenticated(%q): %v", chk.DownloadURL, err)
	}
	t.Logf("downloaded %d bytes", len(data))

	if err := update.VerifySHA256(data, chk.SHA256); err != nil {
		t.Fatalf("SHA-256 verification: %v", err)
	}
	t.Logf("SHA-256 verified for %s", chk.Version)

	if pubKey == "" {
		t.Skip("no NULL_AGENT_E2E_PUBKEY_B64 configured; skipping Ed25519 verification")
	}
	if err := update.VerifyOffered(data, chk.SHA256, chk.Signature, pubKey); err != nil {
		t.Fatalf("Ed25519 verification of offered update: %v", err)
	}
	t.Logf("Ed25519 signature verified for %s", chk.Version)
}

// TestLiveDownloadWithoutAuthFails documents why the self-update path
// needs DownloadAuthenticated: the backend download route requires
// X-Device-Token auth, so the unauthenticated Download must fail.
func TestLiveDownloadWithoutAuthFails(t *testing.T) {
	baseURL, deviceID, deviceToken, _, wantVersion := liveEnv(t)
	cli, err := New(baseURL)
	if err != nil {
		t.Fatalf("New(%q): %v", baseURL, err)
	}
	ctx := context.Background()
	chk, err := cli.CheckUpdate(ctx, deviceID, deviceToken, "0.1.0", "linux", "amd64")
	if err != nil {
		t.Fatalf("CheckUpdate: %v", err)
	}
	if !chk.UpdateAvailable || chk.Version != wantVersion {
		t.Fatalf("expected update %s to be offered, got %+v", wantVersion, chk)
	}
	if _, err := cli.Download(ctx, chk.DownloadURL); err == nil {
		t.Fatal("expected unauthenticated Download to fail against the live backend (401)")
	} else if !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected a 401 from unauthenticated Download, got: %v", err)
	}
	t.Logf("unauthenticated Download correctly refused (401)")
}
