package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{ServerURL: "https://null.example.com", DeviceID: "dev-1", OrganizationID: "org-1"}
	creds := &Credentials{DeviceToken: "secret-token-value"}
	if err := Save(dir, cfg, creds); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.ServerURL != cfg.ServerURL || got.DeviceID != cfg.DeviceID || got.OrganizationID != cfg.OrganizationID {
		t.Fatalf("config mismatch: %+v", got)
	}
	gotCreds, err := LoadCredentials(dir)
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if gotCreds.DeviceToken != "secret-token-value" {
		t.Fatal("credential mismatch")
	}
}

func TestCredentialFilePermissions0600(t *testing.T) {
	dir := t.TempDir()
	if err := Save(dir, &Config{ServerURL: "https://x"}, &Credentials{DeviceToken: "tok"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	for _, name := range []string{"config.json", "credentials.json"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s permissions = %o, want 0600", name, perm)
		}
	}
}

func TestTokenNeverInConfigFile(t *testing.T) {
	dir := t.TempDir()
	if err := Save(dir, &Config{ServerURL: "https://x"}, &Credentials{DeviceToken: "super-secret-token"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if strings.Contains(string(data), "super-secret-token") {
		t.Fatal("device token must never appear in config.json")
	}
}

func TestLoadMissingConfigErrors(t *testing.T) {
	if _, err := Load(t.TempDir()); err == nil {
		t.Fatal("expected error loading from an empty dir")
	}
	if _, err := LoadCredentials(t.TempDir()); err == nil {
		t.Fatal("expected error loading missing credentials")
	}
}

func TestEnrolled(t *testing.T) {
	dir := t.TempDir()
	if Enrolled(dir) {
		t.Fatal("empty dir must not count as enrolled")
	}
	if err := Save(dir, &Config{ServerURL: "https://x"}, &Credentials{DeviceToken: "tok"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if !Enrolled(dir) {
		t.Fatal("saved config + credentials must count as enrolled")
	}
}

func TestDefaultDirEnvOverride(t *testing.T) {
	t.Setenv("NULL_AGENT_CONFIG_DIR", "/tmp/null-agent-test-dir")
	if got := DefaultDir(); got != "/tmp/null-agent-test-dir" {
		t.Fatalf("DefaultDir = %q, want env override", got)
	}
}

func TestCredentialsV1StillLoads(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "credentials.json"), []byte(`{"device_token":"legacy-token"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	creds, err := LoadCredentials(dir)
	if err != nil {
		t.Fatalf("LoadCredentials v1: %v", err)
	}
	if creds.DeviceToken != "legacy-token" || creds.CredentialsVersion != 0 {
		t.Fatalf("v1 credentials mismatch: %+v", creds)
	}
}

func TestCredentialsV2PendingRoundTripAndAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	creds := &Credentials{
		DeviceToken: "current-token", TokenGeneration: 3,
		TokenExpiresAt: "2027-03-11T00:00:00Z",
		PendingToken:   "candidate-token", PendingRotationID: "11111111-2222-4333-8444-555555555555",
		PendingTokenGeneration: 4,
	}
	if err := SaveCredentials(dir, creds); err != nil {
		t.Fatalf("SaveCredentials: %v", err)
	}
	// Overwrite (the confirm promotion): readers must see the new
	// file whole, with no temp files left behind.
	creds.DeviceToken = "candidate-token"
	creds.PendingToken = ""
	creds.TokenGeneration = 4
	if err := SaveCredentials(dir, creds); err != nil {
		t.Fatalf("SaveCredentials overwrite: %v", err)
	}
	got, err := LoadCredentials(dir)
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if got.DeviceToken != "candidate-token" || got.TokenGeneration != 4 || got.PendingToken != "" {
		t.Fatalf("credentials mismatch: %+v", got)
	}
	if got.CredentialsVersion != CredentialsVersion {
		t.Fatalf("credentials_version = %d, want %d", got.CredentialsVersion, CredentialsVersion)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("atomic write left temp file %s behind", e.Name())
		}
	}
	info, err := os.Stat(filepath.Join(dir, "credentials.json"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("credentials.json permissions = %o, want 0600", perm)
	}
}

func TestCredentialsNewerVersionRejected(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "credentials.json"), []byte(`{"credentials_version":99,"device_token":"tok"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCredentials(dir); err == nil {
		t.Fatal("expected error for a credentials version newer than supported")
	}
}
