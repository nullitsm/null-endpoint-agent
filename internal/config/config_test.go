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
