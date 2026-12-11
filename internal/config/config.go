// Package config loads and stores the agent's local configuration and
// device credential.
//
// The device token is a secret. It lives ONLY in credentials.json, written
// with 0600 permissions, and is never written to logs or to config.json.
// config.json holds only non-secret identity data (server URL, device ID,
// organization ID).
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Version is the agent version reported in heartbeats and update checks.
const Version = "0.1.0"

// Config is the non-secret local configuration.
type Config struct {
	ServerURL      string `json:"server_url"`
	DeviceID       string `json:"device_id,omitempty"`
	OrganizationID string `json:"organization_id,omitempty"`
}

// CredentialsVersion is the current credentials.json format version.
// Version 1 (no field) held only device_token. Version 2 adds the
// token expiry/generation and the pending rotation candidate, so a
// crash between persisting a candidate and confirming it recovers on
// the next start instead of bricking the device.
const CredentialsVersion = 2

// Credentials holds the device token returned once at enrollment, plus
// rotation state. PendingToken is a rotation candidate that has been
// persisted but not yet confirmed with the server; DeviceToken stays
// the confirmed credential until confirmation succeeds.
type Credentials struct {
	CredentialsVersion     int    `json:"credentials_version,omitempty"`
	DeviceToken            string `json:"device_token"`
	TokenExpiresAt         string `json:"token_expires_at,omitempty"`
	TokenGeneration        int    `json:"token_generation,omitempty"`
	PendingToken           string `json:"pending_token,omitempty"`
	PendingRotationID      string `json:"pending_rotation_id,omitempty"`
	PendingTokenExpiresAt  string `json:"pending_token_expires_at,omitempty"`
	PendingTokenGeneration int    `json:"pending_token_generation,omitempty"`
}

// DefaultDir returns the default configuration directory:
// $NULL_AGENT_CONFIG_DIR, else os.UserConfigDir()/null-agent.
func DefaultDir() string {
	if d := os.Getenv("NULL_AGENT_CONFIG_DIR"); d != "" {
		return d
	}
	base, err := os.UserConfigDir()
	if err != nil {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, ".null-agent")
	}
	return filepath.Join(base, "null-agent")
}

func configPath(dir string) string { return filepath.Join(dir, "config.json") }
func credsPath(dir string) string  { return filepath.Join(dir, "credentials.json") }

// Load reads config.json from dir. It returns an error when the agent has
// never been enrolled (no config file yet).
func Load(dir string) (*Config, error) {
	data, err := os.ReadFile(configPath(dir))
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.ServerURL == "" {
		return nil, fmt.Errorf("config has no server_url; enroll first")
	}
	return &cfg, nil
}

// LoadCredentials reads credentials.json from dir.
func LoadCredentials(dir string) (*Credentials, error) {
	data, err := os.ReadFile(credsPath(dir))
	if err != nil {
		return nil, fmt.Errorf("load credentials: %w", err)
	}
	var creds Credentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return nil, fmt.Errorf("parse credentials: %w", err)
	}
	if creds.DeviceToken == "" {
		return nil, fmt.Errorf("credentials file has no device_token; enroll first")
	}
	if creds.CredentialsVersion > CredentialsVersion {
		return nil, fmt.Errorf("credentials file version %d is newer than this agent supports (%d); upgrade the agent", creds.CredentialsVersion, CredentialsVersion)
	}
	return &creds, nil
}

// Save writes config.json and credentials.json into dir, creating the
// directory (0700) when needed. Both files are written 0600; the
// credentials file is never world-readable. The token is never logged.
func Save(dir string, cfg *Config, creds *Credentials) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	cfgData, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := writePrivate(configPath(dir), cfgData); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if creds.CredentialsVersion == 0 {
		creds.CredentialsVersion = CredentialsVersion
	}
	credData, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return err
	}
	if err := writePrivate(credsPath(dir), credData); err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}
	return nil
}

// SaveConfig writes only config.json (0600).
func SaveConfig(dir string, cfg *Config) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(configPath(dir), data)
}

// SaveCredentials writes only credentials.json (0600, atomic). It is
// the rotation path: persist a pending candidate before confirming,
// then persist the promoted credential after confirmation.
func SaveCredentials(dir string, creds *Credentials) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	if creds.CredentialsVersion == 0 {
		creds.CredentialsVersion = CredentialsVersion
	}
	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return err
	}
	if err := writePrivate(credsPath(dir), data); err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}
	return nil
}

// writePrivate writes data to path with 0600 permissions atomically:
// a temp file in the same directory, fsync, rename over the target,
// then fsync the directory. A crash mid-write can never leave a torn
// credentials file: readers see the old file or the new one, whole.
func writePrivate(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	// Belt and braces: enforce 0600 on the renamed file.
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// Enrolled reports whether both config and credentials exist on disk.
func Enrolled(dir string) bool {
	if _, err := os.Stat(configPath(dir)); err != nil {
		return false
	}
	if _, err := os.Stat(credsPath(dir)); err != nil {
		return false
	}
	return true
}
