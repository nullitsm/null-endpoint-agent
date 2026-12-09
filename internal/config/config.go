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

// Credentials holds the device token returned once at enrollment.
type Credentials struct {
	DeviceToken string `json:"device_token"`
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

// writePrivate writes data to path with 0600 permissions, creating the
// file with those permissions from the start (no 0644 window).
func writePrivate(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// Belt and braces: enforce 0600 even if the file pre-existed with
	// looser permissions.
	return os.Chmod(path, 0o600)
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
