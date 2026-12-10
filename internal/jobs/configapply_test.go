package jobs

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testApplier(t *testing.T) *ConfigApplier {
	t.Helper()
	dir := t.TempDir()
	return &ConfigApplier{
		AutoUpgradesPath:  filepath.Join(dir, "20auto-upgrades"),
		SSHDConfigPath:    filepath.Join(dir, "sshd_config"),
		ProcIPForwardPath: filepath.Join(dir, "ip_forward"),
	}
}

func TestConfigApplyUnattendedUpgrades(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("unattended_upgrades is linux-only")
	}
	a := testApplier(t)
	out, err := a.Apply(context.Background(), map[string]interface{}{"unattended_upgrades": true})
	if err != nil {
		t.Fatalf("apply failed: %v (output: %+v)", err, out)
	}
	if len(out.Results) != 1 || !out.Results[0].Applied || !out.Results[0].Verified {
		t.Fatalf("expected applied+verified, got %+v", out.Results)
	}
	raw, err := os.ReadFile(a.AutoUpgradesPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `Unattended-Upgrade "1"`) {
		t.Fatalf("config file does not contain enabled value: %s", raw)
	}
	out, err = a.Apply(context.Background(), map[string]interface{}{"unattended_upgrades": false})
	if err != nil {
		t.Fatalf("apply false failed: %v", err)
	}
	raw, _ = os.ReadFile(a.AutoUpgradesPath)
	if !strings.Contains(string(raw), `Unattended-Upgrade "0"`) {
		t.Fatalf("config file does not contain disabled value: %s", raw)
	}
}

func TestConfigApplySSHPasswordAuth(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("sshd settings are linux/darwin-only")
	}
	a := testApplier(t)
	initial := "#PasswordAuthentication yes\nPermitRootLogin prohibit-password\n"
	if err := os.WriteFile(a.SSHDConfigPath, []byte(initial), 0644); err != nil {
		t.Fatal(err)
	}
	out, err := a.Apply(context.Background(), map[string]interface{}{
		"ssh_password_authentication": false,
		"ssh_permit_root_login":       "no",
	})
	if err != nil {
		t.Fatalf("apply failed: %v (output: %+v)", err, out)
	}
	for _, r := range out.Results {
		if !r.Applied || !r.Verified {
			t.Fatalf("expected applied+verified for %s, got %+v", r.Setting, r)
		}
	}
	raw, _ := os.ReadFile(a.SSHDConfigPath)
	if !strings.Contains(string(raw), "PasswordAuthentication no") {
		t.Fatalf("sshd_config missing PasswordAuthentication no: %s", raw)
	}
	if !strings.Contains(string(raw), "PermitRootLogin no") {
		t.Fatalf("sshd_config missing PermitRootLogin no: %s", raw)
	}
}

func TestConfigApplySSHMissingFileFailsHonestly(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("sshd settings are linux/darwin-only")
	}
	a := testApplier(t) // no sshd_config file created
	out, err := a.Apply(context.Background(), map[string]interface{}{"ssh_password_authentication": false})
	if err == nil {
		t.Fatal("expected apply to fail when sshd is not installed")
	}
	if len(out.Results) != 1 || out.Results[0].Applied || out.Results[0].Verified {
		t.Fatalf("expected not applied and not verified, got %+v", out.Results)
	}
	if !strings.Contains(out.Results[0].Detail, "sshd is not installed") {
		t.Fatalf("expected honest 'sshd is not installed' detail, got %q", out.Results[0].Detail)
	}
}

func TestConfigApplyIPForwarding(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("ip_forwarding is linux-only")
	}
	a := testApplier(t)
	if err := os.WriteFile(a.ProcIPForwardPath, []byte("1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	out, err := a.Apply(context.Background(), map[string]interface{}{"ip_forwarding": false})
	if err != nil {
		t.Fatalf("apply failed: %v (output: %+v)", err, out)
	}
	if !out.Results[0].Applied || !out.Results[0].Verified {
		t.Fatalf("expected applied+verified, got %+v", out.Results)
	}
	raw, _ := os.ReadFile(a.ProcIPForwardPath)
	if strings.TrimSpace(string(raw)) != "0" {
		t.Fatalf("expected ip_forward 0, got %q", raw)
	}
}

func TestConfigApplyUnsupportedOnLinuxFailsHonestly(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("this test covers the linux unsupported paths")
	}
	a := testApplier(t)
	out, err := a.Apply(context.Background(), map[string]interface{}{
		"firewall_enabled":            true,
		"screen_lock_timeout_seconds": 300.0,
	})
	if err == nil {
		t.Fatal("expected apply to fail for unsupported settings on linux")
	}
	if len(out.Results) != 2 {
		t.Fatalf("expected 2 results, got %+v", out.Results)
	}
	for _, r := range out.Results {
		if r.Applied || r.Verified {
			t.Fatalf("unsupported setting %s must not report applied/verified: %+v", r.Setting, r)
		}
		if !strings.Contains(r.Detail, "not supported on linux") {
			t.Fatalf("expected honest unsupported detail for %s, got %q", r.Setting, r.Detail)
		}
	}
}

func TestValidateConfigSettings(t *testing.T) {
	valid := map[string]interface{}{
		"unattended_upgrades":         true,
		"ssh_password_authentication": false,
		"ssh_permit_root_login":       "prohibit-password",
		"screen_lock_timeout_seconds": 300.0,
		"firewall_enabled":            true,
		"ip_forwarding":               false,
	}
	if err := validateConfigSettings(valid); err != nil {
		t.Fatalf("valid settings must validate: %v", err)
	}
	cases := []map[string]interface{}{
		{"run_command": "id"},
		{"windows_firewall": "on"},
		{"unattended_upgrades": "yes"},
		{"ssh_permit_root_login": "sometimes"},
		{"screen_lock_timeout_seconds": 30.0},
		{"screen_lock_timeout_seconds": 3601.0},
		{"screen_lock_timeout_seconds": "300"},
		{"ip_forwarding": 1.0},
	}
	for _, c := range cases {
		if err := validateConfigSettings(c); err == nil {
			t.Fatalf("settings %v must be rejected", c)
		}
	}
}

func TestValidateConfigApplyJobShape(t *testing.T) {
	if err := Validate(job("config_apply", `{"settings": {"unattended_upgrades": true}}`)); err != nil {
		t.Fatalf("valid config_apply must validate: %v", err)
	}
	if err := Validate(job("config_apply", `{"settings": {"unattended_upgrades": true}, "policy_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}`)); err != nil {
		t.Fatalf("config_apply with policy_id must validate: %v", err)
	}
	if err := Validate(job("config_apply", `{"settings": {"smb1": "disabled"}}`)); err == nil {
		t.Fatal("config_apply with an unallowlisted setting must be rejected")
	}
	if err := Validate(job("config_apply", `{"settings": {"ssh_permit_root_login": "sometimes"}}`)); err == nil {
		t.Fatal("config_apply with an invalid enum value must be rejected")
	}
	if err := Validate(job("config_apply", `{}`)); err == nil {
		t.Fatal("config_apply without settings must be rejected")
	}
	if err := Validate(job("config_apply", `{"settings": {"ip_forwarding": true}, "command": "id"}`)); err == nil {
		t.Fatal("config_apply with an extra payload key must be rejected")
	}
}
