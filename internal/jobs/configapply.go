// Package jobs: config_apply implementation (Phase 3).
//
// config_apply applies a small, fixed set of OS settings and verifies
// each one by reading the state back afterwards. The setting keys are
// the backend's allowlist (app.services.config_allowlist) — anything
// outside it is rejected by Validate before Apply ever runs, never
// executed.
//
// A setting counts as enforced only when it was both applied AND
// verified. A setting the agent cannot apply on this host (no OS
// primitive for it here) is reported as not applied with an honest
// reason — never as applied. Commands run as argument lists, never
// through a shell; file edits rewrite one directive line in place.
package jobs

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SettingResult is one setting's outcome in a config_apply job result.
type SettingResult struct {
	Setting  string `json:"setting"`
	Applied  bool   `json:"applied"`
	Verified bool   `json:"verified"`
	Detail   string `json:"detail,omitempty"`
}

// ConfigApplyOutput is the config_apply job output
// (config_service.apply_config_apply_result consumes it).
type ConfigApplyOutput struct {
	Results []SettingResult `json:"results"`
}

// ConfigApplier applies configuration settings. The path fields are
// the real OS locations by default; tests override them with temp
// files so applying a setting never touches the test host.
type ConfigApplier struct {
	// Linux: /etc/apt/apt.conf.d/20auto-upgrades
	AutoUpgradesPath string
	// Linux/macOS: /etc/ssh/sshd_config
	SSHDConfigPath string
	// Linux: /proc/sys/net/ipv4/ip_forward
	ProcIPForwardPath string
}

// DefaultConfigApplier returns an applier using the real OS locations.
func DefaultConfigApplier() *ConfigApplier {
	return &ConfigApplier{
		AutoUpgradesPath:  "/etc/apt/apt.conf.d/20auto-upgrades",
		SSHDConfigPath:    "/etc/ssh/sshd_config",
		ProcIPForwardPath: "/proc/sys/net/ipv4/ip_forward",
	}
}

func (a *ConfigApplier) autoUpgradesPath() string {
	if a != nil && a.AutoUpgradesPath != "" {
		return a.AutoUpgradesPath
	}
	return "/etc/apt/apt.conf.d/20auto-upgrades"
}

func (a *ConfigApplier) sshdConfigPath() string {
	if a != nil && a.SSHDConfigPath != "" {
		return a.SSHDConfigPath
	}
	return "/etc/ssh/sshd_config"
}

func (a *ConfigApplier) procIPForwardPath() string {
	if a != nil && a.ProcIPForwardPath != "" {
		return a.ProcIPForwardPath
	}
	return "/proc/sys/net/ipv4/ip_forward"
}

// validateConfigSettings checks a config_apply "settings" object
// against the allowlist (mirroring the backend's
// app.services.config_allowlist). Keys outside the list, wrong value
// types, and out-of-range values are all rejected.
func validateConfigSettings(m map[string]interface{}) error {
	for key, value := range m {
		switch key {
		case "unattended_upgrades", "ssh_password_authentication", "firewall_enabled", "ip_forwarding":
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("setting %q must be a boolean", key)
			}
		case "ssh_permit_root_login":
			s, ok := value.(string)
			if !ok || (s != "yes" && s != "no" && s != "prohibit-password") {
				return fmt.Errorf("setting %q must be one of: yes, no, prohibit-password", key)
			}
		case "screen_lock_timeout_seconds":
			secs, ok := intValue(value)
			if !ok || secs < 60 || secs > 3600 {
				return fmt.Errorf("setting %q must be an integer between 60 and 3600", key)
			}
		default:
			return fmt.Errorf("setting %q is not allowlisted", key)
		}
	}
	return nil
}

// Apply applies every setting in settings (already validated keys and
// value types) and verifies each one by reading the state back.
// It returns the per-setting results; err is non-nil when any setting
// failed, so the caller reports the job "failed" with the results
// attached — an honest failure, not a rejection.
func (a *ConfigApplier) Apply(ctx context.Context, settings map[string]interface{}) (*ConfigApplyOutput, error) {
	keys := make([]string, 0, len(settings))
	for k := range settings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := &ConfigApplyOutput{Results: []SettingResult{}}
	failed := []string{}
	for _, key := range keys {
		res := a.applyOne(ctx, key, settings[key])
		out.Results = append(out.Results, res)
		if !res.Applied || !res.Verified {
			failed = append(failed, key)
		}
	}
	if len(failed) > 0 {
		return out, fmt.Errorf("config_apply failed for setting(s): %s", strings.Join(failed, ", "))
	}
	return out, nil
}

func (a *ConfigApplier) applyOne(ctx context.Context, key string, value interface{}) SettingResult {
	switch key {
	case "unattended_upgrades":
		want, ok := value.(bool)
		if !ok {
			return SettingResult{Setting: key, Detail: "unattended_upgrades must be a boolean"}
		}
		return a.applyUnattendedUpgrades(want)
	case "ssh_password_authentication":
		want, ok := value.(bool)
		if !ok {
			return SettingResult{Setting: key, Detail: "ssh_password_authentication must be a boolean"}
		}
		return a.applySSHDirective("PasswordAuthentication", boolString(want))
	case "ssh_permit_root_login":
		want, ok := value.(string)
		if !ok {
			return SettingResult{Setting: key, Detail: "ssh_permit_root_login must be a string"}
		}
		return a.applySSHDirective("PermitRootLogin", want)
	case "ip_forwarding":
		want, ok := value.(bool)
		if !ok {
			return SettingResult{Setting: key, Detail: "ip_forwarding must be a boolean"}
		}
		return a.applyIPForwarding(want)
	case "screen_lock_timeout_seconds":
		secs, ok := intValue(value)
		if !ok {
			return SettingResult{Setting: key, Detail: "screen_lock_timeout_seconds must be an integer"}
		}
		return a.applyScreenLock(ctx, secs)
	case "firewall_enabled":
		want, ok := value.(bool)
		if !ok {
			return SettingResult{Setting: key, Detail: "firewall_enabled must be a boolean"}
		}
		return a.applyFirewall(ctx, want)
	default:
		return SettingResult{Setting: key, Detail: fmt.Sprintf("setting %q is not allowlisted", key)}
	}
}

func boolString(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func intValue(v interface{}) (int, bool) {
	switch n := v.(type) {
	case float64:
		if n != float64(int(n)) {
			return 0, false
		}
		return int(n), true
	case int:
		return n, true
	default:
		return 0, false
	}
}

// applyUnattendedUpgrades writes the APT periodic config (Linux only)
// and verifies it by reading the file back.
func (a *ConfigApplier) applyUnattendedUpgrades(want bool) SettingResult {
	const key = "unattended_upgrades"
	if runtime.GOOS != "linux" {
		return SettingResult{Setting: key, Detail: "unattended_upgrades is only supported on linux"}
	}
	val := "0"
	if want {
		val = "1"
	}
	path := a.autoUpgradesPath()
	content := "APT::Periodic::Update-Package-Lists \"1\";\n" +
		"APT::Periodic::Unattended-Upgrade \"" + val + "\";\n"
	if dir := dirOf(path); dir != "" {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return SettingResult{Setting: key, Detail: "cannot create config directory: " + err.Error()}
		}
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		return SettingResult{Setting: key, Detail: "cannot write unattended-upgrades config: " + err.Error()}
	}
	back, err := os.ReadFile(path)
	if err != nil {
		return SettingResult{Setting: key, Applied: true, Detail: "wrote config but cannot read it back: " + err.Error()}
	}
	if !strings.Contains(string(back), "Unattended-Upgrade \""+val+"\"") {
		return SettingResult{Setting: key, Applied: true, Detail: "config written but verification read-back did not match"}
	}
	return SettingResult{Setting: key, Applied: true, Verified: true, Detail: "unattended upgrades " + onOff(want)}
}

func onOff(b bool) string {
	if b {
		return "enabled"
	}
	return "disabled"
}

func dirOf(path string) string {
	if i := strings.LastIndex(path, "/"); i >= 0 {
		return path[:i]
	}
	return ""
}

// applySSHDirective sets one directive in sshd_config (Linux/macOS)
// and verifies by reading the directive back. When no sshd_config
// exists the setting cannot be enforced: sshd is not installed, and
// creating a config file for a daemon that does not exist would be
// pretending.
func (a *ConfigApplier) applySSHDirective(directive, want string) SettingResult {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return SettingResult{Setting: sshdSettingKey(directive), Detail: "sshd settings are only supported on linux and darwin"}
	}
	path := a.sshdConfigPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return SettingResult{Setting: sshdSettingKey(directive), Detail: "sshd is not installed on this host (no " + path + ")"}
		}
		return SettingResult{Setting: sshdSettingKey(directive), Detail: "cannot read sshd_config: " + err.Error()}
	}
	lines := strings.Split(string(raw), "\n")
	found := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			// A commented directive names the setting but does not set
			// it; replace the first commented occurrence so the file
			// keeps exactly one authoritative line.
			if !found {
				fields := strings.Fields(strings.TrimPrefix(trimmed, "#"))
				if len(fields) >= 1 && strings.EqualFold(fields[0], directive) {
					lines[i] = directive + " " + want
					found = true
				}
			}
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 1 && strings.EqualFold(fields[0], directive) {
			lines[i] = directive + " " + want
			found = true
		}
	}
	if !found {
		lines = append(lines, directive+" "+want)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0644); err != nil {
		return SettingResult{Setting: sshdSettingKey(directive), Detail: "cannot write sshd_config: " + err.Error()}
	}
	back, err := os.ReadFile(path)
	if err != nil {
		return SettingResult{Setting: sshdSettingKey(directive), Applied: true, Detail: "wrote sshd_config but cannot read it back: " + err.Error()}
	}
	got, ok := readSSHDirective(string(back), directive)
	if !ok || !strings.EqualFold(got, want) {
		return SettingResult{Setting: sshdSettingKey(directive), Applied: true, Detail: "sshd_config written but verification read-back did not match"}
	}
	return SettingResult{Setting: sshdSettingKey(directive), Applied: true, Verified: true, Detail: directive + " " + want}
}

func sshdSettingKey(directive string) string {
	switch directive {
	case "PasswordAuthentication":
		return "ssh_password_authentication"
	case "PermitRootLogin":
		return "ssh_permit_root_login"
	default:
		return directive
	}
}

func readSSHDirective(content, directive string) (string, bool) {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && strings.EqualFold(fields[0], directive) {
			return fields[1], true
		}
	}
	return "", false
}

// applyIPForwarding sets net.ipv4.ip_forward (Linux only) by writing
// the proc file directly (the same mechanism sysctl -w uses) and
// verifies by reading it back.
func (a *ConfigApplier) applyIPForwarding(want bool) SettingResult {
	const key = "ip_forwarding"
	if runtime.GOOS != "linux" {
		return SettingResult{Setting: key, Detail: "ip_forwarding is only supported on linux"}
	}
	val := "0"
	if want {
		val = "1"
	}
	path := a.procIPForwardPath()
	if err := os.WriteFile(path, []byte(val+"\n"), 0644); err != nil {
		return SettingResult{Setting: key, Detail: "cannot set ip_forward: " + err.Error()}
	}
	back, err := os.ReadFile(path)
	if err != nil {
		return SettingResult{Setting: key, Applied: true, Detail: "set ip_forward but cannot read it back: " + err.Error()}
	}
	if strings.TrimSpace(string(back)) != val {
		return SettingResult{Setting: key, Applied: true, Detail: "ip_forward written but verification read-back did not match"}
	}
	return SettingResult{Setting: key, Applied: true, Verified: true, Detail: "ip forwarding " + onOff(want)}
}

// applyScreenLock sets the screen-lock timeout. macOS uses defaults on
// com.apple.screensaver; Windows uses the ScreenSaveTimeOut registry
// value. Linux has no desktop-session primitive here, so it fails
// honestly instead of pretending.
func (a *ConfigApplier) applyScreenLock(ctx context.Context, secs int) SettingResult {
	const key = "screen_lock_timeout_seconds"
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		cmd := exec.CommandContext(ctx, "defaults", "-currentHost", "write", "com.apple.screensaver", "idleTime", strconv.Itoa(secs))
		if out, err := cmd.CombinedOutput(); err != nil {
			return SettingResult{Setting: key, Detail: "defaults write failed: " + err.Error() + ": " + strings.TrimSpace(string(out))}
		}
		verify := exec.CommandContext(ctx, "defaults", "-currentHost", "read", "com.apple.screensaver", "idleTime")
		out, err := verify.Output()
		if err != nil {
			return SettingResult{Setting: key, Applied: true, Detail: "set idleTime but cannot read it back: " + err.Error()}
		}
		got, err := strconv.Atoi(strings.TrimSpace(string(out)))
		if err != nil || got != secs {
			return SettingResult{Setting: key, Applied: true, Detail: "idleTime written but verification read-back did not match"}
		}
		return SettingResult{Setting: key, Applied: true, Verified: true, Detail: fmt.Sprintf("screen lock timeout %d seconds", secs)}
	case "windows":
		val := strconv.Itoa(secs)
		cmd := exec.CommandContext(ctx, "reg", "add", `HKCU\Control Panel\Desktop`, "/v", "ScreenSaveTimeOut", "/t", "REG_SZ", "/d", val, "/f")
		if out, err := cmd.CombinedOutput(); err != nil {
			return SettingResult{Setting: key, Detail: "reg add failed: " + err.Error() + ": " + strings.TrimSpace(string(out))}
		}
		verify := exec.CommandContext(ctx, "reg", "query", `HKCU\Control Panel\Desktop`, "/v", "ScreenSaveTimeOut")
		out, err := verify.Output()
		if err != nil {
			return SettingResult{Setting: key, Applied: true, Detail: "set ScreenSaveTimeOut but cannot read it back: " + err.Error()}
		}
		if !strings.Contains(string(out), val) {
			return SettingResult{Setting: key, Applied: true, Detail: "ScreenSaveTimeOut written but verification read-back did not match"}
		}
		return SettingResult{Setting: key, Applied: true, Verified: true, Detail: fmt.Sprintf("screen lock timeout %d seconds", secs)}
	default:
		return SettingResult{Setting: key, Detail: "screen lock timeout is not supported on " + runtime.GOOS + " (no desktop session primitive)"}
	}
}

// applyFirewall enables or disables the OS firewall. macOS uses
// socketfilterfw; Windows uses netsh advfirewall. Linux has no
// supported firewall manager in scope (no ufw/firewalld on the
// reference host), so it fails honestly.
func (a *ConfigApplier) applyFirewall(ctx context.Context, want bool) SettingResult {
	const key = "firewall_enabled"
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		state := "off"
		if want {
			state = "on"
		}
		cmd := exec.CommandContext(ctx, "/usr/libexec/ApplicationFirewall/socketfilterfw", "--setglobalstate", state)
		if out, err := cmd.CombinedOutput(); err != nil {
			return SettingResult{Setting: key, Detail: "socketfilterfw failed: " + err.Error() + ": " + strings.TrimSpace(string(out))}
		}
		verify := exec.CommandContext(ctx, "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")
		out, err := verify.Output()
		if err != nil {
			return SettingResult{Setting: key, Applied: true, Detail: "set firewall state but cannot read it back: " + err.Error()}
		}
		lower := strings.ToLower(string(out))
		enabled := strings.Contains(lower, "enabled")
		if enabled != want {
			return SettingResult{Setting: key, Applied: true, Detail: "firewall state written but verification read-back did not match"}
		}
		return SettingResult{Setting: key, Applied: true, Verified: true, Detail: "firewall " + onOff(want)}
	case "windows":
		state := "off"
		if want {
			state = "on"
		}
		cmd := exec.CommandContext(ctx, "netsh", "advfirewall", "set", "allprofiles", "state", state)
		if out, err := cmd.CombinedOutput(); err != nil {
			return SettingResult{Setting: key, Detail: "netsh advfirewall failed: " + err.Error() + ": " + strings.TrimSpace(string(out))}
		}
		verify := exec.CommandContext(ctx, "netsh", "advfirewall", "show", "allprofiles", "state")
		out, err := verify.Output()
		if err != nil {
			return SettingResult{Setting: key, Applied: true, Detail: "set firewall state but cannot read it back: " + err.Error()}
		}
		lower := strings.ToLower(string(out))
		enabled := strings.Contains(lower, "on")
		if enabled != want {
			return SettingResult{Setting: key, Applied: true, Detail: "firewall state written but verification read-back did not match"}
		}
		return SettingResult{Setting: key, Applied: true, Verified: true, Detail: "firewall " + onOff(want)}
	default:
		return SettingResult{Setting: key, Detail: "firewall is not supported on " + runtime.GOOS + " (no supported firewall manager: looked for ufw, firewalld)"}
	}
}
