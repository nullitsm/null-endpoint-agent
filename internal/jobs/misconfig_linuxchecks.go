package jobs

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// linuxMisconfigChecks returns the Linux misconfiguration checks.
// Each check reads local configuration only; nothing is changed.
func linuxMisconfigChecks() []misconfigCheck {
	env := defaultLinuxEnv()
	return []misconfigCheck{
		{"linux-firewall-disabled", func(ctx context.Context) *MisconfigFinding { return env.checkFirewall(ctx) }},
		{"linux-ssh-password-auth", func(ctx context.Context) *MisconfigFinding { return env.checkSSHPasswordAuth(ctx) }},
		{"linux-ssh-root-login", func(ctx context.Context) *MisconfigFinding { return env.checkSSHRootLogin(ctx) }},
		{"linux-unattended-upgrades-off", func(ctx context.Context) *MisconfigFinding { return env.checkUnattendedUpgrades(ctx) }},
		{"linux-world-writable-sensitive", func(ctx context.Context) *MisconfigFinding { return env.checkWorldWritableSensitive(ctx) }},
		{"linux-empty-password-accounts", func(ctx context.Context) *MisconfigFinding { return env.checkEmptyPasswords(ctx) }},
		{"linux-password-max-age", func(ctx context.Context) *MisconfigFinding { return env.checkPasswordMaxAge(ctx) }},
		{"linux-risky-listening-service", func(ctx context.Context) *MisconfigFinding { return env.checkRiskyListening(ctx) }},
		{"linux-webserver-info-disclosure", func(ctx context.Context) *MisconfigFinding { return env.checkWebserverInfoDisclosure(ctx) }},
	}
}

// linuxEnv bundles the OS interactions the Linux checks need, so unit
// tests can inject fixture files, command output, and socket lists
// instead of touching the real host.
type linuxEnv struct {
	readFile func(path string) ([]byte, error)
	glob     func(pattern string) ([]string, error)
	stat     func(path string) (os.FileInfo, error)
	run      func(ctx context.Context, name string, args ...string) (string, error)
	lookPath func(name string) (string, error)
	listen   func(ctx context.Context) ([]listenPort, error)
}

func defaultLinuxEnv() *linuxEnv {
	return &linuxEnv{
		readFile: os.ReadFile,
		glob:     filepath.Glob,
		stat:     os.Stat,
		run:      runCmdOutput,
		lookPath: exec.LookPath,
		listen:   listeningPorts,
	}
}

func finding(checkID, title, severity, category, evidence, remediation string) *MisconfigFinding {
	return &MisconfigFinding{
		CheckID:     checkID,
		Title:       title,
		Severity:    severity,
		Category:    category,
		OSFamily:    "linux",
		Evidence:    evidence,
		Remediation: remediation,
	}
}

// --- firewall ------------------------------------------------------------

// checkFirewall flags a host with no active host firewall: UFW
// installed but inactive, iptables with an ACCEPT-everything INPUT
// chain, an empty nftables ruleset, or no firewall tooling at all.
// When the tools exist but their state cannot be read (e.g. the agent
// lacks the privilege to query netfilter), the finding says exactly
// that instead of claiming the tools are absent.
func (e *linuxEnv) checkFirewall(ctx context.Context) *MisconfigFinding {
	failures := []string{}
	if _, err := e.lookPath("ufw"); err == nil {
		out, err := e.run(ctx, "ufw", "status")
		if err == nil {
			if strings.Contains(strings.ToLower(out), "status: inactive") {
				return finding("linux-firewall-disabled", "Host firewall (UFW) is inactive", "high",
					"firewall", "ufw status reports: Status: inactive",
					"Enable UFW (ufw enable) and set a default-deny incoming policy, then allow only required ports.")
			}
			return nil // UFW active: pass.
		}
		failures = append(failures, "ufw status failed: "+firstLine(err.Error()))
	}
	if _, err := e.lookPath("iptables"); err == nil {
		out, err := e.run(ctx, "iptables", "-S", "INPUT")
		if err == nil {
			if parseIptablesInputAcceptAll(out) {
				return finding("linux-firewall-disabled", "Host firewall allows all inbound traffic", "high",
					"firewall", "iptables INPUT chain has policy ACCEPT and no rules: "+strings.TrimSpace(out),
					"Set the iptables INPUT policy to DROP and add explicit allow rules for required services only.")
			}
			return nil
		}
		failures = append(failures, "iptables -S INPUT failed: "+firstLine(err.Error()))
	}
	if _, err := e.lookPath("nft"); err == nil {
		out, err := e.run(ctx, "nft", "list", "ruleset")
		if err == nil {
			if strings.TrimSpace(out) == "" {
				return finding("linux-firewall-disabled", "Host firewall (nftables) has an empty ruleset", "high",
					"firewall", "nft list ruleset returned no rules",
					"Define an nftables ruleset with a default-deny input policy and explicit allow rules.")
			}
			return nil
		}
		failures = append(failures, "nft list ruleset failed: "+firstLine(err.Error()))
	}
	if len(failures) > 0 {
		return finding("linux-firewall-disabled", "Host firewall state could not be verified", "high",
			"firewall", "Firewall tools are present but their state could not be read ("+strings.Join(failures, "; ")+"); no active firewall could be confirmed",
			"Check the host firewall from a privileged shell (ufw status / iptables -S INPUT / nft list ruleset) and enable a default-deny incoming policy.")
	}
	return finding("linux-firewall-disabled", "No host firewall tooling found", "high",
		"firewall", "Neither ufw, iptables, nor nft is installed; no host firewall is enforcing any policy",
		"Install and enable a host firewall (UFW or nftables) with a default-deny incoming policy.")
}

// firstLine returns the first line of s (error text is often multi-line).
func firstLine(s string) string {
	if i := strings.Index(s, "\n"); i >= 0 {
		return s[:i]
	}
	return s
}

// parseIptablesInputAcceptAll reports whether `iptables -S INPUT`
// shows policy ACCEPT with no rules at all.
func parseIptablesInputAcceptAll(out string) bool {
	rules := 0
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "-P INPUT ACCEPT") {
			continue
		}
		if strings.HasPrefix(line, "-A INPUT") {
			rules++
		}
	}
	return rules == 0 && strings.Contains(out, "-P INPUT ACCEPT")
}

// --- sshd ------------------------------------------------------------------

// sshdEffectiveValue parses sshd_config plus sshd_config.d/*.conf and
// returns the effective value of directive: the last occurrence wins
// (OpenSSH semantics). ok is false when the directive never appears.
// Note: Include directives are not followed; the main file plus the
// standard drop-in directory cover the shipped layouts.
func sshdEffectiveValue(main string, dropIns []string, directive string) (value string, ok bool) {
	seen := false
	scan := func(text string) {
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.EqualFold(fields[0], directive) {
				value = fields[1]
				seen = true
			}
		}
	}
	scan(main)
	for _, d := range dropIns {
		scan(d)
	}
	return value, seen
}

func (e *linuxEnv) readSSHDConfig() (main string, dropIns []string, installed bool) {
	data, err := e.readFile("/etc/ssh/sshd_config")
	if err != nil {
		return "", nil, false
	}
	main = string(data)
	matches, _ := e.glob("/etc/ssh/sshd_config.d/*.conf")
	for _, m := range matches {
		if b, err := e.readFile(m); err == nil {
			dropIns = append(dropIns, string(b))
		}
	}
	return main, dropIns, true
}

func (e *linuxEnv) checkSSHPasswordAuth(ctx context.Context) *MisconfigFinding {
	main, dropIns, installed := e.readSSHDConfig()
	if !installed {
		return nil // sshd not installed: check does not apply.
	}
	val, ok := sshdEffectiveValue(main, dropIns, "PasswordAuthentication")
	if ok && strings.EqualFold(val, "no") {
		return nil
	}
	evidence := "PasswordAuthentication is yes"
	if !ok {
		evidence = "PasswordAuthentication is not set in sshd_config; the OpenSSH default is yes"
	}
	return finding("linux-ssh-password-auth", "SSH password authentication is enabled", "high",
		"authentication", evidence,
		"Set PasswordAuthentication no in /etc/ssh/sshd_config (and drop-ins) and restart sshd; use key-based authentication with MFA where available.")
}

func (e *linuxEnv) checkSSHRootLogin(ctx context.Context) *MisconfigFinding {
	main, dropIns, installed := e.readSSHDConfig()
	if !installed {
		return nil
	}
	val, ok := sshdEffectiveValue(main, dropIns, "PermitRootLogin")
	if !ok || !strings.EqualFold(val, "yes") {
		return nil // Default (prohibit-password) is key-only root: acceptable.
	}
	return finding("linux-ssh-root-login", "SSH root login with password is permitted", "high",
		"authentication", "PermitRootLogin is yes in sshd_config",
		"Set PermitRootLogin no (or prohibit-password) in /etc/ssh/sshd_config and restart sshd; administer via a named sudo account instead.")
}

// --- automatic updates -----------------------------------------------------

func (e *linuxEnv) checkUnattendedUpgrades(ctx context.Context) *MisconfigFinding {
	if _, err := e.lookPath("apt"); err != nil {
		if _, err := e.lookPath("apt-get"); err != nil {
			return nil // Not a Debian/Ubuntu host: check does not apply.
		}
	}
	data, err := e.readFile("/etc/apt/apt.conf.d/20auto-upgrades")
	if err != nil {
		return finding("linux-unattended-upgrades-off", "Automatic security updates are not configured", "medium",
			"patch-management", "/etc/apt/apt.conf.d/20auto-upgrades is missing; unattended-upgrades is not enabled",
			"Install unattended-upgrades and enable it (APT::Periodic::Unattended-Upgrade \"1\") so security updates apply automatically.")
	}
	val := parseAptPeriodic(string(data), "Unattended-Upgrade")
	if val == "1" {
		return nil
	}
	return finding("linux-unattended-upgrades-off", "Automatic security updates are disabled", "medium",
		"patch-management", fmt.Sprintf("/etc/apt/apt.conf.d/20auto-upgrades sets Unattended-Upgrade to %q (expected \"1\")", val),
		"Set APT::Periodic::Unattended-Upgrade \"1\" in /etc/apt/apt.conf.d/20auto-upgrades and enable the unattended-upgrades service.")
}

// parseAptPeriodic extracts the value of APT::Periodic::<key> from an
// apt config snippet. Returns "" when absent.
func parseAptPeriodic(text, key string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "APT::Periodic::"+key) {
			continue
		}
		// APT::Periodic::Unattended-Upgrade "1";
		if i := strings.Index(line, `"`); i >= 0 {
			rest := line[i+1:]
			if j := strings.Index(rest, `"`); j >= 0 {
				return rest[:j]
			}
		}
	}
	return ""
}

// --- file permissions ------------------------------------------------------

var sensitiveFiles = []string{
	"/etc/shadow",
	"/etc/gshadow",
	"/etc/passwd",
	"/etc/sudoers",
	"/etc/ssh/ssh_host_rsa_key",
	"/etc/ssh/ssh_host_ecdsa_key",
	"/etc/ssh/ssh_host_ed25519_key",
	"/etc/ssh/ssh_host_dsa_key",
}

func (e *linuxEnv) checkWorldWritableSensitive(ctx context.Context) *MisconfigFinding {
	bad := []string{}
	for _, p := range sensitiveFiles {
		fi, err := e.stat(p)
		if err != nil {
			continue // File absent: nothing to check.
		}
		if fi.Mode().Perm()&0o002 != 0 {
			bad = append(bad, fmt.Sprintf("%s (mode %04o)", p, fi.Mode().Perm()))
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return finding("linux-world-writable-sensitive", "Sensitive system files are world-writable", "high",
		"file-permissions", "World-writable: "+strings.Join(bad, ", "),
		"Remove world-write permission (chmod o-w) on each listed file and audit how the permissions changed; /etc/shadow must be 640 or tighter, owned by root:shadow.")
}

// --- accounts ---------------------------------------------------------------

func (e *linuxEnv) checkEmptyPasswords(ctx context.Context) *MisconfigFinding {
	data, err := e.readFile("/etc/shadow")
	if err != nil {
		return nil
	}
	users := parseEmptyPasswordUsers(string(data))
	if len(users) == 0 {
		return nil
	}
	return finding("linux-empty-password-accounts", "Accounts with empty passwords exist", "critical",
		"authentication", "Accounts with an empty password field in /etc/shadow: "+strings.Join(users, ", "),
		"Lock each listed account (passwd -l) or set a strong password immediately, then investigate how the empty password was set.")
}

// parseEmptyPasswordUsers returns usernames whose /etc/shadow password
// field is empty. Locked accounts ("!", "*", "x") are not empty.
func parseEmptyPasswordUsers(shadow string) []string {
	users := []string{}
	for _, line := range strings.Split(shadow, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 2 {
			continue
		}
		if fields[1] == "" {
			users = append(users, fields[0])
		}
	}
	sort.Strings(users)
	return users
}

func (e *linuxEnv) checkPasswordMaxAge(ctx context.Context) *MisconfigFinding {
	data, err := e.readFile("/etc/login.defs")
	if err != nil {
		return nil
	}
	days, ok := parseLoginDefsInt(string(data), "PASS_MAX_DAYS")
	if !ok {
		return finding("linux-password-max-age", "Maximum password age is not configured", "medium",
			"authentication", "PASS_MAX_DAYS is not set in /etc/login.defs; passwords never expire by policy",
			"Set PASS_MAX_DAYS to 90 or fewer in /etc/login.defs and apply the same limit to existing accounts with chage.")
	}
	if days > 90 {
		return finding("linux-password-max-age", "Maximum password age exceeds 90 days", "medium",
			"authentication", fmt.Sprintf("PASS_MAX_DAYS is %d in /etc/login.defs", days),
			"Set PASS_MAX_DAYS to 90 or fewer in /etc/login.defs and apply the same limit to existing accounts with chage.")
	}
	return nil
}

// parseLoginDefsInt extracts an integer value for KEY in login.defs.
func parseLoginDefsInt(text, key string) (int, bool) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == key {
			n, err := strconv.Atoi(fields[1])
			if err != nil {
				return 0, false
			}
			return n, true
		}
	}
	return 0, false
}

// --- listening services ----------------------------------------------------

// riskyListeningPorts are services that should never be exposed on all
// interfaces without a compensating control.
var riskyListeningPorts = map[int]string{
	21:    "FTP",
	23:    "Telnet",
	111:   "RPC portmapper",
	2049:  "NFS",
	3306:  "MySQL",
	5432:  "PostgreSQL",
	6379:  "Redis",
	11211: "memcached",
	27017: "MongoDB",
	5900:  "VNC",
}

func (e *linuxEnv) checkRiskyListening(ctx context.Context) *MisconfigFinding {
	ports, err := e.listen(ctx)
	if err != nil {
		return nil
	}
	exposed := []string{}
	for _, p := range ports {
		name, risky := riskyListeningPorts[p.port]
		if !risky {
			continue
		}
		// Only flag sockets bound to all interfaces (0.0.0.0 / ::).
		if p.addr == "0.0.0.0" || p.addr == "::" || p.addr == "" {
			exposed = append(exposed, fmt.Sprintf("%s (port %d) on %s", name, p.port, p.addr))
		}
	}
	if len(exposed) == 0 {
		return nil
	}
	sort.Strings(exposed)
	return finding("linux-risky-listening-service", "Risky service listening on all interfaces", "medium",
		"network-exposure", "Listening on all interfaces: "+strings.Join(exposed, "; "),
		"Bind each listed service to localhost or a private interface, or firewall it so it is reachable only from trusted hosts.")
}

// --- web servers ------------------------------------------------------------

// checkWebserverInfoDisclosure flags Apache/Nginx installs that leak
// version banners (ServerTokens / server_tokens), which aid targeted
// exploitation. A host with neither server installed is not flagged.
func (e *linuxEnv) checkWebserverInfoDisclosure(ctx context.Context) *MisconfigFinding {
	// Apache: ServerTokens must be Prod (default in Debian's
	// conf-enabled/security.conf is "OS"; the check reads every
	// ServerTokens line in the main config and conf-enabled).
	if _, err := e.lookPath("apache2"); err == nil {
		var texts []string
		if b, err := e.readFile("/etc/apache2/apache2.conf"); err == nil {
			texts = append(texts, string(b))
		}
		if matches, _ := e.glob("/etc/apache2/conf-enabled/*.conf"); len(matches) > 0 {
			for _, m := range matches {
				if b, err := e.readFile(m); err == nil {
					texts = append(texts, string(b))
				}
			}
		}
		if val, ok := lastApacheDirective(texts, "ServerTokens"); ok && !strings.EqualFold(val, "Prod") {
			return finding("linux-webserver-info-disclosure", "Apache discloses version information in banners", "low",
				"web-server", fmt.Sprintf("Apache ServerTokens is %q (expected Prod)", val),
				"Set ServerTokens Prod and ServerSignature Off in the Apache security config and reload Apache.")
		}
	}
	// Nginx: server_tokens must be off (default is on).
	if _, err := e.lookPath("nginx"); err == nil {
		if b, err := e.readFile("/etc/nginx/nginx.conf"); err == nil {
			if val, ok := lastNginxDirective(string(b), "server_tokens"); ok && strings.EqualFold(val, "on") {
				return finding("linux-webserver-info-disclosure", "Nginx discloses version information in banners", "low",
					"web-server", "Nginx server_tokens is on in /etc/nginx/nginx.conf",
					"Set server_tokens off in /etc/nginx/nginx.conf and reload Nginx.")
			}
		}
	}
	return nil
}

// lastApacheDirective returns the last value of a directive across
// several config texts (Apache semantics: last wins).
func lastApacheDirective(texts []string, directive string) (string, bool) {
	val, ok := "", false
	for _, text := range texts {
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.EqualFold(fields[0], directive) {
				val, ok = fields[1], true
			}
		}
	}
	return val, ok
}

// lastNginxDirective returns the last value of "directive value;" in
// an nginx config.
func lastNginxDirective(text, directive string) (string, bool) {
	val, ok := "", false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == directive {
			val, ok = strings.TrimSuffix(fields[1], ";"), true
		}
	}
	return val, ok
}
