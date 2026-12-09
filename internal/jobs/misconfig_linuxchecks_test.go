package jobs

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// --- fixture env -----------------------------------------------------------

func fixtureLinuxEnv(files map[string]string, cmds map[string]string, listen []listenPort) *linuxEnv {
	return &linuxEnv{
		readFile: func(path string) ([]byte, error) {
			if c, ok := files[path]; ok {
				return []byte(c), nil
			}
			return nil, os.ErrNotExist
		},
		glob: func(pattern string) ([]string, error) {
			var out []string
			for p := range files {
				// Fixture glob: match the directory prefix only.
				if strings.HasPrefix(p, strings.TrimSuffix(pattern, "*.conf")) && strings.HasSuffix(p, ".conf") {
					out = append(out, p)
				}
			}
			return out, nil
		},
		stat: func(path string) (os.FileInfo, error) {
			return nil, os.ErrNotExist
		},
		run: func(ctx context.Context, name string, args ...string) (string, error) {
			key := name + " " + strings.Join(args, " ")
			if out, ok := cmds[key]; ok {
				// A fixture value starting with "ERR:" simulates a
				// command that exists but fails to run.
				if strings.HasPrefix(out, "ERR:") {
					return "", fmt.Errorf("%s", strings.TrimPrefix(out, "ERR:"))
				}
				return out, nil
			}
			return "", os.ErrNotExist
		},
		lookPath: func(name string) (string, error) {
			if _, ok := cmds["which:"+name]; ok {
				return "/usr/bin/" + name, nil
			}
			return "", os.ErrNotExist
		},
		listen: func(ctx context.Context) ([]listenPort, error) {
			return listen, nil
		},
	}
}

// statFixtureEnv wraps fixtureLinuxEnv with a mode map for stat().
func statFixtureEnv(modes map[string]os.FileMode) *linuxEnv {
	env := fixtureLinuxEnv(map[string]string{}, map[string]string{}, nil)
	env.stat = func(path string) (os.FileInfo, error) {
		if m, ok := modes[path]; ok {
			return fakeFileInfo{mode: m}, nil
		}
		return nil, os.ErrNotExist
	}
	return env
}

type fakeFileInfo struct{ mode os.FileMode }

func (f fakeFileInfo) Name() string       { return "" }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() interface{}   { return nil }

// --- sshd parsing ----------------------------------------------------------

func TestSSHDPasswordAuth(t *testing.T) {
	env := fixtureLinuxEnv(map[string]string{
		"/etc/ssh/sshd_config": "# comment\nPasswordAuthentication yes\n",
	}, map[string]string{}, nil)
	if f := env.checkSSHPasswordAuth(context.Background()); f == nil {
		t.Fatal("expected a finding for PasswordAuthentication yes")
	} else if f.CheckID != "linux-ssh-password-auth" || f.Severity != "high" {
		t.Fatalf("wrong finding: %+v", f)
	}

	// Explicit no: pass.
	env = fixtureLinuxEnv(map[string]string{
		"/etc/ssh/sshd_config": "PasswordAuthentication no\n",
	}, map[string]string{}, nil)
	if f := env.checkSSHPasswordAuth(context.Background()); f != nil {
		t.Fatalf("expected no finding, got %+v", f)
	}

	// Absent directive: OpenSSH default is yes, so it is a finding,
	// and the evidence must say so (not pretend the file said yes).
	env = fixtureLinuxEnv(map[string]string{
		"/etc/ssh/sshd_config": "#Port 22\n",
	}, map[string]string{}, nil)
	if f := env.checkSSHPasswordAuth(context.Background()); f == nil {
		t.Fatal("expected a finding for unset PasswordAuthentication (default yes)")
	} else if !strings.Contains(f.Evidence, "default is yes") {
		t.Fatalf("evidence must name the default, got %q", f.Evidence)
	}

	// Drop-in overrides the main file (last wins).
	env = fixtureLinuxEnv(map[string]string{
		"/etc/ssh/sshd_config":                 "PasswordAuthentication no\n",
		"/etc/ssh/sshd_config.d/50-cloud.conf": "PasswordAuthentication yes\n",
	}, map[string]string{}, nil)
	if f := env.checkSSHPasswordAuth(context.Background()); f == nil {
		t.Fatal("expected a finding: drop-in re-enables password auth")
	}

	// sshd not installed: no finding, not an error.
	env = fixtureLinuxEnv(map[string]string{}, map[string]string{}, nil)
	if f := env.checkSSHPasswordAuth(context.Background()); f != nil {
		t.Fatalf("expected no finding without sshd, got %+v", f)
	}
}

func TestSSHRootLogin(t *testing.T) {
	env := fixtureLinuxEnv(map[string]string{
		"/etc/ssh/sshd_config": "PermitRootLogin yes\n",
	}, map[string]string{}, nil)
	if f := env.checkSSHRootLogin(context.Background()); f == nil || f.Severity != "high" {
		t.Fatalf("expected high finding, got %+v", f)
	}
	// prohibit-password (the default) is key-only root: pass.
	env = fixtureLinuxEnv(map[string]string{
		"/etc/ssh/sshd_config": "PermitRootLogin prohibit-password\n",
	}, map[string]string{}, nil)
	if f := env.checkSSHRootLogin(context.Background()); f != nil {
		t.Fatalf("expected no finding for prohibit-password, got %+v", f)
	}
}

// --- firewall --------------------------------------------------------------

func TestFirewallUFWInactive(t *testing.T) {
	env := fixtureLinuxEnv(map[string]string{}, map[string]string{
		"which:ufw":  "",
		"ufw status": "Status: inactive\n",
	}, nil)
	if f := env.checkFirewall(context.Background()); f == nil || f.CheckID != "linux-firewall-disabled" {
		t.Fatalf("expected firewall finding, got %+v", f)
	}
}

func TestFirewallUFWActivePasses(t *testing.T) {
	env := fixtureLinuxEnv(map[string]string{}, map[string]string{
		"which:ufw":  "",
		"ufw status": "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n",
	}, nil)
	if f := env.checkFirewall(context.Background()); f != nil {
		t.Fatalf("expected no finding for active UFW, got %+v", f)
	}
}

func TestFirewallIptablesAcceptAll(t *testing.T) {
	env := fixtureLinuxEnv(map[string]string{}, map[string]string{
		"which:iptables":    "",
		"iptables -S INPUT": "-P INPUT ACCEPT\n",
	}, nil)
	if f := env.checkFirewall(context.Background()); f == nil {
		t.Fatal("expected firewall finding for ACCEPT-all iptables")
	}
	// A default-DROP chain with rules passes.
	env = fixtureLinuxEnv(map[string]string{}, map[string]string{
		"which:iptables":    "",
		"iptables -S INPUT": "-P INPUT DROP\n-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n",
	}, nil)
	if f := env.checkFirewall(context.Background()); f != nil {
		t.Fatalf("expected no finding for DROP policy with rules, got %+v", f)
	}
}

func TestFirewallToolsPresentButUnreadable(t *testing.T) {
	// Regression: on the dev VM iptables/nft exist but cannot query
	// netfilter (Operation not permitted). The finding must say the
	// state could not be verified, not claim the tools are absent.
	env := fixtureLinuxEnv(map[string]string{}, map[string]string{
		"which:iptables":    "",
		"which:nft":         "",
		"iptables -S INPUT": "ERR:exit status 3",
		"nft list ruleset":  "ERR:exit status 1",
	}, nil)
	if f := env.checkFirewall(context.Background()); f == nil {
		t.Fatal("expected a firewall finding when state cannot be verified")
	} else if strings.Contains(f.Evidence, "Neither ufw") {
		t.Fatalf("evidence must not claim the tools are absent, got %q", f.Evidence)
	} else if !strings.Contains(f.Evidence, "could not be read") {
		t.Fatalf("evidence must say the state could not be read, got %q", f.Evidence)
	}
}

func TestFirewallNoTooling(t *testing.T) {
	env := fixtureLinuxEnv(map[string]string{}, map[string]string{}, nil)
	if f := env.checkFirewall(context.Background()); f == nil {
		t.Fatal("expected a finding when no firewall tooling exists")
	} else if !strings.Contains(f.Evidence, "Neither ufw") {
		t.Fatalf("evidence must name the missing tools, got %q", f.Evidence)
	}
}

// --- unattended upgrades ---------------------------------------------------

func TestUnattendedUpgrades(t *testing.T) {
	// Enabled: pass.
	env := fixtureLinuxEnv(map[string]string{
		"/etc/apt/apt.conf.d/20auto-upgrades": "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
	}, map[string]string{"which:apt": ""}, nil)
	if f := env.checkUnattendedUpgrades(context.Background()); f != nil {
		t.Fatalf("expected no finding, got %+v", f)
	}
	// Disabled value: finding.
	env = fixtureLinuxEnv(map[string]string{
		"/etc/apt/apt.conf.d/20auto-upgrades": "APT::Periodic::Unattended-Upgrade \"0\";\n",
	}, map[string]string{"which:apt": ""}, nil)
	if f := env.checkUnattendedUpgrades(context.Background()); f == nil || f.Severity != "medium" {
		t.Fatalf("expected medium finding, got %+v", f)
	}
	// Missing file: finding (not a pass).
	env = fixtureLinuxEnv(map[string]string{}, map[string]string{"which:apt": ""}, nil)
	if f := env.checkUnattendedUpgrades(context.Background()); f == nil {
		t.Fatal("expected a finding when 20auto-upgrades is missing")
	}
	// No apt at all (non-Debian host): check does not apply.
	env = fixtureLinuxEnv(map[string]string{}, map[string]string{}, nil)
	if f := env.checkUnattendedUpgrades(context.Background()); f != nil {
		t.Fatalf("expected no finding without apt, got %+v", f)
	}
}

// --- file permissions / accounts -------------------------------------------

func TestWorldWritableSensitive(t *testing.T) {
	env := statFixtureEnv(map[string]os.FileMode{
		"/etc/shadow": 0o640,
		"/etc/passwd": 0o666,
	})
	if f := env.checkWorldWritableSensitive(context.Background()); f == nil {
		t.Fatal("expected a finding for world-writable /etc/passwd")
	} else if !strings.Contains(f.Evidence, "/etc/passwd") {
		t.Fatalf("evidence must name the file, got %q", f.Evidence)
	}
	env = statFixtureEnv(map[string]os.FileMode{"/etc/shadow": 0o640})
	if f := env.checkWorldWritableSensitive(context.Background()); f != nil {
		t.Fatalf("expected no finding, got %+v", f)
	}
}

func TestEmptyPasswordAccounts(t *testing.T) {
	env := fixtureLinuxEnv(map[string]string{
		"/etc/shadow": "root:$6$abc:19000:0:99999:7:::\nbackdoor::19000:0:99999:7:::\nlocked:!:19000:0:99999:7:::\n",
	}, map[string]string{}, nil)
	if f := env.checkEmptyPasswords(context.Background()); f == nil || f.Severity != "critical" {
		t.Fatalf("expected critical finding, got %+v", f)
	} else if !strings.Contains(f.Evidence, "backdoor") || strings.Contains(f.Evidence, "locked") {
		t.Fatalf("evidence must name only the empty-password account, got %q", f.Evidence)
	}
}

func TestPasswordMaxAge(t *testing.T) {
	env := fixtureLinuxEnv(map[string]string{
		"/etc/login.defs": "PASS_MAX_DAYS\t99999\n",
	}, map[string]string{}, nil)
	if f := env.checkPasswordMaxAge(context.Background()); f == nil {
		t.Fatal("expected a finding for PASS_MAX_DAYS 99999")
	}
	env = fixtureLinuxEnv(map[string]string{
		"/etc/login.defs": "PASS_MAX_DAYS\t90\n",
	}, map[string]string{}, nil)
	if f := env.checkPasswordMaxAge(context.Background()); f != nil {
		t.Fatalf("expected no finding for 90 days, got %+v", f)
	}
}

// --- listening services ----------------------------------------------------

func TestRiskyListening(t *testing.T) {
	env := fixtureLinuxEnv(map[string]string{}, map[string]string{}, []listenPort{
		{addr: "127.0.0.1", port: 5432}, // localhost-only Postgres: fine.
		{addr: "0.0.0.0", port: 6379},   // Redis on all interfaces: finding.
		{addr: "0.0.0.0", port: 8080},   // not in the risky set: fine.
	})
	if f := env.checkRiskyListening(context.Background()); f == nil {
		t.Fatal("expected a finding for Redis on 0.0.0.0")
	} else if !strings.Contains(f.Evidence, "Redis") || strings.Contains(f.Evidence, "PostgreSQL") {
		t.Fatalf("evidence must name only the exposed service, got %q", f.Evidence)
	}
	env = fixtureLinuxEnv(map[string]string{}, map[string]string{}, []listenPort{{addr: "127.0.0.1", port: 5432}})
	if f := env.checkRiskyListening(context.Background()); f != nil {
		t.Fatalf("expected no finding for localhost-only services, got %+v", f)
	}
}

// --- web servers -------------------------------------------------------------

func TestWebserverInfoDisclosure(t *testing.T) {
	// Apache with ServerTokens OS: finding.
	env := fixtureLinuxEnv(map[string]string{
		"/etc/apache2/apache2.conf":               "# main\n",
		"/etc/apache2/conf-enabled/security.conf": "ServerTokens OS\nServerSignature On\n",
	}, map[string]string{"which:apache2": ""}, nil)
	if f := env.checkWebserverInfoDisclosure(context.Background()); f == nil || f.Severity != "low" {
		t.Fatalf("expected low finding, got %+v", f)
	}
	// Apache with ServerTokens Prod: pass.
	env = fixtureLinuxEnv(map[string]string{
		"/etc/apache2/apache2.conf":               "ServerTokens Prod\n",
		"/etc/apache2/conf-enabled/security.conf": "ServerTokens Prod\n",
	}, map[string]string{"which:apache2": ""}, nil)
	if f := env.checkWebserverInfoDisclosure(context.Background()); f != nil {
		t.Fatalf("expected no finding for ServerTokens Prod, got %+v", f)
	}
	// Nginx with server_tokens on: finding.
	env = fixtureLinuxEnv(map[string]string{
		"/etc/nginx/nginx.conf": "http {\n    server_tokens on;\n}\n",
	}, map[string]string{"which:nginx": ""}, nil)
	if f := env.checkWebserverInfoDisclosure(context.Background()); f == nil {
		t.Fatal("expected a finding for nginx server_tokens on")
	}
	// Neither server installed: check does not apply.
	env = fixtureLinuxEnv(map[string]string{}, map[string]string{}, nil)
	if f := env.checkWebserverInfoDisclosure(context.Background()); f != nil {
		t.Fatalf("expected no finding without a web server, got %+v", f)
	}
}

// --- full scan shape ---------------------------------------------------------

func TestRunMisconfigScanShape(t *testing.T) {
	out, err := RunMisconfigScan(context.Background(), "test-host")
	if err != nil {
		t.Fatalf("RunMisconfigScan returned an error: %v", err)
	}
	if out.Hostname != "test-host" {
		t.Fatalf("hostname = %q", out.Hostname)
	}
	if out.ChecksRun != 9 {
		t.Fatalf("expected 9 Linux checks to run, got %d", out.ChecksRun)
	}
	if out.Findings == nil {
		t.Fatal("findings must be a non-nil slice (empty is a valid result)")
	}
	for _, f := range out.Findings {
		if f.CheckID == "" || f.Title == "" || f.Severity == "" || f.Evidence == "" || f.Remediation == "" {
			t.Fatalf("finding missing required fields: %+v", f)
		}
	}
}
