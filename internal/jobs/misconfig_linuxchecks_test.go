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
	if out.ChecksRun != 11 {
		t.Fatalf("expected 11 Linux checks to run, got %d", out.ChecksRun)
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

// --- disk encryption (LUKS) --------------------------------------------------
// Fixture output below is synthetic, shaped like real
// `lsblk -P -o NAME,PKNAME,TYPE,FSTYPE,MOUNTPOINT` output. It is not
// a measurement from a real host.

const lsblkCmdKey = "lsblk -P -o NAME,PKNAME,TYPE,FSTYPE,MOUNTPOINT"

const lsblkRootOnLUKS = `NAME="sda" PKNAME="" TYPE="disk" FSTYPE="" MOUNTPOINT=""
NAME="sda1" PKNAME="sda" TYPE="part" FSTYPE="vfat" MOUNTPOINT="/boot/efi"
NAME="sda2" PKNAME="sda" TYPE="part" FSTYPE="crypto_LUKS" MOUNTPOINT=""
NAME="luks-1234" PKNAME="sda2" TYPE="crypt" FSTYPE="LVM2_member" MOUNTPOINT=""
NAME="vg-root" PKNAME="luks-1234" TYPE="lvm" FSTYPE="ext4" MOUNTPOINT="/"
`

const lsblkNoLUKS = `NAME="sda" PKNAME="" TYPE="disk" FSTYPE="" MOUNTPOINT=""
NAME="sda1" PKNAME="sda" TYPE="part" FSTYPE="vfat" MOUNTPOINT="/boot/efi"
NAME="sda2" PKNAME="sda" TYPE="part" FSTYPE="ext4" MOUNTPOINT="/"
`

const lsblkLUKSDataOnly = `NAME="sda" PKNAME="" TYPE="disk" FSTYPE="" MOUNTPOINT=""
NAME="sda2" PKNAME="sda" TYPE="part" FSTYPE="ext4" MOUNTPOINT="/"
NAME="sdb1" PKNAME="sdb" TYPE="part" FSTYPE="crypto_LUKS" MOUNTPOINT=""
NAME="data" PKNAME="sdb1" TYPE="crypt" FSTYPE="ext4" MOUNTPOINT="/data"
`

func TestParseLSBLKPairs(t *testing.T) {
	devices, ok := parseLSBLKPairs(lsblkRootOnLUKS)
	if !ok || len(devices) != 5 {
		t.Fatalf("expected 5 devices, got %+v (ok=%v)", devices, ok)
	}
	if devices[2].fstype != "crypto_LUKS" || devices[4].mountpoint != "/" || devices[4].pkname != "luks-1234" {
		t.Fatalf("bad parsed devices: %+v", devices)
	}
	if _, ok := parseLSBLKPairs(""); ok {
		t.Fatal("expected ok=false for empty output")
	}
	if _, ok := parseLSBLKPairs("lsblk: unknown column\n"); ok {
		t.Fatal("expected ok=false for unparseable output")
	}
}

func TestLinuxDiskEncryption(t *testing.T) {
	// Root on LVM over a crypt target: pass.
	env := fixtureLinuxEnv(map[string]string{}, map[string]string{
		"which:lsblk": "",
		lsblkCmdKey:   lsblkRootOnLUKS,
	}, nil)
	if f := env.checkDiskEncryption(context.Background()); f != nil {
		t.Fatalf("expected no finding for root on LUKS, got %+v", f)
	}
	// No LUKS anywhere: high finding with honest limits.
	env = fixtureLinuxEnv(map[string]string{}, map[string]string{
		"which:lsblk": "",
		lsblkCmdKey:   lsblkNoLUKS,
	}, nil)
	f := env.checkDiskEncryption(context.Background())
	if f == nil || f.CheckID != "linux-disk-encryption-not-detected" || f.Severity != "high" {
		t.Fatalf("expected high no-LUKS finding, got %+v", f)
	}
	if !strings.Contains(f.Evidence, "detected no LUKS") || !strings.Contains(f.Evidence, "not assessed") {
		t.Fatalf("evidence must state what was and was not detected, got %q", f.Evidence)
	}
	if !strings.Contains(f.Remediation, "does not enable encryption or manage") {
		t.Fatalf("remediation must state detection only, got %q", f.Remediation)
	}
	if strings.Contains(f.Title+f.Evidence+f.Remediation, "—") {
		t.Fatalf("finding copy must not contain em dashes: %+v", f)
	}
	// LUKS on a data volume but root unencrypted: high finding.
	env = fixtureLinuxEnv(map[string]string{}, map[string]string{
		"which:lsblk": "",
		lsblkCmdKey:   lsblkLUKSDataOnly,
	}, nil)
	f = env.checkDiskEncryption(context.Background())
	if f == nil || f.Severity != "high" || !strings.Contains(f.Title, "Root filesystem") {
		t.Fatalf("expected high root-not-encrypted finding, got %+v", f)
	}
	// lsblk missing: unknown finding, never compliant.
	env = fixtureLinuxEnv(map[string]string{}, map[string]string{}, nil)
	f = env.checkDiskEncryption(context.Background())
	if f == nil || f.Severity != "medium" || !strings.Contains(f.Title, "could not be verified") ||
		!strings.Contains(f.Evidence, "unknown, not compliant") {
		t.Fatalf("expected unknown-state finding without lsblk, got %+v", f)
	}
	// lsblk fails: unknown finding.
	env = fixtureLinuxEnv(map[string]string{}, map[string]string{
		"which:lsblk": "",
		lsblkCmdKey:   "ERR:exit status 1",
	}, nil)
	f = env.checkDiskEncryption(context.Background())
	if f == nil || !strings.Contains(f.Title, "could not be verified") {
		t.Fatalf("expected unknown-state finding when lsblk fails, got %+v", f)
	}
	// Unparseable output: unknown finding.
	env = fixtureLinuxEnv(map[string]string{}, map[string]string{
		"which:lsblk": "",
		lsblkCmdKey:   "unexpected output\n",
	}, nil)
	f = env.checkDiskEncryption(context.Background())
	if f == nil || !strings.Contains(f.Title, "could not be verified") {
		t.Fatalf("expected unknown-state finding for unparseable output, got %+v", f)
	}
}

// --- USB storage ---------------------------------------------------------------
// Fixture file contents below are synthetic, shaped like real
// /proc/modules and modprobe config. They are not measurements from
// a real host.

const procModulesNoUSB = "ext4 1028096 1 - Live 0x0000000000000000\n" +
	"usbcore 348160 2 xhci_hcd, Live 0x0000000000000000\n"

const procModulesUSBLoaded = "usb_storage 81920 1 uas, Live 0x0000000000000000\n" +
	"usbcore 348160 3 usb_storage,xhci_hcd, Live 0x0000000000000000\n"

func TestParseProcModulesLoaded(t *testing.T) {
	if !parseProcModulesLoaded(procModulesUSBLoaded, "usb_storage") {
		t.Fatal("expected usb_storage to be reported loaded")
	}
	if parseProcModulesLoaded(procModulesNoUSB, "usb_storage") {
		t.Fatal("usbcore alone must not count as usb_storage loaded")
	}
}

func TestParseModprobeUSBStorageRestricted(t *testing.T) {
	restricted := []string{
		"blacklist usb-storage\n",
		"blacklist usb_storage\n",
		"install usb-storage /bin/false\n",
		"install usb_storage /bin/true\n",
	}
	for _, text := range restricted {
		if !parseModprobeUSBStorageRestricted(text) {
			t.Fatalf("expected restriction detected in %q", text)
		}
	}
	unrestricted := []string{
		"# blacklist usb-storage\n",
		"options usb-storage quirks=1234:5678\n",
		"blacklist uas\n",
		"",
	}
	for _, text := range unrestricted {
		if parseModprobeUSBStorageRestricted(text) {
			t.Fatalf("expected no restriction in %q", text)
		}
	}
}

func TestLinuxUSBStorage(t *testing.T) {
	// Restricted and not loaded: pass.
	env := fixtureLinuxEnv(map[string]string{
		"/proc/modules":                  procModulesNoUSB,
		"/etc/modprobe.d/usb.conf":       "install usb-storage /bin/false\n",
		"/etc/modprobe.d/blacklist.conf": "blacklist firewire-core\n",
	}, map[string]string{}, nil)
	if f := env.checkUSBStorage(context.Background()); f != nil {
		t.Fatalf("expected no finding when restricted and not loaded, got %+v", f)
	}
	// Not loaded but no restriction: medium finding (can load on insert).
	env = fixtureLinuxEnv(map[string]string{
		"/proc/modules": procModulesNoUSB,
	}, map[string]string{}, nil)
	f := env.checkUSBStorage(context.Background())
	if f == nil || f.CheckID != "linux-usb-storage-enabled" || f.Severity != "medium" {
		t.Fatalf("expected medium USB finding, got %+v", f)
	}
	if !strings.Contains(f.Evidence, "not currently loaded") || !strings.Contains(f.Evidence, "can load") {
		t.Fatalf("evidence must state the actual detected state, got %q", f.Evidence)
	}
	if !strings.Contains(f.Remediation, "does not restrict USB devices") {
		t.Fatalf("remediation must state detection only, got %q", f.Remediation)
	}
	if strings.Contains(f.Title+f.Evidence+f.Remediation, "—") {
		t.Fatalf("finding copy must not contain em dashes: %+v", f)
	}
	// Loaded, even with a blacklist present: medium finding.
	env = fixtureLinuxEnv(map[string]string{
		"/proc/modules":            procModulesUSBLoaded,
		"/etc/modprobe.d/usb.conf": "blacklist usb-storage\n",
	}, map[string]string{}, nil)
	f = env.checkUSBStorage(context.Background())
	if f == nil || f.Severity != "medium" || !strings.Contains(f.Evidence, "loaded") {
		t.Fatalf("expected medium loaded-driver finding, got %+v", f)
	}
	// Built into the kernel (/sys/module present, not in
	// /proc/modules): medium finding even with a blacklist.
	env = fixtureLinuxEnv(map[string]string{
		"/proc/modules":            procModulesNoUSB,
		"/etc/modprobe.d/usb.conf": "blacklist usb-storage\n",
	}, map[string]string{}, nil)
	env.stat = func(path string) (os.FileInfo, error) {
		if path == "/sys/module/usb_storage" {
			return fakeFileInfo{mode: os.ModeDir | 0o555}, nil
		}
		return nil, os.ErrNotExist
	}
	f = env.checkUSBStorage(context.Background())
	if f == nil || f.Severity != "medium" || !strings.Contains(f.Title, "built into the kernel") {
		t.Fatalf("expected medium built-in finding, got %+v", f)
	}
	// /proc/modules unreadable: unknown finding, never compliant.
	env = fixtureLinuxEnv(map[string]string{}, map[string]string{}, nil)
	f = env.checkUSBStorage(context.Background())
	if f == nil || f.Severity != "low" || !strings.Contains(f.Title, "could not be verified") ||
		!strings.Contains(f.Evidence, "unknown, not compliant") {
		t.Fatalf("expected unknown-state finding without /proc/modules, got %+v", f)
	}
}
